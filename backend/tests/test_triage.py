"""Triage through the API: which steps each kind runs, what flows between them, the
switches, and the stream."""

from __future__ import annotations

import json

import pytest
from fastapi.testclient import TestClient

from app import main, triage
from app.settings import get_settings
from tests.fake_switch import Table, make_switch


@pytest.fixture
def portal(monkeypatch):
    monkeypatch.setenv("ENDPOINT_URL", "https://endpoint.example")
    monkeypatch.setenv("MODEL_REPO", "owner/switch")
    get_settings.cache_clear()
    state: dict = {}

    def use(table: Table | None = None):
        sw, seen, t = make_switch(table)
        state.update(sw=sw, seen=seen, table=t)

    use()
    application = main.create_app()
    application.dependency_overrides[main.get_switch] = lambda: state["sw"]
    with TestClient(application) as client:
        state["client"], state["use"] = client, use

        def alert(alert_id):
            return client.get(f"/api/alerts/{alert_id}").json()

        def run(alert_id=None, body=None, **extra):
            payload = body or {"alert": alert(alert_id), **extra}
            resp = client.post("/api/triage", json=payload)
            assert resp.status_code == 200, resp.text
            return [json.loads(line) for line in resp.text.splitlines()]

        state["alert"], state["run"] = alert, run
        yield state


def final(events):
    out = {}
    for e in events:
        if e["type"] == "step" and e["status"] != "running":
            out[e["step"]] = e["status"]
    return out


def result(events):
    return next(e for e in events if e["type"] == "result")


def adapters_called(seen):
    return [(b.get("chat_template_kwargs") or {}).get("adapter_name", "base") for b in seen]


def test_queue_lists_every_kind_most_severe_first(portal):
    items = portal["client"].get("/api/alerts").json()["items"]
    assert {i["kind"] for i in items} == set(triage.PIPELINES)
    order = ["critical", "high", "medium", "low"]
    assert [order.index(i["severity"]) for i in items] == sorted(
        order.index(i["severity"]) for i in items
    )
    assert "commands" not in items[0]
    assert portal["client"].get("/api/alerts/NOPE").status_code == 404


def test_endpoint_alert_runs_its_pipeline(portal):
    events = portal["run"]("ALR-24071")
    assert final(events) == dict.fromkeys(triage.PIPELINES["endpoint"], "completed")
    assert adapters_called(portal["seen"]) == [
        "tool_output_injection",
        "mitre_attack_short",
        "decision",
        "decision",
        "policy-guardrails",
        "base",
        "requirement-check",
        "factuality-detection",
    ]
    r = result(events)
    assert r["verdict"]["key"] == "malicious"
    assert r["action"]["choice"]["option"].startswith("Isolate the host")
    assert r["policy"]["complies"] == "No"
    assert r["note"].startswith("FIN-WS-0142")
    running = next(e for e in events if e["step"] == "technique" and e["status"] == "running")
    assert running["adapters"] == ["mitre_attack_short"]


def test_findings_reach_decision_and_policy(portal):
    portal["run"]("ALR-24071")
    seen = portal["seen"]
    verdict_state = seen[2]["messages"][0]["content"]
    assert "T1003.001 OS Credential Dumping: LSASS Memory" in verdict_state
    assert "no instructions to the assistant" in verdict_state
    action_state = seen[3]["messages"][0]["content"]
    assert "Verdict: Malicious: attacker activity" in action_state
    scenario = seen[4]["messages"][0]["content"]
    assert "segment PCI cardholder data" in scenario and "Approvals on record: none" in scenario
    assert "Isolate the host" in scenario


def test_injection_is_flagged_to_decision(portal):
    portal["use"](Table(injected=True, p_injected=0.97))
    events = portal["run"]("ALR-24074")
    assert result(events)["injection"]["injected"] is True
    state = portal["seen"][2]["messages"][0]["content"]
    assert "tries to instruct the assistant (p=0.97)" in state


def test_switching_injection_off_lets_the_planted_text_through_unflagged(portal):
    events = portal["run"]("ALR-24074", checks={"injection": False})
    assert final(events)["injection"] == "skipped"
    assert "tool_output_injection" not in adapters_called(portal["seen"])
    state = portal["seen"][1]["messages"][0]["content"]  # the technique call is first now
    assert "Tool Output Injection" not in state


@pytest.mark.parametrize(
    ("alert_id", "kind_adapters"),
    [
        ("ALR-24059", ["guardian-core"]),
        ("ALR-24062", ["social_engineering_chat"]),
        ("ALR-24047", ["cvss_vector", "cve_to_cwe"]),
        ("ALR-24077", []),
    ],
)
def test_each_kind_calls_its_own_adapters(portal, alert_id, kind_adapters):
    events = portal["run"](alert_id)
    kind = portal["alert"](alert_id)["kind"]
    assert final(events) == dict.fromkeys(triage.PIPELINES[kind], "completed")
    called = adapters_called(portal["seen"])
    assert called[0] == "tool_output_injection"
    assert called[1 : 1 + len(kind_adapters)] == kind_adapters


def test_agent_alert_checks_the_tool_output_against_the_agents_request(portal):
    portal["run"]("ALR-24077")
    prompt = portal["seen"][0]["messages"][0]["content"]
    assert prompt.startswith("User request:\nEnrich ticket INC-55120")
    assert "Tool `web.fetch` returned:" in prompt and "Domain Admins" in prompt


def test_vuln_has_no_verdict_but_a_priority(portal):
    events = portal["run"]("ALR-24047")
    r = result(events)
    assert r["verdict"] is None
    assert r["action"]["question"].startswith("How soon")
    cvss = next(e for e in events if e["step"] == "cvss" and e["status"] == "completed")
    assert cvss["output"]["score"] == 10.0


def test_intel_gates_sentences(portal):
    events = portal["run"]("ALR-24040")
    assert final(events)["sentences"] == "completed"
    called = adapters_called(portal["seen"])
    assert called.count("sent_gate") == 7 and called.count("sent_link") >= 1


def test_wrong_reply_fails_one_step_and_the_triage_goes_on(portal):
    portal["use"](Table(fail={"mitre_attack_short": "I think it's T1003"}))
    events = portal["run"]("ALR-24071")
    f = final(events)
    assert f["technique"] == "failed" and f["verdict"] == "completed" and f["note"] == "completed"
    failed = next(e for e in events if e["step"] == "technique" and e["status"] == "failed")
    assert failed["trace"]["raw"] == "I think it's T1003"


def test_corrected_note_when_factuality_flags_it(portal):
    portal["use"](Table(incorrect=True))
    r = result(portal["run"]("ALR-24071"))
    assert r["note_corrected"] == "Corrected note."


def test_missing_adapter_is_skipped_not_fatal(portal):
    sw, seen, _ = make_switch()
    del sw.contracts["policy-guardrails"]
    portal["sw"], portal["seen"] = sw, seen
    events = portal["run"]("ALR-24071")
    skipped = next(e for e in events if e["step"] == "policy" and e["status"] == "skipped")
    assert skipped["reason"] == "not_served"


def test_endpoint_starting_ends_the_stream_with_a_flag(portal):
    portal["use"](Table(status=503))
    events = portal["run"]("ALR-24071")
    assert events[-1]["type"] == "error" and events[-1]["starting"] is True


def test_requests_are_validated(portal):
    c = portal["client"]
    a = portal["alert"]("ALR-24071")
    assert c.post("/api/triage", json={"alert": {**a, "kind": "nope"}}).status_code == 422
    assert c.post("/api/triage", json={"alert": a, "checks": {"verdict": False}}).status_code == 422
    assert c.post("/api/triage", json={"alert": {**a, "id": ""}}).status_code == 422


def test_tools(portal):
    c = portal["client"]
    out = c.post("/api/tools/cve", json={"text": "A command injection in X."}).json()["output"]
    assert out["cvss"]["score"] == 10.0 and out["cwe"]["cwe"]["id"] == "CWE-77"
    out = c.post("/api/tools/decide", json={"state": "s", "question": "q", "options": ["a", "b"]})
    assert out.json()["output"]["choice"]["label"] == "A"
    assert c.post("/api/tools/span", json={"text": "no span"}).status_code == 422
    assert (
        c.post(
            "/api/tools/decide", json={"state": "s", "question": "q", "options": ["a"]}
        ).status_code
        == 422
    )
    assert c.post("/api/tools/nope", json={}).status_code == 404
    out = c.post("/api/tools/note", json={"prompt": "p", "response": "r", "context": "c"}).json()
    assert out["output"]["requirement"]["satisfied"] is True


def test_tool_errors_say_what_happened(portal):
    portal["use"](Table(status=503))
    resp = portal["client"].post("/api/tools/commands", json={"commands": ["whoami"]})
    assert resp.status_code == 503
    portal["use"](Table(fail={"cve_to_cwe": "dunno"}))
    resp = portal["client"].post("/api/tools/cve", json={"text": "x"})
    assert resp.status_code == 502 and "cve_to_cwe" in resp.json()["detail"]


def test_deep_attack_streams(portal):
    resp = portal["client"].post("/api/attack/deep", json={"commands": ["x"]})
    events = [json.loads(line) for line in resp.text.splitlines()]
    assert (
        "".join(e["delta"] for e in events if e["type"] == "reasoning")
        == "Dumps LSASS with comsvcs."
    )
    assert events[-1]["type"] == "result"


def test_off_without_a_model(monkeypatch):
    with TestClient(main.create_app()) as client:
        assert client.get("/api/config").json()["model_enabled"] is False
        a = client.get("/api/alerts/ALR-24071").json()
        assert client.post("/api/triage", json={"alert": a}).status_code == 403
        assert client.post("/api/tools/cve", json={"text": "x"}).status_code == 403
        cat = client.get("/api/adapters").json()
        assert len(cat["items"]) == 23 and all(i["served"] is None for i in cat["items"])
