"""The SOAR API: reading each SOAR's case, the observables, the response plan and its
approvals, the key, and the page's routes."""

from __future__ import annotations

import json

import pytest
from fastapi.testclient import TestClient

from app import main, observables, soar
from app.settings import get_settings
from tests.fake_switch import CONTRACTS, IOC_CONTRACT, Table, make_switch

SAMPLES = {s["id"]: s for s in json.loads(soar.SAMPLES.read_text())["samples"]}


@pytest.fixture
def api(monkeypatch):
    monkeypatch.setenv("ENDPOINT_URL", "https://endpoint.example")
    monkeypatch.setenv("MODEL_REPO", "owner/switch")
    get_settings.cache_clear()
    state: dict = {}

    def use(table: Table | None = None, ioc: bool = False):
        contracts = {**CONTRACTS, "ioc_extraction": IOC_CONTRACT} if ioc else CONTRACTS
        sw, seen, t = make_switch(table, contracts)
        state.update(sw=sw, seen=seen, table=t)

    use()
    application = main.create_app()
    application.dependency_overrides[main.get_switch] = lambda: state["sw"]
    with TestClient(application) as client:
        state["client"], state["use"] = client, use
        yield state


def triage(api, sample, **extra):
    s = SAMPLES[sample]
    resp = api["client"].post(
        "/api/soar/v1/triage", json={"source": s["source"], "case": s["case"], **extra}
    )
    assert resp.status_code == 200, resp.text
    return resp.json()


# ── Reading the case ──


def test_each_sample_reads_into_its_kind():
    kinds = {k: soar.normalize(s["case"], s["source"])[1] for k, s in SAMPLES.items()}
    assert kinds["thehive-phish"]["kind"] == "email"
    assert kinds["thehive-phish"]["email"]["from"] == "payroll@corp-example-hr.com"
    assert kinds["xsoar-malware"]["kind"] == "endpoint"
    assert "update-office365-cdn.top" in kinds["xsoar-malware"]["commands"][0]
    assert kinds["xsoar-malware"]["entity"]["host"] == "MKT-LT-0217"
    assert kinds["splunk-spray"]["kind"] == "network"
    assert any("45.153.160.2" in e for e in kinds["splunk-spray"]["events"])
    assert kinds["generic-scan"]["kind"] == "network"
    assert kinds["generic-scan"]["approvals"]


def test_source_is_detected_when_not_named():
    for s in SAMPLES.values():
        if s["source"] != "generic":
            assert soar.detect(s["case"]) == s["source"]
    assert soar.detect({"kind": "endpoint", "id": "x"}) == "portal"


def test_severity_reads_numbers_and_words():
    assert [soar.severity(v) for v in (4, 3, "2", 1, "Informational", "High", None)] == [
        "critical",
        "high",
        "medium",
        "low",
        "low",
        "high",
        "medium",
    ]


def test_a_huge_case_is_cut_to_fit():
    case = {
        "title": "big",
        "description": "x",
        "events": [f"event {i} " + "y" * 200 for i in range(400)],
    }
    _, alert = soar.normalize(case, "generic")
    assert len(json.dumps(alert)) <= soar.MAX_ALERT
    assert alert["events"][-1] == "[cut to fit]"


# ── Observables ──


def test_find_refangs_and_keeps_urls_whole():
    text = (
        "C2 at hxxps://evil[.]top/gate.php and 45.153.160[.]2; mail from bad@evil[.]top; "
        "see https://attack.mitre.org/techniques/T1566/ and microsoft.com. "
        "hash " + "a" * 64 + " again 45.153.160.2"
    )
    found = observables.find(text)
    assert [(o["type"], o["value"]) for o in found] == [
        ("url", "https://evil.top/gate.php"),
        ("ip", "45.153.160.2"),
        ("email", "bad@evil.top"),
        ("url", "https://attack.mitre.org/techniques/T1566/"),
        ("domain", "microsoft.com"),
        ("hash", "a" * 64),
    ]


def test_read_flags_each_and_drops_bad_items():
    out = observables.read(
        'sure: {"iocs": [{"type": "url", "value": "hxxp://Evil[.]top/x"}, "junk"],'
        ' "other": [{"type": "domain", "value": "Corp.Example"}, {"type": "ip", "value": 3}]}'
    )
    assert out == [
        {"type": "url", "value": "http://evil.top/x", "ioc": True},
        {"type": "domain", "value": "corp.example", "ioc": False},
    ]


def test_read_keeps_only_real_observables_of_the_alert():
    alert = "Beacon to 91.215.85.20 from c:\\temp\\a.exe; mail from it@globex-sso.live (Mia Lin)"
    out = observables.read(
        json.dumps(
            {
                "iocs": [
                    {"type": "domain", "value": "91.215.85.20"},  # typed wrong: read off the value
                    {"type": "email", "value": "it@globex-sso.live"},
                    {"type": "hash", "value": "c:\\temp\\a.exe"},  # not a hash
                    {"type": "domain", "value": "cdn.example.com"},  # not in the alert
                ],
                "other": [{"type": "email", "value": "Mia Lin"}],
            }
        ),
        alert,
    )
    assert out == [
        {"type": "ip", "value": "91.215.85.20", "ioc": True},
        {"type": "email", "value": "it@globex-sso.live", "ioc": True},
    ]


# ── The run ──


def test_without_the_adapter_nothing_is_blocked_automatically(api):
    out = triage(api, "splunk-spray")
    assert out["kind"] == "network" and out["status"] == "completed"
    assert out["observables"]["method"] == "regex"
    assert all(o["ioc"] is None for o in out["observables"]["items"])
    block = next(a for a in out["response"]["actions"] if a["type"] == "block_indicators")
    assert block["automation"] == "needs_approval"
    assert block["target"]["indicators"] == []
    assert "45.153.160.2" in block["target"]["candidates"]
    assert "No adapter decided which observables are the attacker's." in block["reasons"]
    step = next(s for s in out["steps"] if s["step"] == "observables")
    assert step["status"] == "completed" and step["adapters"] == ["ioc_extraction"]


def test_with_the_adapter_only_the_attackers_are_blocked(api):
    api["use"](Table(policy="Yes"), ioc=True)
    out = triage(api, "splunk-spray")
    assert out["observables"]["method"] == "adapter"
    items = {o["value"]: o["ioc"] for o in out["observables"]["items"]}
    assert items["45.153.160.2"] is True and items["d.ferreira@corp.example"] is False
    # In the case but not in the adapter's answer: listed, decided by nobody.
    assert items["84.17.40.22"] is None
    actions = {a["type"]: a for a in out["response"]["actions"]}
    assert actions["block_indicators"]["target"]["indicators"] == [
        {"type": "ip", "value": "45.153.160.2"}
    ]
    assert actions["block_indicators"]["automation"] == "auto"
    assert actions["escalate"]["automation"] == "auto"
    assert out["response"]["automation"] == "auto"
    assert "granite:verdict:malicious" in out["tags"]
    called = [(b.get("chat_template_kwargs") or {}).get("adapter_name") for b in api["seen"]]
    assert "ioc_extraction" in called


def test_a_failed_policy_check_holds_the_containment(api):
    api["use"](Table(policy="No"), ioc=True)
    out = triage(api, "xsoar-malware")
    actions = {a["type"]: a for a in out["response"]["actions"]}
    assert actions["isolate_host"]["target"] == {"host": "MKT-LT-0217"}
    assert actions["isolate_host"]["automation"] == "needs_approval"
    assert "Policy check of the action: No." in actions["isolate_host"]["reasons"]
    assert actions["escalate"]["automation"] == "auto"
    assert "granite:needs-approval" in out["tags"] and "attack:T1003.001" in out["tags"]


def test_an_injection_holds_everything_and_is_tagged(api):
    api["use"](Table(policy="Yes", injected=True, p_injected=0.97), ioc=True)
    out = triage(api, "thehive-phish")
    assert out["injection"] == {"detected": True, "probability": 0.97}
    assert "granite:prompt-injection" in out["tags"]
    contain = [a for a in out["response"]["actions"] if a["type"] in soar.CONTAIN]
    assert contain and all(a["automation"] == "needs_approval" for a in contain)


def test_an_unsure_decision_needs_approval(api):
    api["use"](Table(policy="Yes", decision={"A": 0.45, "B": 0.35, "C": 0.2}), ioc=True)
    out = triage(api, "splunk-spray")
    assert out["response"]["automation"] == "needs_approval"
    assert any("isn't sure" in r for r in out["response"]["reasons"])


def test_an_endpoint_outage_is_an_answer_not_a_500(api):
    api["use"](Table(status=401))
    out = triage(api, "generic-scan")
    assert out["status"] == "error" and out["error"]
    assert out["response"]["actions"] == []


# ── The key, and the page ──


def test_the_key_is_required_when_set(api, monkeypatch):
    monkeypatch.setenv("SOAR_API_KEY", "k3y")
    get_settings.cache_clear()
    c = api["client"]
    case = {"source": "generic", "case": SAMPLES["generic-scan"]["case"]}
    assert c.post("/api/soar/v1/triage", json=case).status_code == 401
    assert (
        c.post(
            "/api/soar/v1/triage", json=case, headers={"Authorization": "Bearer nope"}
        ).status_code
        == 401
    )
    ok = c.post("/api/soar/v1/triage", json=case, headers={"Authorization": "Bearer k3y"})
    assert ok.status_code == 200
    assert (
        c.get("/api/soar/v1/health", headers={"Authorization": "Bearer k3y"}).json()["auth"]
        == "bearer"
    )
    # The page sees a SOAR's case as an id and an outcome only.
    item = c.get("/api/soar/activity").json()["items"][0]
    assert item["case_id"] == "TINES-3310" and "response" not in item and "title" not in item


def test_the_page_runs_a_sample_and_shows_it(api):
    c = api["client"]
    assert {s["id"] for s in c.get("/api/soar/samples").json()["samples"]} == set(SAMPLES)
    out = c.post("/api/soar/try", json={"sample": "xsoar-malware"}).json()
    assert out["case_id"] == "XSOAR-7781" and out["source"] == "xsoar"
    item = c.get("/api/soar/activity").json()["items"][0]
    assert item["demo"] is True and item["response"]["case_id"] == "XSOAR-7781"
    assert c.post("/api/soar/try", json={"sample": "nope"}).status_code == 404


def test_normalize_is_a_dry_run(api):
    s = SAMPLES["thehive-phish"]
    out = api["client"].post("/api/soar/v1/normalize", json={"case": s["case"]}).json()
    assert out["source"] == "thehive" and out["alert"]["kind"] == "email"
    assert out["pipeline"][:2] == ["injection", "observables"]
    assert api["seen"] == []


def test_thehive_email_reads_the_reporter_as_the_mailbox():
    alert = soar.from_thehive(SAMPLES["thehive-phish"]["case"])
    assert alert["email"]["from"] == "payroll@corp-example-hr.com"
    assert alert["email"]["to"] == alert["entity"]["mailbox"] == "r.alvarez@corp.example"


def test_each_action_says_what_it_acts_on(api):
    api["use"](Table(policy="Yes"), ioc=True)
    out = triage(api, "splunk-spray")
    text = {a["type"]: a["text"] for a in out["response"]["actions"]}
    assert text["block_indicators"] == "Block the attacker's indicators: 45.153.160.2"
    assert text["revoke_sessions"] == "Revoke the account's sessions: d.ferreira@corp.example"


def test_an_account_action_without_an_account_needs_approval(api):
    api["use"](Table(policy="Yes"), ioc=True)
    out = triage(api, "generic-scan")
    revoke = next(a for a in out["response"]["actions"] if a["type"] == "revoke_sessions")
    assert revoke["target"] == {"user": None}
    assert revoke["automation"] == "needs_approval"
    assert "The alert names no account." in revoke["reasons"]


def test_ioc_extraction_reads_the_approvals_and_injection_does_not(api):
    api["use"](Table(policy="Yes"), ioc=True)
    triage(api, "generic-scan")
    sent = {
        (b.get("chat_template_kwargs") or {}).get("adapter_name"): json.dumps(b["messages"])
        for b in api["seen"]
    }
    assert "CHG-8812" in sent["ioc_extraction"]
    assert "CHG-8812" not in sent["tool_output_injection"]
