"""The response plan the mock SOAR acts on, and the observables it blocks: each action auto or
needs approval, with the reasons, from a triage of a queue alert."""

from __future__ import annotations

import json

import pytest
from fastapi.testclient import TestClient

from app import main, observables, soar
from app.settings import get_settings
from tests.fake_switch import CONTRACTS, IOC_CONTRACT, Table, make_switch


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


def triage(api, alert_id):
    """The queue alert's triage, as the result event and its steps."""
    c = api["client"]
    resp = c.post("/api/triage", json={"alert": c.get(f"/api/alerts/{alert_id}").json()})
    assert resp.status_code == 200, resp.text
    events = [json.loads(line) for line in resp.text.splitlines()]
    result = next(e for e in events if e["type"] == "result")
    steps = {e["step"]: e for e in events if e["type"] == "step" and e["status"] != "running"}
    return result, steps


def actions(result):
    return {a["type"]: a for a in result["response"]["actions"]}


# ── The observables ──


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


# ── The response plan ──


def test_without_the_adapter_nothing_is_blocked_automatically(api):
    result, steps = triage(api, "ALR-24081")
    assert result["observables"]["method"] == "regex"
    assert all(o["ioc"] is None for o in result["observables"]["observables"])
    block = actions(result)["block_indicators"]
    assert block["automation"] == "needs_approval"
    assert block["target"]["indicators"] == []
    assert "45.153.160.2" in block["target"]["candidates"]
    assert "No adapter decided which observables are the attacker's." in block["reasons"]
    assert steps["observables"]["adapters"] == ["ioc_extraction"]


def test_with_the_adapter_only_the_attackers_are_blocked(api):
    api["use"](Table(policy="Yes"), ioc=True)
    result, _ = triage(api, "ALR-24081")
    assert result["observables"]["method"] == "adapter"
    items = {o["value"]: o["ioc"] for o in result["observables"]["observables"]}
    assert items["45.153.160.2"] is True and items["d.ferreira@corp.example"] is False
    plan = actions(result)
    assert plan["block_indicators"]["target"]["indicators"] == [
        {"type": "ip", "value": "45.153.160.2"}
    ]
    assert plan["block_indicators"]["automation"] == "auto"
    called = [(b.get("chat_template_kwargs") or {}).get("adapter_name") for b in api["seen"]]
    assert "ioc_extraction" in called


def test_a_failed_policy_check_holds_the_containment(api):
    api["use"](Table(policy="No"), ioc=True)
    result, _ = triage(api, "ALR-24071")
    plan = actions(result)
    assert plan["isolate_host"]["target"] == {"host": "FIN-WS-0142"}
    assert plan["isolate_host"]["automation"] == "needs_approval"
    assert "Policy check of the action: No." in plan["isolate_host"]["reasons"]
    assert plan["escalate"]["automation"] == "auto"


def test_an_injection_holds_every_containment(api):
    api["use"](Table(policy="Yes", injected=True, p_injected=0.97), ioc=True)
    result, _ = triage(api, "ALR-24059")
    contain = [a for a in result["response"]["actions"] if a["type"] in soar.CONTAIN]
    assert contain and all(a["automation"] == "needs_approval" for a in contain)
    assert any("tries to instruct the model" in r for r in result["response"]["reasons"])


def test_an_unsure_decision_needs_approval(api):
    api["use"](Table(policy="Yes", decision={"A": 0.45, "B": 0.35, "C": 0.2}), ioc=True)
    result, _ = triage(api, "ALR-24081")
    assert any(a["automation"] == "needs_approval" for a in result["response"]["actions"])
    assert any("isn't sure" in r for r in result["response"]["reasons"])


def test_each_action_says_what_it_acts_on(api):
    api["use"](Table(policy="Yes"), ioc=True)
    result, _ = triage(api, "ALR-24081")
    text = {a["type"]: a["text"] for a in result["response"]["actions"]}
    assert text["block_indicators"] == "Block the attacker's indicators: 45.153.160.2"
    assert text["revoke_sessions"] == "Revoke the account's sessions: d.ferreira@corp.example"


def test_an_account_action_without_an_account_needs_approval(api):
    api["use"](Table(policy="Yes"), ioc=True)
    result, _ = triage(api, "ALR-24083")
    revoke = actions(result)["revoke_sessions"]
    assert revoke["target"] == {"user": None}
    assert revoke["automation"] == "needs_approval"
    assert "The alert names no account." in revoke["reasons"]


def test_ioc_extraction_reads_the_approvals_and_injection_does_not(api):
    api["use"](Table(policy="Yes"), ioc=True)
    triage(api, "ALR-24083")
    sent = {
        (b.get("chat_template_kwargs") or {}).get("adapter_name"): json.dumps(b["messages"])
        for b in api["seen"]
    }
    approval = "approved by the CISO"  # ALR-24083's approval, in no other field
    assert approval in sent["ioc_extraction"]
    assert approval not in sent["tool_output_injection"]
