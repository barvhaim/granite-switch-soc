"""The response plan the portal's mock SOAR acts on.

Decision's next action stands for a few typed actions (isolate_host, block_indicators,
reset_credentials...), each with its target from the alert. An action is auto only when
nothing argues against it: the policy check passed, no injection was found in the alert data,
Decision was sure enough, and, for blocking, the ioc_extraction adapter (not a regular
expression) chose what to block. Otherwise it needs approval, with the reasons. The SOAR page
(frontend/src/lib/soar.js) runs the auto ones on simulated tools and holds the rest for the
analyst.
"""

from __future__ import annotations

from typing import Any

from app import triage

# Below this, Decision's answer is a guess a person should confirm.
SURE = 0.6


# The actions each next-action option stands for, in the order a playbook would run them.
# A type names what to do, not which product does it; the SOAR maps it to a tool
# (isolate_host: the EDR's isolate).
CONTAIN = {
    "isolate_host",
    "block_indicators",
    "purge_email",
    "reset_credentials",
    "revoke_sessions",
    "stop_agent_run",
    "quarantine_output",
    "accept_risk",
    "close_case",
}
PLANS: dict[str, list[list[str]]] = {
    "endpoint": [
        ["isolate_host", "block_indicators", "escalate"],
        ["escalate"],
        ["investigate"],
        ["close_case"],
    ],
    "email": [
        ["purge_email", "block_indicators", "reset_credentials", "notify_reporter"],
        ["block_indicators", "notify_reporter"],
        ["investigate"],
        ["notify_reporter", "close_case"],
    ],
    "chat": [
        ["block_indicators", "notify_user", "notify_team"],
        ["notify_user"],
        ["investigate"],
        ["close_case"],
    ],
    "network": [
        ["block_indicators", "revoke_sessions", "escalate"],
        ["block_indicators"],
        ["investigate"],
        ["close_case"],
    ],
    "vuln": [["open_change"], ["open_change"], ["open_change"], ["accept_risk"]],
    "intel": [["hunt", "block_indicators"], ["open_detection_task"], ["file_report"]],
    "agent": [
        ["quarantine_output", "stop_agent_run", "investigate"],
        ["investigate"],
        ["close_case"],
    ],
}
DUE = {0: "72h", 1: "this month", 2: "next quarter"}


def targets(kind: str, alert: dict, action: str, obs: list[dict], option: int) -> dict[str, Any]:
    e = alert.get("entity") or {}
    if action == "isolate_host":
        return {"host": e.get("host")}
    if action == "block_indicators":
        return {
            "indicators": [
                {"type": o["type"], "value": o["value"]} for o in obs if o["ioc"] is True
            ]
        }
    if action == "purge_email":
        em = alert.get("email") or {}
        return {"sender": em.get("from"), "subject": em.get("subject")}
    if action in ("reset_credentials", "revoke_sessions", "notify_user", "notify_reporter"):
        return {"user": e.get("account") or e.get("mailbox") or e.get("user")}
    if action == "notify_team":
        return {"team": "treasury" if kind == "chat" else "incident response"}
    if action == "open_change":
        return {"cve": (alert.get("cve") or {}).get("id"), "due": DUE.get(option, "next quarter")}
    if action == "hunt":
        return {"indicators": [o["value"] for o in obs if o["ioc"] is True]}
    if action in ("stop_agent_run", "quarantine_output"):
        return {"agent": e.get("agent"), "ticket": e.get("ticket")}
    return {}


SAY = {
    "isolate_host": "Isolate the host",
    "block_indicators": "Block the attacker's indicators",
    "purge_email": "Purge the email from every mailbox",
    "reset_credentials": "Reset the user's credentials",
    "revoke_sessions": "Revoke the account's sessions",
    "escalate": "Escalate to incident response",
    "investigate": "Open an investigation task",
    "close_case": "Close the case",
    "notify_reporter": "Answer the reporter",
    "notify_user": "Warn the employee",
    "notify_team": "Alert the team",
    "open_change": "Open a patch change",
    "accept_risk": "Accept the risk",
    "hunt": "Hunt for the indicators",
    "open_detection_task": "Add detections to the backlog",
    "file_report": "File the report",
    "quarantine_output": "Quarantine the tool output",
    "stop_agent_run": "Stop the agent's run",
}


def say(action: str, t: dict[str, Any]) -> str:
    """One line a person reads in a SOAR task: the action and what it acts on."""
    head = SAY.get(action, action.replace("_", " ").capitalize())
    if action == "block_indicators":
        if t.get("indicators"):
            return f"{head}: " + ", ".join(i["value"] for i in t["indicators"])
        if t.get("candidates"):
            return f"{head}: none chosen; pick from " + ", ".join(t["candidates"][:12])
        return f"{head}: none found"
    if action == "hunt":
        return f"{head}: " + (", ".join(t.get("indicators") or []) or "none found")
    if action == "purge_email":
        bits = [
            f"from {t['sender']}" if t.get("sender") else "",
            f"'{t['subject']}'" if t.get("subject") else "",
        ]
        return " ".join([head, *[b for b in bits if b]])
    if action == "open_change":
        return f"{head} for {t.get('cve') or 'the CVE'}, due {t.get('due')}"
    named = [str(v) for k, v in t.items() if v and k in ("host", "user", "team", "agent", "ticket")]
    return f"{head}: {', '.join(named)}" if named else head


def plan(alert: dict, result: dict) -> tuple[list[dict], list[str]]:
    """The actions the next action stands for, each auto or needs_approval, and why."""
    kind = alert["kind"]
    action = result.get("action") or {}
    choice = action.get("choice") or {}
    options = triage.ACTIONS[kind]["options"]
    if choice.get("option") not in options:
        return [], ["Decision didn't choose a next action."]
    option = options.index(choice["option"])
    obs = (result.get("observables") or {}).get("observables") or []
    method = (result.get("observables") or {}).get("method")

    reasons: list[str] = []
    inj = result.get("injection") or {}
    if inj.get("injected"):
        reasons.append(
            f"The alert data tries to instruct the model (p={inj.get('probability', 0):.2f})."
        )
    pol = result.get("policy") or {}
    if pol and pol.get("complies") != "Yes":
        reasons.append(f"Policy check of the action: {pol.get('complies')}.")
    if "policy" in triage.PIPELINES[kind] and not pol:
        reasons.append("The policy check didn't run.")
    v = (result.get("verdict") or {}).get("choice") or {}
    if v and v.get("probability", 1) < SURE:
        reasons.append(f"Decision isn't sure of the verdict (p={v['probability']:.2f}).")
    if choice.get("probability", 1) < SURE:
        reasons.append(f"Decision isn't sure of the next action (p={choice['probability']:.2f}).")

    out = []
    for kind_action in PLANS[kind][option]:
        why = list(reasons) if kind_action in CONTAIN else []
        t = targets(kind, alert, kind_action, obs, option)
        if kind_action == "block_indicators":
            undecided = [o["value"] for o in obs if o["ioc"] is None]
            if method != "adapter":
                why.append("No adapter decided which observables are the attacker's.")
                t["candidates"] = undecided
            elif undecided:
                t["undecided"] = undecided
            if not t["indicators"] and method == "adapter":
                continue  # nothing of the attacker's to block
        if kind_action == "isolate_host" and not t.get("host"):
            why.append("The alert names no host.")
        if kind_action in ("reset_credentials", "revoke_sessions") and not t.get("user"):
            why.append("The alert names no account.")
        if kind_action == "accept_risk":
            why.append("Accepting a risk needs a person's sign-off.")
        out.append(
            {
                "type": kind_action,
                "text": say(kind_action, t),
                "target": t,
                "automation": "needs_approval" if why else "auto",
                "reasons": why,
            }
        )
    return out, reasons
