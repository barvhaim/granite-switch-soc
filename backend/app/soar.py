"""The portal as a step in a SOAR playbook: /api/soar/v1.

A SOAR (TheHive and Cortex, Cortex XSOAR, Splunk SOAR, QRadar SOAR, Shuffle, Tines, Sentinel)
sends a case as it holds it. This module reads TheHive's alerts and cases, XSOAR's incidents,
Splunk SOAR's containers with their artifacts, or the portal's own alert shape, into one alert,
runs the alert's triage pipeline, and answers in the terms a playbook acts on:

  verdict and next action, each with its probability
  observables, each flagged ioc true, false or null (null: nothing decided it)
  a response plan: typed actions with their targets, each marked auto or needs_approval
  tags for the case, the case note, and every step with the adapter that ran it

An action is auto only when nothing argues against it: the policy check passed, no injection
was found in the alert data, Decision was sure enough, and, for blocking, the ioc_extraction
adapter (not a regular expression) chose what to block. Otherwise it needs approval, with the
reasons. The playbook decides what auto means; this service never acts itself.

Calls need `Authorization: Bearer <SOAR_API_KEY>` when SOAR_API_KEY is set.
"""

from __future__ import annotations

import hmac
import json
import re
import time
from collections import deque
from datetime import UTC, datetime
from pathlib import Path
from typing import Annotated, Any, Literal

from fastapi import APIRouter, Depends, Header, HTTPException, Request
from pydantic import BaseModel, Field, ValidationError

from app import observables, triage
from app.settings import Settings, get_settings

SOURCES = ("portal", "thehive", "xsoar", "splunk_soar", "generic")
SAMPLES = Path(__file__).resolve().parent / "data" / "soar_samples.json"
# Below this, Decision's answer is a guess a person should confirm.
SURE = 0.6
ACTIVITY_SIZE = 50


# ── Reading a SOAR's case into the portal's alert ──

SEVERITY_NUM = {0: "low", 1: "low", 2: "medium", 3: "high", 4: "critical"}
SEVERITIES = ("critical", "high", "medium", "low")
MAX_ALERT = 19000


def severity(value: Any) -> str:
    if isinstance(value, int | float):
        return SEVERITY_NUM.get(int(round(value)), "medium")
    v = str(value or "").strip().lower()
    if v.isdigit():
        return SEVERITY_NUM.get(int(v), "medium")
    return {"informational": "low", "info": "low", "moderate": "medium", "severe": "high"}.get(
        v, v if v in SEVERITIES else "medium"
    )


def code_blocks(text: str) -> list[str]:
    """Command lines from a Markdown description: fenced blocks, one command per line."""
    out = []
    for block in re.findall(r"```[a-z]*\n(.*?)```", text or "", re.S):
        out += [line.strip() for line in block.splitlines() if line.strip()]
    return out


def flat(d: Any, prefix: str = "") -> dict[str, Any]:
    """Nested dicts as one level, keys lowercased, for finding a field wherever a SOAR put it."""
    out: dict[str, Any] = {}
    if isinstance(d, dict):
        for k, v in d.items():
            key = f"{prefix}{str(k).lower()}"
            if isinstance(v, dict):
                out.update(flat(v, key + "."))
            out[key] = v
            out.setdefault(str(k).lower(), v)
    return out


def first(f: dict[str, Any], *names: str) -> Any:
    for n in names:
        v = f.get(n)
        if v not in (None, "", [], {}):
            return v
    return None


def build(fields: dict[str, Any]) -> dict[str, Any]:
    """An alert in the portal's shape from the fields a SOAR gave, its kind inferred from what
    is there when the SOAR didn't name one."""
    a = {k: v for k, v in fields.items() if v not in (None, "", [], {})}
    a["id"] = str(a.get("id") or f"SOAR-{int(time.time())}")
    a.setdefault("title", "Case from a SOAR")
    a["severity"] = severity(a.get("severity"))
    a.setdefault("time", datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ"))
    a.setdefault("entity", {})
    a.setdefault("approvals", [])
    if a.get("kind") not in triage.PIPELINES:
        a["kind"] = infer_kind(a)
    if a["kind"] == "network" and not a.get("events"):
        a["events"] = [x for x in str(a.get("summary") or a["title"]).splitlines() if x.strip()]
    return fit(a)


def fit(a: dict[str, Any]) -> dict[str, Any]:
    """Under the triage's size limit: the raw event goes first, then the longest lists and
    strings are cut, each cut marked."""
    if len(json.dumps(a, ensure_ascii=False)) <= MAX_ALERT:
        return a
    a.pop("raw", None)
    for key in ("events", "commands"):
        while len(json.dumps(a, ensure_ascii=False)) > MAX_ALERT and len(a.get(key) or []) > 3:
            a[key] = a[key][: len(a[key]) // 2] + ["[cut to fit]"]
    for path in (
        ("email", "body"),
        ("report", "text"),
        ("tool", "output"),
        ("conversation",),
        ("summary",),
    ):
        over = len(json.dumps(a, ensure_ascii=False)) - MAX_ALERT
        if over <= 0:
            break
        holder = a
        for k in path[:-1]:
            holder = holder.get(k) or {}
        text = holder.get(path[-1])
        if isinstance(text, str) and len(text) > over + 200:
            holder[path[-1]] = text[: len(text) - over - 100] + " [cut to fit]"
    return a


def infer_kind(a: dict[str, Any]) -> str:
    e = a.get("email") or {}
    if e.get("from") or e.get("body"):
        return "email"
    if a.get("commands"):
        return "endpoint"
    if (a.get("cve") or {}).get("description"):
        return "vuln"
    if a.get("conversation"):
        return "chat"
    if (a.get("tool") or {}).get("output"):
        return "agent"
    if (a.get("report") or {}).get("text"):
        return "intel"
    return "network"


ADDR = re.compile(r"[\w.+-]+@[\w-]+(?:\.[\w-]+)+")


def mail_headers(text: str) -> dict[str, str]:
    """From and To addresses in a pasted email or a report line, when the text has them."""
    found: dict[str, str] = {}
    for line in text.splitlines()[:40]:
        low = line.strip().lower()
        for key, starts in (("from", ("from:",)), ("to", ("to:", "reported by"))):
            if key not in found and low.startswith(starts):
                m = ADDR.search(line)
                if m:
                    found[key] = m.group(0)
    return found


def from_thehive(p: dict[str, Any]) -> dict[str, Any]:
    """A TheHive 5 alert or case, with its observables when the SOAR sent them."""
    desc = p.get("description") or ""
    obs = p.get("observables") or p.get("artifacts") or []
    by_type: dict[str, list[str]] = {}
    for o in obs:
        if isinstance(o, dict) and o.get("data") is not None:
            by_type.setdefault(str(o.get("dataType", "other")).lower(), []).append(str(o["data"]))
    tags = [str(t).lower() for t in p.get("tags") or []]
    fields: dict[str, Any] = {
        "id": p.get("sourceRef")
        or p.get("_id")
        or (f"#{p['number']}" if p.get("number") else None),
        "title": p.get("title"),
        "severity": p.get("severity"),
        "source": "TheHive" + (f" ({p['source']})" if p.get("source") else ""),
        "rule": p.get("type"),
        "summary": desc.split("\n\n")[0][:600] if desc else None,
        "entity": {
            k: v
            for k, v in {
                "host": (by_type.get("hostname") or [None])[0],
                "user": (by_type.get("username") or [None])[0],
            }.items()
            if v
        },
        "raw": {
            "tags": p.get("tags"),
            "customFields": p.get("customFields"),
            "observables": obs[:40],
        },
    }
    commands = code_blocks(desc)
    if "phishing" in tags or by_type.get("mail-subject") or by_type.get("mail"):
        head = mail_headers(desc)
        if head.get("to"):
            fields["entity"]["mailbox"] = head["to"]
        fields["email"] = {
            "from": head.get("from") or (by_type.get("mail") or [None])[0],
            "subject": (by_type.get("mail-subject") or [p.get("title")])[0],
            "body": desc,
            "urls": by_type.get("url", []),
        }
        if head.get("to"):
            fields["email"]["to"] = head["to"]
    elif commands:
        fields["commands"] = commands
    else:
        fields["events"] = [x for x in desc.splitlines() if x.strip()][:40] or [
            p.get("title") or ""
        ]
        if obs:
            fields["events"].append(
                "Observables: " + "; ".join(f"{k}: {', '.join(v[:10])}" for k, v in by_type.items())
            )
    return build(fields)


def from_xsoar(p: dict[str, Any]) -> dict[str, Any]:
    """A Cortex XSOAR incident: its name, type, severity, details, labels and CustomFields."""
    inc = p.get("incident") or p
    f = flat(inc.get("CustomFields") or inc.get("customFields") or {})
    for label in inc.get("labels") or []:
        if isinstance(label, dict) and label.get("type"):
            f.setdefault(str(label["type"]).lower(), label.get("value"))
    details = inc.get("details") or ""
    itype = str(inc.get("type") or "").lower()
    fields: dict[str, Any] = {
        "id": f"XSOAR-{inc['id']}" if inc.get("id") else None,
        "title": inc.get("name"),
        "severity": inc.get("severity"),
        "source": "Cortex XSOAR" + (f" ({inc['sourceBrand']})" if inc.get("sourceBrand") else ""),
        "rule": inc.get("type"),
        "time": inc.get("occurred"),
        "summary": details[:600] or None,
        "entity": {
            k: v
            for k, v in {
                "host": first(f, "hostname", "devicename", "host"),
                "user": first(f, "username", "user", "accountname"),
                "process": first(f, "processname"),
                "parent": first(f, "parentprocessname"),
                "mailbox": first(f, "emailto", "reporteremailaddress"),
            }.items()
            if v
        },
        "raw": {
            "type": inc.get("type"),
            "labels": inc.get("labels"),
            "CustomFields": inc.get("CustomFields"),
        },
    }
    cmd = first(f, "commandline", "processcmd", "processcommandline", "cmdline")
    cve = first(f, "cve", "cveid", "cvelist")
    if "phish" in itype or first(f, "emailfrom", "emailbody"):
        fields["email"] = {
            "from": first(f, "emailfrom", "emailsender"),
            "to": first(f, "emailto"),
            "subject": first(f, "emailsubject") or inc.get("name"),
            "body": first(f, "emailbody", "emailbodyhtml") or details,
            "urls": [u for u in re.findall(r"https?://\S+", str(first(f, "emailbody") or details))],
        }
    elif cmd:
        fields["commands"] = [
            str(c) for c in (cmd if isinstance(cmd, list) else str(cmd).splitlines())
        ]
    elif cve:
        fields["cve"] = {
            "id": str(cve if not isinstance(cve, list) else cve[0]),
            "description": details,
            "product": first(f, "product", "affectedproduct") or "?",
            "fixed_in": "?",
        }
    else:
        fields["events"] = [x for x in details.splitlines() if x.strip()][:40] or [
            inc.get("name") or ""
        ]
    return build(fields)


def from_splunk_soar(p: dict[str, Any]) -> dict[str, Any]:
    """A Splunk SOAR container with its artifacts' CEF fields."""
    c = p.get("container") or p
    arts = p.get("artifacts") or c.get("artifacts") or []
    cef: dict[str, Any] = {}
    for art in arts:
        for k, v in ((art or {}).get("cef") or {}).items():
            cef.setdefault(str(k).lower(), v)
    fields: dict[str, Any] = {
        "id": f"SPLUNK-{c['id']}" if c.get("id") else None,
        "title": c.get("name"),
        "severity": c.get("severity"),
        "source": "Splunk SOAR" + (f" ({c['label']})" if c.get("label") else ""),
        "rule": c.get("label"),
        "summary": (c.get("description") or "")[:600] or None,
        "entity": {
            k: v
            for k, v in {
                "host": first(cef, "destinationhostname", "devicehostname", "sourcehostname"),
                "user": first(cef, "destinationusername", "sourceusername", "suser", "duser"),
                "process": first(cef, "destinationprocessname", "sourceprocessname"),
            }.items()
            if v
        },
        "raw": {
            "label": c.get("label"),
            "artifacts": [{"name": a.get("name"), "cef": a.get("cef")} for a in arts[:20]],
        },
    }
    cmd = first(cef, "commandline", "cmdline", "process_command_line")
    if first(cef, "fromemail", "emailheaders", "emailsubject"):
        fields["email"] = {
            "from": first(cef, "fromemail"),
            "to": first(cef, "toemail"),
            "subject": first(cef, "emailsubject") or c.get("name"),
            "body": first(cef, "bodytext", "emailbody", "body") or c.get("description") or "",
            "urls": [first(cef, "requesturl")] if first(cef, "requesturl") else [],
        }
    elif cmd:
        fields["commands"] = [str(cmd)]
    else:
        fields["events"] = [
            f"{a.get('name') or 'artifact'}: "
            + " ".join(f"{k}={v}" for k, v in (a.get("cef") or {}).items())
            for a in arts[:40]
        ] or [c.get("description") or c.get("name") or ""]
    return build(fields)


def detect(payload: dict[str, Any]) -> str:
    if payload.get("kind") in triage.PIPELINES:
        return "portal"
    if (
        "CustomFields" in payload
        or "incident" in payload
        or ("labels" in payload and "rawJSON" in payload)
    ):
        return "xsoar"
    if "container" in payload or any(
        isinstance(a, dict) and "cef" in a for a in payload.get("artifacts") or []
    ):
        return "splunk_soar"
    if "_id" in payload or "_type" in payload or "observables" in payload or "sourceRef" in payload:
        return "thehive"
    return "generic"


def normalize(payload: dict[str, Any], source: str | None = None) -> tuple[str, dict[str, Any]]:
    source = source or detect(payload)
    if source == "portal":
        return source, build(payload)
    if source == "thehive":
        return source, from_thehive(payload)
    if source == "xsoar":
        return source, from_xsoar(payload)
    if source == "splunk_soar":
        return source, from_splunk_soar(payload)
    # Anything else: the fields the portal knows, by name, and the rest as the raw event.
    known = {
        "id",
        "kind",
        "title",
        "severity",
        "source",
        "rule",
        "time",
        "summary",
        "entity",
        "asset",
        "approvals",
        "commands",
        "email",
        "conversation",
        "cve",
        "report",
        "tool",
        "events",
    }
    fields = {k: v for k, v in payload.items() if k in known}
    fields.setdefault("summary", payload.get("description"))
    rest = {k: v for k, v in payload.items() if k not in known}
    if rest:
        fields["raw"] = rest
    return "generic", build(fields)


# ── The response plan ──

# The actions each next-action option stands for, in the order a playbook would run them.
# A type names what to do, not which product does it; the playbook maps it to its own
# integration (isolate_host: Defender's, CrowdStrike's or SentinelOne's isolate).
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


def tags(alert: dict, result: dict, actions: list[dict]) -> list[str]:
    out = []
    if key := (result.get("verdict") or {}).get("key"):
        out.append(f"granite:verdict:{key}")
    if (result.get("injection") or {}).get("injected"):
        out.append("granite:prompt-injection")
    if (t := result.get("technique")) and t.get("technique", {}).get("id"):
        out.append(f"attack:{t['technique']['id']}")
    for t in (result.get("techniques") or {}).get("techniques") or []:
        if t.get("id"):
            out.append(f"attack:{t['id']}")
    if any(a["automation"] == "needs_approval" for a in actions):
        out.append("granite:needs-approval")
    return list(dict.fromkeys(out))


def answer(source: str, alert: dict, events: list[dict], started: float) -> dict[str, Any]:
    """The run, as a playbook reads it."""
    result = next((e for e in events if e["type"] == "result"), {})
    error = next((e for e in events if e["type"] == "error"), None)
    steps = {}
    for e in events:
        if e["type"] == "step" and e.get("status") != "running":
            steps[e["step"]] = {
                "step": e["step"],
                "title": triage.STEPS[e["step"]]["title"],
                "adapters": e["adapters"],
                "status": e["status"],
                **({"reason": e["reason"]} if e.get("reason") else {}),
                **({"duration_ms": e["duration_ms"]} if "duration_ms" in e else {}),
            }
    actions, reasons = plan(alert, result) if result else ([], [])
    v = result.get("verdict") or {}
    act = (result.get("action") or {}).get("choice")
    pol = result.get("policy")
    obs = result.get("observables") or {}
    t = result.get("technique") or {}
    return {
        "case_id": alert["id"],
        "source": source,
        "kind": alert["kind"],
        "status": "error" if error else "completed",
        **({"error": error.get("message")} if error else {}),
        "verdict": {
            "key": v.get("key"),
            "label": v["choice"]["option"],
            "probability": round(v["choice"]["probability"], 4),
            "options": {c["option"]: round(c["probability"], 4) for c in v.get("choices", [])},
        }
        if v
        else None,
        "next_action": {"label": act["option"], "probability": round(act["probability"], 4)}
        if act
        else None,
        "policy": {
            "complies": pol["complies"],
            "probabilities": {k: round(v, 4) for k, v in (pol.get("probabilities") or {}).items()},
        }
        if pol
        else None,
        "injection": {
            "detected": result["injection"]["injected"],
            "probability": round(result["injection"]["probability"], 4),
        }
        if result.get("injection")
        else None,
        "observables": {"method": obs.get("method"), "items": obs.get("observables", [])}
        if obs
        else None,
        "techniques": ([t["technique"]] if t.get("technique") else [])
        + list((result.get("techniques") or {}).get("techniques") or []),
        "response": {
            "actions": actions,
            "reasons": reasons,
            "automation": "needs_approval"
            if any(a["automation"] == "needs_approval" for a in actions)
            else "auto",
        },
        "tags": tags(alert, result, actions) if result else [],
        "note": result.get("note_corrected") or result.get("note"),
        "steps": list(steps.values()),
        "duration_ms": round((time.perf_counter() - started) * 1000),
    }


# ── The routes ──


class TriageIn(BaseModel):
    source: Literal["portal", "thehive", "xsoar", "splunk_soar", "generic"] | None = None
    case: dict[str, Any] = Field(description="The case or alert, as the SOAR holds it.")
    checks: dict[str, bool] | None = None
    policy: str = Field(default=triage.DEFAULT_POLICY, min_length=1, max_length=4000)


class ObservablesIn(BaseModel):
    text: str = Field(min_length=1, max_length=20000)


def require_key(
    s: Annotated[Settings, Depends(get_settings)],
    authorization: Annotated[str | None, Header()] = None,
) -> None:
    if not s.soar_api_key:
        return
    given = (authorization or "").removeprefix("Bearer ").strip()
    if not hmac.compare_digest(given.encode(), s.soar_api_key.encode()):
        raise HTTPException(401, detail="Send Authorization: Bearer <SOAR_API_KEY>.")


def log(request: Request, entry: dict[str, Any]) -> None:
    feed: deque = request.app.state.soar_activity
    feed.appendleft({"at": datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ"), **entry})


async def run_case(sw, body: TriageIn, request: Request, demo: bool) -> dict[str, Any]:
    started = time.perf_counter()
    source, alert = normalize(body.case, body.source)
    try:
        req = triage.TriageRequest(alert=alert, checks=body.checks, policy=body.policy)
    except ValidationError as error:
        raise HTTPException(422, detail=json.loads(error.json(include_url=False))) from None
    events: list[dict] = []

    async def emit(event: dict) -> None:
        events.append(event)

    try:
        await triage.run(sw, req, emit)
    except Exception as error:  # the run's own failure, answered so a playbook can branch on it
        events.append({"type": "error", "message": triage.explain(error)})
    out = answer(source, alert, events, started)
    log(
        request,
        {
            "case_id": out["case_id"],
            "source": source,
            "kind": out["kind"],
            "status": out["status"],
            "verdict": (out["verdict"] or {}).get("key"),
            "next_action": (out["next_action"] or {}).get("label"),
            "automation": out["response"]["automation"],
            "duration_ms": out["duration_ms"],
            "observables": observables.counts((out["observables"] or {}).get("items") or []),
            "title": alert.get("title"),
            "demo": demo,
            "alert": alert,
            "response": out,
        },
    )
    return out


def router(get_switch) -> APIRouter:
    r = APIRouter(prefix="/api/soar/v1", tags=["SOAR"], dependencies=[Depends(require_key)])

    @r.get("/health")
    def health(s: Annotated[Settings, Depends(get_settings)]) -> dict[str, Any]:
        return {
            "status": "ok",
            "model_enabled": s.model_enabled,
            "auth": "bearer" if s.soar_api_key else "none",
            "sources": list(SOURCES),
            "kinds": list(triage.PIPELINES),
        }

    @r.post("/normalize")
    def normalize_case(body: TriageIn) -> dict[str, Any]:
        """The alert the portal would triage, without calling the model."""
        source, alert = normalize(body.case, body.source)
        return {"source": source, "alert": alert, "pipeline": triage.PIPELINES[alert["kind"]]}

    @r.post("/triage")
    async def triage_case(
        body: TriageIn,
        request: Request,
        sw: Any = Depends(get_switch),  # noqa: B008
    ) -> dict[str, Any]:
        """The case through its kind's pipeline, answered once it ends."""
        return await run_case(sw, body, request, demo=False)

    @r.post("/observables")
    async def case_observables(
        body: ObservablesIn,
        sw: Any = Depends(get_switch),  # noqa: B008
    ) -> dict[str, Any]:
        """Text in (an email, a log excerpt, a report); its observables out, each flagged."""
        await sw.ready()
        out = await observables.extract(sw, body.text)
        return {k: v for k, v in out.items() if k != "trace"}

    @r.get("/activity")
    def activity(request: Request) -> dict[str, Any]:
        return {"items": list(request.app.state.soar_activity)}

    return r


class TryIn(BaseModel):
    sample: str


def page_router(get_switch) -> APIRouter:
    """What the portal's SOAR page reads, without the key: the samples, a run of one, and the
    activity. A SOAR's own cases show as ids and outcomes only when a key is set, since the
    page has no login."""
    r = APIRouter(prefix="/api/soar", tags=["SOAR page"])

    @r.get("/samples")
    def samples() -> dict[str, Any]:
        return json.loads(SAMPLES.read_text())

    @r.post("/try")
    async def try_sample(
        body: TryIn,
        request: Request,
        sw: Any = Depends(get_switch),  # noqa: B008
    ) -> dict[str, Any]:
        found = next(
            (x for x in json.loads(SAMPLES.read_text())["samples"] if x["id"] == body.sample), None
        )
        if not found:
            raise HTTPException(404, detail="No such sample.")
        return await run_case(
            sw, TriageIn(source=found["source"], case=found["case"]), request, demo=True
        )

    @r.get("/activity")
    def activity(request: Request, s: Annotated[Settings, Depends(get_settings)]) -> dict[str, Any]:
        private = {"title", "alert", "response", "next_action"}
        items = [
            e
            if e.get("demo") or not s.soar_api_key
            else {k: v for k, v in e.items() if k not in private}
            for e in request.app.state.soar_activity
        ]
        return {"items": items, "auth": "bearer" if s.soar_api_key else "none"}

    return r


def init(app) -> None:
    app.state.soar_activity = deque(maxlen=ACTIVITY_SIZE)
