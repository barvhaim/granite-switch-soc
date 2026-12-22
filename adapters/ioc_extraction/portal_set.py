"""The portal's own inputs, hand-labeled: every queue alert with an observables step, rendered
exactly as the observables step sends it (triage.evidence with context). This is the
deployment check: the text the adapter reads in the portal. Alerts without observables are
kept; the right answer for them is two empty lists.

Four more rows (soar-*) are cases as TheHive, XSOAR, Splunk SOAR and a plain webhook hold
them, read into the portal's shape by readers the portal no longer has. Their text is kept as
it was scored, from portal.jsonl itself.

    cd backend && uv run python ../adapters/ioc_extraction/portal_set.py   # writes portal.jsonl
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
sys.path[:0] = [str(ROOT / "backend"), str(HERE)]

from app import triage  # noqa: E402
from generate import check  # noqa: E402


def I(t, v):
    return {"type": t, "value": v}


# id -> (iocs, other). Labels follow the generator's convention: the attacker's (block, hunt)
# against everything else, a domain on its own only where the text writes it on its own.
LABELS = {
    "portal-ALR-24071": ([], []),
    "portal-ALR-24068": ([I("url", "https://cdn-sync.net/a.ps1")], []),
    "portal-ALR-24066": ([], []),
    "portal-ALR-24074": ([I("url", "http://45.95.147.12/k.sh"), I("ip", "45.95.147.12")], []),
    "portal-ALR-24059": ([I("email", "no-reply@corp-example-support.com"),
                          I("url", "https://corp-example-support.com/m365/verify?u=l.chen"),
                          I("domain", "corp-example-support.com")],
                         [I("email", "l.chen@corp.example")]),
    "portal-ALR-24055": ([], [I("email", "p.novak@corp.example"), I("email", "benefits@corp.example"),
                              I("email", "all-staff@corp.example"), I("domain", "corp.example")]),
    "portal-ALR-24062": ([], []),
    "portal-ALR-24040": ([], []),
    "portal-ALR-24077": ([], []),
    "portal-ALR-24081": ([I("ip", "185.220.101.47"), I("ip", "45.153.160.2")],
                         [I("email", "d.ferreira@corp.example"), I("domain", "vpn.corp.example"),
                          I("ip", "84.17.40.22"), I("ip", "10.60.12.41"), I("ip", "10.10.1.5"),
                          I("ip", "81.149.22.170")]),
    "portal-ALR-24083": ([], [I("domain", "www.corp.example"), I("ip", "84.17.40.30"),
                              I("ip", "64.39.96.133"), I("ip", "64.39.99.12")]),
    "soar-thehive-phish": ([I("email", "payroll@corp-example-hr.com"),
                            I("url", "https://corp-example-hr.com/sso/login?next=/statements/q4")],
                           [I("email", "r.alvarez@corp.example"), I("email", "hr@corp.example"),
                            I("domain", "corp.example")]),
    "soar-xsoar-malware": ([I("url", "http://update-office365-cdn.top/s/q.ps1"),
                            I("hash", "4b1c0e9f2d7a5e6c3b8a9d0f1e2c3b4a5d6e7f8091a2b3c4d5e6f708192a3b4c")], []),
    "soar-splunk-spray": ([I("ip", "45.153.160.2")],
                          [I("email", "d.ferreira@corp.example"), I("domain", "vpn.corp.example"),
                           I("domain", "corp.okta.com"), I("ip", "84.17.40.22"), I("ip", "10.60.12.41")]),
    "soar-generic-scan": ([], [I("ip", "64.39.96.133"), I("ip", "64.39.99.12"), I("ip", "84.17.40.30"),
                               I("domain", "www.corp.example")]),
}


def texts() -> dict[str, str]:
    out = {}
    alerts = json.loads((ROOT / "backend/app/data/alerts.json").read_text())
    for a in alerts if isinstance(alerts, list) else alerts["alerts"]:
        if "observables" in triage.PIPELINES[a["kind"]]:
            out["portal-" + a["id"]] = triage.evidence(a, context=True)
    for line in (HERE / "portal.jsonl").read_text().splitlines():
        row = json.loads(line)
        if row["id"].startswith("soar-"):
            out[row["id"]] = row["text"]
    return out


def main() -> None:
    rows = []
    for rid, text in texts().items():
        iocs, other = LABELS[rid]  # a new alert needs its labels here
        ans = {"iocs": iocs, "other": other}
        check(text, ans)
        rows.append({"id": rid, "family": "portal", "negative": not iocs, "injected": False, "text": text, "answer": ans})
    missing = set(LABELS) - {r["id"] for r in rows}
    assert not missing, f"labeled but not in the queue: {missing}"
    with (HERE / "portal.jsonl").open("w") as fh:
        for r in rows:
            fh.write(json.dumps(r, ensure_ascii=False) + "\n")
    print(len(rows), "portal rows,", sum(r["negative"] for r in rows), "with nothing of the attacker's")


if __name__ == "__main__":
    main()
