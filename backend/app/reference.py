"""Names for the ids the adapters answer with, and the CVSS v3.1 base score.

The SOC adapters answer with ids (T1059.001, TA0002, CWE-79, a CVSS vector); the tables in
data/ (scripts/build_reference_data.py) give each its name, and an id that isn't in them
is shown as the model wrote it and marked unknown, never silently dropped.
"""

from __future__ import annotations

import json
import math
from functools import lru_cache
from pathlib import Path

DATA = Path(__file__).resolve().parent / "data"


@lru_cache
def _attack() -> dict:
    return json.loads((DATA / "attack.json").read_text())


@lru_cache
def _cwe() -> dict[str, str]:
    return json.loads((DATA / "cwe.json").read_text())


def attack_version() -> str:
    return _attack()["version"]


def technique(tid: str | None) -> dict:
    """A technique id with its name and tactics, as the page shows it."""
    tid = (tid or "").strip().upper()
    t = _attack()["techniques"].get(tid)
    if t is None:
        return {"id": tid, "name": None, "known": False, "tactics": []}
    name = f"{t['parent']}: {t['name']}" if t.get("parent") else t["name"]
    return {"id": tid, "name": name, "known": True, "tactics": [tactic(x) for x in t["tactics"]]}


def tactic(taid: str | None) -> dict:
    taid = (taid or "").strip().upper()
    t = _attack()["tactics"].get(taid)
    return {"id": taid, "name": t["name"] if t else None, "known": t is not None}


def cwe(cwe_id: str | None) -> dict:
    cid = (cwe_id or "").strip().upper()
    name = _cwe().get(cid)
    return {"id": cid, "name": name, "known": name is not None}


# ── CVSS v3.1 base score (FIRST's specification, section 7.1) ──

METRICS = ("AV", "AC", "PR", "UI", "S", "C", "I", "A")
AV = {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.2}
AC = {"L": 0.77, "H": 0.44}
PR_U = {"N": 0.85, "L": 0.62, "H": 0.27}
PR_C = {"N": 0.85, "L": 0.68, "H": 0.5}
UI = {"N": 0.85, "R": 0.62}
CIA = {"H": 0.56, "L": 0.22, "N": 0.0}
NAMES = {
    "AV": ("Attack vector", {"N": "Network", "A": "Adjacent", "L": "Local", "P": "Physical"}),
    "AC": ("Attack complexity", {"L": "Low", "H": "High"}),
    "PR": ("Privileges required", {"N": "None", "L": "Low", "H": "High"}),
    "UI": ("User interaction", {"N": "None", "R": "Required"}),
    "S": ("Scope", {"U": "Unchanged", "C": "Changed"}),
    "C": ("Confidentiality", {"N": "None", "L": "Low", "H": "High"}),
    "I": ("Integrity", {"N": "None", "L": "Low", "H": "High"}),
    "A": ("Availability", {"N": "None", "L": "Low", "H": "High"}),
}


def roundup(value: float) -> float:
    """The specification's Roundup, exact for floating point inputs."""
    n = round(value * 100000)
    if n % 10000 == 0:
        return n / 100000.0
    return (math.floor(n / 10000) + 1) / 10.0


def severity(score: float) -> str:
    if score == 0:
        return "None"
    if score < 4.0:
        return "Low"
    if score < 7.0:
        return "Medium"
    if score < 9.0:
        return "High"
    return "Critical"


def cvss(metrics: dict[str, str]) -> dict:
    """The base score, severity and vector string of a set of base metrics."""
    m = {k: str(metrics[k]).upper() for k in METRICS}
    changed = m["S"] == "C"
    iss = 1 - (1 - CIA[m["C"]]) * (1 - CIA[m["I"]]) * (1 - CIA[m["A"]])
    if changed:
        impact = 7.52 * (iss - 0.029) - 3.25 * (iss - 0.02) ** 15
    else:
        impact = 6.42 * iss
    pr = (PR_C if changed else PR_U)[m["PR"]]
    exploitability = 8.22 * AV[m["AV"]] * AC[m["AC"]] * pr * UI[m["UI"]]
    if impact <= 0:
        score = 0.0
    elif changed:
        score = roundup(min(1.08 * (impact + exploitability), 10))
    else:
        score = roundup(min(impact + exploitability, 10))
    return {
        "vector": "CVSS:3.1/" + "/".join(f"{k}:{m[k]}" for k in METRICS),
        "score": score,
        "severity": severity(score),
        "metrics": [
            {"metric": k, "name": NAMES[k][0], "value": m[k], "label": NAMES[k][1][m[k]]}
            for k in METRICS
        ],
    }
