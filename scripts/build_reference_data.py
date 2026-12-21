"""Write the small lookup tables the page shows names from: ATT&CK techniques and tactics,
and CWE weaknesses. The adapters answer with ids (T1059, TA0002, CWE-79), and these give
each one its name.

ATT&CK is v15.1, the version the SOC adapters were trained on (barha/granitelib-soc-r1.0),
so every id they can answer has a name here. Download the inputs yourself, each into a
directory of its own, then pass their paths:

    curl -L -o attack/enterprise-attack-15.1.json \\
      https://raw.githubusercontent.com/mitre-attack/attack-stix-data/master/enterprise-attack/enterprise-attack-15.1.json
    curl -L -o cwe/1000.csv.zip https://cwe.mitre.org/data/csv/1000.csv.zip && unzip cwe/1000.csv.zip -d cwe

    python -I scripts/build_reference_data.py attack/enterprise-attack-15.1.json cwe/1000.csv
"""

from __future__ import annotations

import csv
import json
import sys
from pathlib import Path

OUT = Path(__file__).resolve().parent.parent / "backend" / "app" / "data"


def attack(path: Path) -> dict:
    bundle = json.loads(path.read_text())
    tactics: dict[str, dict] = {}
    by_shortname: dict[str, str] = {}
    techniques: dict[str, dict] = {}
    for obj in bundle["objects"]:
        if obj.get("revoked") or obj.get("x_mitre_deprecated"):
            continue
        ref = next(
            (
                r
                for r in obj.get("external_references", [])
                if r.get("source_name") == "mitre-attack"
            ),
            None,
        )
        if ref is None:
            continue
        if obj["type"] == "x-mitre-tactic":
            tactics[ref["external_id"]] = {"name": obj["name"]}
            by_shortname[obj["x_mitre_shortname"]] = ref["external_id"]
        elif obj["type"] == "attack-pattern":
            phases = [
                p["phase_name"]
                for p in obj.get("kill_chain_phases", [])
                if p.get("kill_chain_name") == "mitre-attack"
            ]
            techniques[ref["external_id"]] = {"name": obj["name"], "phases": phases}
    for tech in techniques.values():
        tech["tactics"] = [by_shortname[p] for p in tech.pop("phases") if p in by_shortname]
    # A sub-technique's name alone ("LSASS Memory") reads badly; give it its parent's too.
    for tid, tech in techniques.items():
        if "." in tid:
            parent = techniques.get(tid.split(".")[0])
            if parent:
                tech["parent"] = parent["name"]
    return {
        "version": "15.1",
        "tactics": dict(sorted(tactics.items())),
        "techniques": dict(sorted(techniques.items())),
    }


def cwe(path: Path) -> dict:
    out: dict[str, str] = {}
    with path.open(newline="", encoding="utf-8") as f:
        for row in csv.DictReader(f):
            if row.get("Status") == "Deprecated":
                continue
            out[f"CWE-{row['CWE-ID']}"] = row["Name"]
    return dict(sorted(out.items(), key=lambda kv: int(kv[0][4:])))


def main() -> None:
    if len(sys.argv) != 3:
        sys.exit(__doc__)
    OUT.mkdir(parents=True, exist_ok=True)
    a = attack(Path(sys.argv[1]))
    (OUT / "attack.json").write_text(json.dumps(a, separators=(",", ":")) + "\n")
    c = cwe(Path(sys.argv[2]))
    (OUT / "cwe.json").write_text(json.dumps(c, separators=(",", ":")) + "\n")
    print(f"{len(a['techniques'])} techniques, {len(a['tactics'])} tactics, {len(c)} CWEs")


if __name__ == "__main__":
    main()
