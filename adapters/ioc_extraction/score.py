"""Scoring for ioc_extraction, stdlib only: parse an answer, compare it with the gold one.

The playbook's two failure modes are the numbers that matter:
  missed IOC     an attacker's observable the playbook won't block or hunt (IOC recall)
  false block    a legitimate observable the playbook would block (benign put in iocs)
"""

from __future__ import annotations

import json
import random
import re

from generate import EMAIL_RE, HASH_RE, IP_RE, URL_RE, canon, refang

TYPES = ("ip", "domain", "url", "email", "hash")


def parse(text: str) -> dict | None:
    """The first JSON object in the reply, as {"iocs": set, "other": set} of normalized values."""
    start = text.find("{")
    if start < 0:
        return None
    try:
        obj, _ = json.JSONDecoder().raw_decode(text[start:])
    except json.JSONDecodeError:
        return None
    if not isinstance(obj, dict):
        return None
    out = {}
    for role in ("iocs", "other"):
        items = obj.get(role) or []
        vals = set()
        if isinstance(items, list):
            for it in items:
                if isinstance(it, dict) and isinstance(it.get("value"), str):
                    kind = it.get("type") if it.get("type") in TYPES else "domain"
                    vals.add((kind, canon(kind, refang(it["value"]))))
                elif isinstance(it, str):
                    vals.add(("domain", canon("domain", refang(it))))
        out[role] = vals
    return out


WELL_FORMED = {
    "ip": re.compile(r"^(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)$|^[0-9a-f:]*:[0-9a-f:.]+$"),
    "domain": re.compile(r"^(?=.{4,253}$)(?:[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9])?\.)+(?:[a-z]{2,63}|xn--[a-z0-9-]{1,59})$"),
    "url": re.compile(r"^[a-z][a-z0-9+.-]*://[^\s/?#]+\S*$", re.I),
    "email": re.compile(r"^[a-z0-9._%+'-]+@(?:[a-z0-9-]+\.)+[a-z]{2,63}$"),
    "hash": re.compile(r"^(?:[0-9a-f]{32}|[0-9a-f]{40}|[0-9a-f]{64}|[0-9a-f]{128})$"),
}


def guard(pred: dict | None, text: str) -> dict | None:
    """What the portal keeps of an answer: values well formed for their type that appear in the
    refanged alert. A SOAR blocks nothing the alert doesn't contain; the rest are the model's
    own words (file paths, names, placeholders)."""
    if pred is None:
        return None
    flat = refang(text).lower()
    out = {}
    for role, vals in pred.items():
        keep = set()
        for kind, v in vals:
            v = v.rstrip(".")
            if not WELL_FORMED[kind].match(v):  # a wrong type (ip-dst, email-src): read it off the value
                kind = next((k for k in ("url", "email", "ip", "hash", "domain") if WELL_FORMED[k].match(v)), None)
            if kind and v.lower() in flat:
                keep.add((kind, v))
        out[role] = keep
    return out


def gold(row: dict) -> dict:
    return {role: {(i["type"], canon(i["type"], i["value"])) for i in row["answer"][role]} for role in ("iocs", "other")}


DOMAIN_RE = re.compile(r"(?<![\w@.-])((?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+(?:com|net|org|io|co|ru|cn|top|xyz|info|online|site|shop|click|live|icu|biz|su|edu|gov|app|me|us|ms|local|onion|example))(?![\w-])", re.I)


def regex_extract(text: str) -> dict:
    """What a SOAR's auto-extract does: every match, all of them IOCs."""
    flat = refang(text)
    vals = set()
    for m in URL_RE.findall(flat):
        vals.add(("url", canon("url", m.rstrip("."))))
    rest = URL_RE.sub(" ", flat)
    for m in EMAIL_RE.findall(rest):
        vals.add(("email", m.lower().rstrip(".")))
    rest2 = EMAIL_RE.sub(" ", rest)
    for m in IP_RE.findall(rest2):
        vals.add(("ip", m))
    for m in HASH_RE.findall(rest2.lower()):
        vals.add(("hash", m))
    for m in DOMAIN_RE.findall(rest2):
        vals.add(("domain", m.lower()))
    return {"iocs": vals, "other": set()}


def tally(pred: dict | None, g: dict) -> dict:
    """Counts for one example. Matching is on the value; the type is scored apart."""
    p = pred or {"iocs": set(), "other": set()}
    pv = {r: {v for _, v in p[r]} for r in p}
    gv = {r: {v for _, v in g[r]} for r in g}
    gold_types = {v: t for r in g for t, v in g[r]}
    typed = [t == gold_types[v] for r in p for t, v in p[r] if v in gold_types]
    return {
        "valid": pred is not None,
        "tp": len(pv["iocs"] & gv["iocs"]), "fp": len(pv["iocs"] - gv["iocs"]), "fn": len(gv["iocs"] - pv["iocs"]),
        "false_block": len(pv["iocs"] & gv["other"]), "gold_other": len(gv["other"]),
        "found": len((pv["iocs"] | pv["other"]) & (gv["iocs"] | gv["other"])), "gold_all": len(gv["iocs"] | gv["other"]),
        "type_ok": sum(typed), "type_n": len(typed),
        "exact": pv["iocs"] == gv["iocs"] and pv["other"] == gv["other"],
    }


def summarize(rows: list[dict]) -> dict:
    s = {k: sum(r[k] for r in rows) for k in ("tp", "fp", "fn", "false_block", "gold_other", "found", "gold_all", "type_ok", "type_n")}
    prec = s["tp"] / (s["tp"] + s["fp"]) if s["tp"] + s["fp"] else 0.0
    rec = s["tp"] / (s["tp"] + s["fn"]) if s["tp"] + s["fn"] else 0.0
    return {
        "n": len(rows),
        "valid_json": round(sum(r["valid"] for r in rows) / len(rows), 4) if rows else 0,
        "ioc_precision": round(prec, 4), "ioc_recall": round(rec, 4),
        "ioc_f1": round(2 * prec * rec / (prec + rec), 4) if prec + rec else 0.0,
        "false_block_rate": round(s["false_block"] / s["gold_other"], 4) if s["gold_other"] else 0.0,
        "observable_recall": round(s["found"] / s["gold_all"], 4) if s["gold_all"] else 0.0,
        "type_accuracy": round(s["type_ok"] / s["type_n"], 4) if s["type_n"] else 0.0,
        "exact_match": round(sum(r["exact"] for r in rows) / len(rows), 4) if rows else 0,
    }


def bootstrap(rows: list[dict], key: str, n: int = 1000, seed: int = 7) -> list[float]:
    rng = random.Random(seed)
    vals = sorted(summarize([rows[rng.randrange(len(rows))] for _ in rows])[key] for _ in range(n))
    return [round(vals[int(0.025 * n)], 4), round(vals[int(0.975 * n) - 1], 4)]


def report(rows: list[dict], meta: list[dict]) -> dict:
    out = {"all": summarize(rows)}
    out["all"]["ioc_f1_ci"] = bootstrap(rows, "ioc_f1")
    out["all"]["false_block_rate_ci"] = bootstrap(rows, "false_block_rate")
    fams = sorted({m["family"] for m in meta})
    out["by_family"] = {f: summarize([r for r, m in zip(rows, meta) if m["family"] == f]) for f in fams}
    neg = [r for r, m in zip(rows, meta) if m["negative"]]
    if neg:
        out["benign_alerts_with_a_false_block"] = round(sum(r["false_block"] > 0 or r["fp"] > 0 for r in neg) / len(neg), 4)
    return out
