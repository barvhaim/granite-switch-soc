"""The observables in an alert, and which of them are the attacker's: ioc_extraction.

A SOAR playbook works on observables: it enriches them, blocks them and hunts for them. Regular
expressions find the strings, but can't tell the attacker's domain from the company's own, a
victim's address or Microsoft's update server, and a playbook that blocks every match blocks
those too. The ioc_extraction adapter reads the alert and splits what it finds into the
attacker's (ioc: true) and the rest (ioc: false).

When the endpoint doesn't serve the adapter, the regular expressions still find the strings,
and each comes back with ioc: null, so a playbook knows nothing decided it and blocks nothing
on its account. Strings the regular expressions find that the adapter didn't list come back
with ioc: null too, so the adapter can't hide one by leaving it out.
"""

from __future__ import annotations

import json
import re
from typing import Any

from app.soc import AdapterReplyError
from app.switch import Switch

ADAPTER = "ioc_extraction"
TYPES = ("ip", "domain", "url", "email", "hash")

URL_RE = re.compile(r"(?:https?|hxxps?)(?:://|\[:\]//)[^\s\"'<>)\]},\\]+", re.I)
IP_RE = re.compile(
    r"(?<![\d.])(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)(?:\.|\[\.\])){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)(?![\d.])"
)
EMAIL_RE = re.compile(
    r"[a-z0-9._%+-]+(?:@|\[@\]|\[at\])[a-z0-9-]+(?:(?:\.|\[\.\])[a-z0-9-]+)+", re.I
)
HASH_RE = re.compile(r"(?<![0-9a-f])(?:[0-9a-f]{64}|[0-9a-f]{40}|[0-9a-f]{32})(?![0-9a-f])", re.I)
TLDS = (
    "com|net|org|io|co|ru|cn|top|xyz|info|online|site|shop|click|live|icu|biz|su|edu|gov|app|me|"
    "us|uk|de|fr|nl|ms|cloud|dev|link|club|onion|local|example|zip|mov"
)
DOMAIN_RE = re.compile(
    rf"(?<![\w@.\-\[])((?:[a-z0-9](?:[a-z0-9-]{{0,61}}[a-z0-9])?(?:\.|\[\.\]))+(?:{TLDS}))(?![\w-])",
    re.I,
)


def refang(s: str) -> str:
    return (
        s.replace("hxxps", "https")
        .replace("hxxp", "http")
        .replace("[:]", ":")
        .replace("[.]", ".")
        .replace("[@]", "@")
        .replace("[at]", "@")
    )


def canon(kind: str, value: str) -> str:
    v = refang(value.strip()).rstrip(".,;")
    if kind == "url":
        scheme, _, rest = v.partition("://")
        host, slash, path = rest.partition("/")
        return f"{scheme.lower()}://{host.lower()}{slash}{path}"
    return v.lower()


def find(text: str) -> list[dict[str, str]]:
    """Every URL, address, IP, hash and domain in the text, once each, in order. An IP, address
    or domain inside a URL, or a domain inside an address, is part of it, not one more."""
    text = refang(text)
    hits: list[tuple[int, str, str]] = []
    taken: list[tuple[int, int]] = []

    def free(m: re.Match) -> bool:
        return not any(a <= m.start() < b for a, b in taken)

    for kind, rx in (("url", URL_RE), ("email", EMAIL_RE), ("hash", HASH_RE), ("ip", IP_RE)):
        for m in rx.finditer(text):
            if free(m):
                hits.append((m.start(), kind, canon(kind, m.group(0))))
                taken.append((m.start(), m.end()))
    for m in DOMAIN_RE.finditer(text):
        if free(m) and not IP_RE.fullmatch(m.group(1)):
            hits.append((m.start(), "domain", canon("domain", m.group(1))))
    out, seen = [], set()
    for _, kind, value in sorted(hits):
        if value not in seen:
            seen.add(value)
            out.append({"type": kind, "value": value})
    return out


WELL_FORMED = {
    "url": re.compile(r"^[a-z][a-z0-9+.-]*://[^\s/?#]+\S*$", re.I),
    "email": re.compile(r"^[a-z0-9._%+'-]+@(?:[a-z0-9-]+\.)+[a-z]{2,63}$"),
    "ip": re.compile(
        r"^(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)$|^[0-9a-f:]*:[0-9a-f:.]+$"
    ),
    "hash": re.compile(r"^(?:[0-9a-f]{32}|[0-9a-f]{40}|[0-9a-f]{64}|[0-9a-f]{128})$"),
    "domain": re.compile(
        r"^(?=.{4,253}$)(?:[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9])?\.)+(?:[a-z]{2,63}|xn--[a-z0-9-]{1,59})$"
    ),
}


def shape(kind: str, value: str) -> str | None:
    """The type the value is well formed for: the one given, else the one its shape says (an
    answer may say ip-dst or put an address under domain), else none."""
    if kind in WELL_FORMED and WELL_FORMED[kind].match(value):
        return kind
    return next((k for k, rx in WELL_FORMED.items() if rx.match(value)), None)


def read(content: str, text: str | None = None) -> list[dict[str, Any]]:
    """The adapter's answer, {"iocs": [...], "other": [...]}, as one list with ioc flags. Only
    values well formed for a type are kept, and, given the alert, only values in it: a
    playbook acts on nothing the alert doesn't contain, so a file path, a person's name or a
    placeholder the model wrote is dropped."""
    start = content.find("{")
    if start < 0:
        raise ValueError("no JSON object")
    obj, _ = json.JSONDecoder().raw_decode(content[start:])
    flat = refang(text).lower() if text is not None else None
    out, seen = [], set()
    for role, flag in (("iocs", True), ("other", False)):
        for item in obj.get(role) or []:
            if not isinstance(item, dict) or not isinstance(item.get("value"), str):
                continue
            given = item.get("type") if item.get("type") in TYPES else "domain"
            value = canon(given, item["value"])
            kind = shape(given, value)
            if kind is None or (flat is not None and value.lower() not in flat):
                continue
            value = canon(kind, value)
            if value not in seen:
                seen.add(value)
                out.append({"type": kind, "value": value, "ioc": flag})
    return out


async def extract(sw: Switch, text: str) -> dict[str, Any]:
    """The alert's observables: the adapter's split when the endpoint serves it, else the
    strings alone."""
    found = find(text)
    if ADAPTER not in sw.adapters:
        items = [{**o, "ioc": None} for o in found]
        return {"method": "regex", "observables": items, **counts(items)}
    call = await sw.call(ADAPTER, [{"role": "user", "content": text}])
    try:
        items = read(call.content, text)
    except (ValueError, AttributeError) as error:
        raise AdapterReplyError(ADAPTER, call) from error
    listed = {o["value"] for o in items}
    # In the text but not in the answer: still shown, decided by nobody.
    items += [{**o, "ioc": None} for o in found if o["value"] not in listed]
    return {"method": "adapter", "observables": items, **counts(items), "trace": call.trace()}


def counts(items: list[dict]) -> dict[str, int]:
    return {
        "iocs": sum(o["ioc"] is True for o in items),
        "other": sum(o["ioc"] is False for o in items),
        "undecided": sum(o["ioc"] is None for o in items),
    }
