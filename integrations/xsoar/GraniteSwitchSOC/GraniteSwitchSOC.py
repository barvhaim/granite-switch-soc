"""Cortex XSOAR integration: the Granite Switch SOC portal's triage as XSOAR commands.

granite-switch-triage sends the incident (or a JSON case in `case`) and returns the verdict,
the observables flagged ioc true/false/null, and the response plan, under GraniteSwitch.Triage.
granite-switch-observables marks the attacker's observables in any text. A playbook branches on
GraniteSwitch.Triage.response.automation: auto, or needs_approval with the reasons.
"""

import json

import demistomock as demisto  # noqa: F401
from CommonServerPython import *  # noqa: F401,F403


class Client(BaseClient):
    def triage(self, case: dict, source: str) -> dict:
        return self._http_request("POST", "/api/soar/v1/triage", json_data={"source": source, "case": case}, timeout=300)

    def observables(self, text: str) -> dict:
        return self._http_request("POST", "/api/soar/v1/observables", json_data={"text": text}, timeout=120)

    def health(self) -> dict:
        return self._http_request("GET", "/api/soar/v1/health")


def test_module(client: Client) -> str:
    client.health()
    return "ok"


HASHES = {32: "md5", 40: "sha1", 64: "sha256"}


def to_block(actions: list) -> dict:
    """The block_indicators action's indicators by type, the way Block Indicators - Generic v3
    takes them (IP, URL, DomainToBlock, EmailToBlock, MD5, SHA256)."""
    out: dict = {"ip": [], "url": [], "domain": [], "email": [], "md5": [], "sha1": [], "sha256": []}
    for a in actions:
        if a.get("type") != "block_indicators":
            continue
        for i in (a.get("target") or {}).get("indicators") or []:
            kind = HASHES.get(len(i["value"]), "sha256") if i["type"] == "hash" else i["type"]
            if kind in out and i["value"] not in out[kind]:
                out[kind].append(i["value"])
    out["all"] = [v for k in ("ip", "url", "domain", "email", "md5", "sha1", "sha256") for v in out[k]]
    return out


def triage_command(client: Client, args: dict) -> CommandResults:
    case = json.loads(args["case"]) if args.get("case") else demisto.incident()
    out = client.triage(case, args.get("source") or ("generic" if args.get("case") else "xsoar"))
    if out.get("status") == "error":
        raise DemistoException(f"The triage stopped: {out.get('error')}")
    v = out.get("verdict") or {}
    actions = (out.get("response") or {}).get("actions") or []
    obs = (out.get("observables") or {}).get("items") or []
    md = tableToMarkdown(
        f"Granite Switch: {v.get('key') or 'no verdict'} ({v.get('probability', 0):.0%})",
        [{"Action": a.get("text") or a["type"], "Automation": a["automation"],
          "Why": " ".join(a["reasons"])} for a in actions],
        headers=["Action", "Automation", "Why"],
    )
    md += tableToMarkdown("Observables", obs, headers=["type", "value", "ioc"])
    return CommandResults(
        outputs_prefix="GraniteSwitch.Triage",
        outputs_key_field="case_id",
        outputs={
            **out,
            "iocs": [o["value"] for o in obs if o.get("ioc") is True],
            "block": to_block(actions),
        },
        readable_output=md + (f"\n\n**Case note:** {out['note']}" if out.get("note") else ""),
        raw_response=out,
        tags=out.get("tags"),
    )


def observables_command(client: Client, args: dict) -> CommandResults:
    out = client.observables(args["text"])
    items = out.get("observables") or []
    return CommandResults(
        outputs_prefix="GraniteSwitch.Observable",
        outputs_key_field="value",
        outputs=items,
        readable_output=tableToMarkdown(f"Observables ({out.get('method')})", items, headers=["type", "value", "ioc"]),
        raw_response=out,
    )


def main() -> None:
    params = demisto.params()
    key = (params.get("credentials") or {}).get("password") or params.get("api_key") or ""
    client = Client(
        base_url=params.get("url", "").rstrip("/"),
        verify=not params.get("insecure", False),
        proxy=params.get("proxy", False),
        headers={"Authorization": f"Bearer {key}"} if key else {},
    )
    command = demisto.command()
    try:
        if command == "test-module":
            return_results(test_module(client))
        elif command == "granite-switch-triage":
            return_results(triage_command(client, demisto.args()))
        elif command == "granite-switch-observables":
            return_results(observables_command(client, demisto.args()))
        else:
            raise NotImplementedError(f"{command} isn't a command of this integration.")
    except Exception as error:
        return_error(f"Granite Switch SOC: {error}")


if __name__ in ("__main__", "__builtin__", "builtins"):
    main()
