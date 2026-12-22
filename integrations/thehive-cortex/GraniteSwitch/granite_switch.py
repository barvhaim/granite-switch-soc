#!/usr/bin/env python3
"""Cortex responder: send a TheHive case or alert to the Granite Switch SOC portal's triage and
write the answer back as tags, observables and approval tasks.

Two flavors share this program. GraniteSwitch_TriageCase runs on thehive:case and may add
observables and tasks; GraniteSwitch_TriageAlert runs on thehive:alert, where Cortex allows only
alert tags (AddTagToAlert). A responder's input is the case or alert without its observables, so
when thehive_url and thehive_key are set the responder reads them from TheHive's API first.
"""

import requests
from cortexutils.responder import Responder


class GraniteSwitch(Responder):
    def __init__(self):
        Responder.__init__(self)
        self.url = self.get_param("config.url", None, "The portal's URL is missing.").rstrip("/")
        self.key = self.get_param("config.api_key", None)
        self.thehive_url = (self.get_param("config.thehive_url", None) or "").rstrip("/")
        self.thehive_key = self.get_param("config.thehive_key", None)
        self.add_observables = self.get_param("config.add_observables", True)
        self.verify = self.get_param("config.verify_tls", True)
        self.timeout = self.get_param("config.timeout", 300)

    def observables(self, obj):
        """The case's or alert's observables from TheHive 5's query API, when it's configured."""
        if not (self.thehive_url and self.thehive_key and obj.get("_id")):
            return []
        start = "getCase" if self.data_type == "thehive:case" else "getAlert"
        resp = requests.post(
            f"{self.thehive_url}/api/v1/query",
            json={"query": [{"_name": start, "idOrName": obj["_id"]}, {"_name": "observables"}]},
            headers={"Authorization": f"Bearer {self.thehive_key}"},
            verify=self.verify,
            timeout=60,
        )
        resp.raise_for_status()
        return [{"dataType": o.get("dataType"), "data": o.get("data")} for o in resp.json()]

    def run(self):
        Responder.run(self)
        obj = self.get_param("data", None, "No case or alert in the input.")
        case = dict(obj)
        try:
            case["observables"] = case.get("observables") or self.observables(obj)
        except requests.RequestException as error:
            self.error(f"Couldn't read the observables from TheHive: {error}")
        # TheHive refuses an observable the case already has, so only new ones are added.
        self.known = {str(o.get("data", "")).lower() for o in case["observables"]}
        headers = {"Authorization": f"Bearer {self.key}"} if self.key else {}
        try:
            resp = requests.post(
                f"{self.url}/api/soar/v1/triage",
                json={"source": "thehive", "case": case},
                headers=headers,
                verify=self.verify,
                timeout=self.timeout,
            )
        except requests.RequestException as error:
            self.error(f"The portal didn't answer: {error}")
        if resp.status_code != 200:
            self.error(f"The portal answered {resp.status_code}: {resp.text[:500]}")
        out = resp.json()
        if out.get("status") == "error":
            self.error(f"The triage stopped: {out.get('error')}")
        self.report(out)

    def operations(self, raw):
        alert = self.data_type == "thehive:alert"
        tag = "AddTagToAlert" if alert else "AddTagToCase"
        ops = [self.build_operation(tag, tag=t) for t in raw.get("tags") or []]
        if alert:
            return ops
        if self.add_observables:
            for o in (raw.get("observables") or {}).get("items") or []:
                if str(o["value"]).lower() in self.known:
                    continue
                kind = {"email": "mail"}.get(o["type"], o["type"])
                ops.append(
                    self.build_operation(
                        "AddArtifactToCase",
                        data=o["value"],
                        dataType=kind,
                        message="Granite Switch: "
                        + {True: "the attacker's", False: "not the attacker's", None: "not decided"}[o.get("ioc")],
                        ioc=o.get("ioc") is True,
                        tags=["granite:observable"],
                    )
                )
        for a in (raw.get("response") or {}).get("actions") or []:
            if a.get("automation") == "needs_approval":
                ops.append(
                    self.build_operation(
                        "CreateTask",
                        title="Approve: " + (a.get("text") or a["type"]).split(":")[0],
                        description="\n".join([a.get("text") or a["type"], "", *(a.get("reasons") or [])]),
                    )
                )
        return ops


if __name__ == "__main__":
    GraniteSwitch().run()
