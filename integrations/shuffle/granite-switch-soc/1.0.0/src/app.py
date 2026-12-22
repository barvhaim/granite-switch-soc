"""Shuffle app: the Granite Switch SOC portal's triage as workflow actions."""

import json

import requests
from shuffle_sdk import AppBase


class GraniteSwitchSoc(AppBase):
    __version__ = "1.0.0"
    app_name = "Granite Switch SOC"  # equals name in api.yaml

    def __init__(self, redis, logger, console_logger=None):
        super().__init__(redis, logger, console_logger)

    def _post(self, url, apikey, path, body, timeout):
        headers = {"Authorization": f"Bearer {apikey}"} if apikey else {}
        resp = requests.post(url.rstrip("/") + path, json=body, headers=headers, timeout=timeout)
        if resp.status_code != 200:
            return {"success": False, "status": resp.status_code, "reason": resp.text[:500]}
        return resp.json()

    def triage_case(self, url, case, apikey="", source="generic"):
        try:
            body = json.loads(case) if isinstance(case, str) else case
        except json.JSONDecodeError as error:
            return {"success": False, "reason": f"case isn't JSON: {error}"}
        return self._post(url, apikey, "/api/soar/v1/triage", {"source": source or "generic", "case": body}, 300)

    def extract_observables(self, url, text, apikey=""):
        return self._post(url, apikey, "/api/soar/v1/observables", {"text": text}, 120)


if __name__ == "__main__":
    GraniteSwitchSoc.run()
