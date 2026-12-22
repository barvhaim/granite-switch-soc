"""Splunk SOAR connector: the Granite Switch SOC portal's triage as SOAR actions.

triage container reads the container and its artifacts through SOAR's own REST API, sends them
to the portal, and returns the verdict, the observables flagged ioc true/false/null and the
response plan. A playbook branches on action_result.data.*.response.automation.
"""

import json

import phantom.app as phantom
import requests
from phantom.action_result import ActionResult
from phantom.base_connector import BaseConnector


class GraniteSwitchSocConnector(BaseConnector):
    def initialize(self):
        config = self.get_config()
        self._url = config["base_url"].rstrip("/")
        self._key = config.get("api_key")
        self._verify = config.get("verify_server_cert", True)
        return phantom.APP_SUCCESS

    def _post(self, path, body, timeout=300):
        headers = {"Authorization": f"Bearer {self._key}"} if self._key else {}
        resp = requests.post(self._url + path, json=body, headers=headers, verify=self._verify, timeout=timeout)
        resp.raise_for_status()
        return resp.json()

    def _test_connectivity(self, param):
        ar = self.add_action_result(ActionResult(dict(param)))
        try:
            headers = {"Authorization": f"Bearer {self._key}"} if self._key else {}
            requests.get(self._url + "/api/soar/v1/health", headers=headers, verify=self._verify, timeout=30).raise_for_status()
        except requests.RequestException as error:
            self.save_progress("Test Connectivity Failed")
            return ar.set_status(phantom.APP_ERROR, f"The portal didn't answer: {error}")
        self.save_progress("Test Connectivity Passed")
        return ar.set_status(phantom.APP_SUCCESS)

    def _artifacts(self, container_id):
        url = phantom.build_phantom_rest_url("container", container_id, "artifacts")
        resp = requests.get(url, params={"page_size": 100}, verify=False, timeout=60)  # SOAR's own API
        resp.raise_for_status()
        return [{"name": a.get("name"), "label": a.get("label"), "cef": a.get("cef")} for a in resp.json().get("data", [])]

    def _triage_container(self, param):
        ar = self.add_action_result(ActionResult(dict(param)))
        cid = param.get("container_id") or self.get_container_id()
        status, container, _ = self.get_container_info(cid)
        if phantom.is_fail(status):
            return ar.set_status(phantom.APP_ERROR, f"Couldn't read container {cid}")
        try:
            artifacts = self._artifacts(cid)
        except (requests.RequestException, ValueError) as error:
            # Triage the container alone rather than fail the action.
            self.save_progress(f"Couldn't read the artifacts, triaging the container alone: {error}")
            artifacts = []
        try:
            case = {"container": container, "artifacts": artifacts}
            out = self._post("/api/soar/v1/triage", {"source": "splunk_soar", "case": case})
        except (requests.RequestException, ValueError) as error:
            return ar.set_status(phantom.APP_ERROR, f"The triage failed: {error}")
        if out.get("status") == "error":
            return ar.set_status(phantom.APP_ERROR, f"The triage stopped: {out.get('error')}")
        ar.add_data(out)
        items = (out.get("observables") or {}).get("items") or []
        ar.update_summary({
            "verdict": (out.get("verdict") or {}).get("key"),
            "automation": out["response"]["automation"],
            "iocs": sum(o.get("ioc") is True for o in items),
        })
        return ar.set_status(phantom.APP_SUCCESS, "Triaged")

    def _extract_observables(self, param):
        ar = self.add_action_result(ActionResult(dict(param)))
        try:
            out = self._post("/api/soar/v1/observables", {"text": param["text"]}, timeout=120)
        except requests.RequestException as error:
            return ar.set_status(phantom.APP_ERROR, f"The portal didn't answer: {error}")
        ar.add_data(out)
        ar.update_summary({"method": out.get("method"), "iocs": out.get("iocs", 0)})
        return ar.set_status(phantom.APP_SUCCESS)

    def handle_action(self, param):
        action = self.get_action_identifier()
        handler = {
            "test_connectivity": self._test_connectivity,
            "triage_container": self._triage_container,
            "extract_observables": self._extract_observables,
        }.get(action)
        if handler is None:
            return phantom.APP_ERROR
        return handler(param)


if __name__ == "__main__":
    # Local run with a test JSON, as the SOAR app template allows: python graniteswitchsoc_connector.py in.json
    import sys

    with open(sys.argv[1]) as f:
        in_json = json.load(f)
    connector = GraniteSwitchSocConnector()
    connector.print_progress_message = True
    print(connector._handle_action(json.dumps(in_json), None))
