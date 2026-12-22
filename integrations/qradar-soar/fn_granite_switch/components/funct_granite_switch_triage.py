"""QRadar SOAR function: send an incident and its artifacts to the Granite Switch SOC portal's
triage, and return the verdict, the observables and the response plan to the playbook.

Generate the package around it with resilient-sdk (see ../../README.md); this is the function
component codegen writes, filled in. app.config's [fn_granite_switch] section sets url, api_key
and verify.
"""

from resilient_circuits import AppFunctionComponent, FunctionResult, app_function

PACKAGE_NAME = "fn_granite_switch"
FN_NAME = "granite_switch_triage"
SEVERITY = {4: "low", 5: "medium", 6: "high", 50: "low", 51: "medium", 52: "high"}


class FunctionComponent(AppFunctionComponent):
    def __init__(self, opts):
        super().__init__(opts, PACKAGE_NAME)

    @app_function(FN_NAME)
    def _app_function(self, fn_inputs):
        yield self.status_message(f"Reading incident {fn_inputs.incident_id}")
        soar = self.rest_client()
        inc = soar.get(f"/incidents/{fn_inputs.incident_id}")
        arts = soar.get(f"/incidents/{fn_inputs.incident_id}/artifacts")
        case = {
            "id": f"QRADAR-SOAR-{inc['id']}",
            "title": inc.get("name"),
            "description": inc.get("description", {}).get("content") if isinstance(inc.get("description"), dict) else inc.get("description"),
            "severity": SEVERITY.get(inc.get("severity_code"), "medium"),
            "source": "QRadar SOAR",
            "events": [f"{a.get('type')}: {a.get('value')} {a.get('description') or ''}".strip() for a in arts],
        }
        yield self.status_message("Running the triage")
        key = getattr(self.app_configs, "api_key", "")
        resp = self.rc.execute(
            "post",
            f"{self.app_configs.url.rstrip('/')}/api/soar/v1/triage",
            json={"source": "generic", "case": case},
            headers={"Authorization": f"Bearer {key}"} if key else {},
            verify=str(getattr(self.app_configs, "verify", "true")).lower() != "false",
            timeout=300,
        )
        out = resp.json()
        if out.get("status") == "error":
            yield FunctionResult({}, success=False, reason=out.get("error"))
            return
        yield FunctionResult(out)
