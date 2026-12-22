# SOAR integrations

These packages connect a SOAR platform to the portal's triage. Each one sends a case to
`POST /api/soar/v1/triage` and gets back four things:

- a verdict
- the observables, each marked as the attacker's or not
- a response plan, with every action marked `auto` or `needs_approval`
- tags and a case note

The SOAR runs the plan. The portal never blocks, isolates or closes anything itself.

| Folder | Platform | What it is |
| --- | --- | --- |
| [`thehive-cortex/`](thehive-cortex/GraniteSwitch) | TheHive 5 + Cortex | Two responders, `GraniteSwitch_TriageCase` and `GraniteSwitch_TriageAlert` |
| [`xsoar/`](xsoar) | Cortex XSOAR 6.10+ / 8 | An integration with two commands, plus the playbook `Granite Switch - Triage` |
| [`splunk-soar/`](splunk-soar/graniteswitchsoc) | Splunk SOAR 6.3+ | An app with the actions `triage container` and `extract observables` |
| [`qradar-soar/`](qradar-soar/fn_granite_switch) | IBM QRadar SOAR | A function component for a resilient-sdk app |
| [`shuffle/`](shuffle/granite-switch-soc/1.0.0) | Shuffle | An app (or import `openapi.json`) |
| [`http/`](http) | Tines, n8n, Microsoft Sentinel | One HTTP request each |
| [`openapi.json`](openapi.json) | Any | The SOAR API, OpenAPI 3.1 |

## The API

The base path is `/api/soar/v1`. When the portal sets `SOAR_API_KEY`, send it as
`Authorization: Bearer <key>`; without it you get a 401. When the key is unset, the API is open.
That's fine for a demo, not for production.

| Method and path | What it does |
| --- | --- |
| `GET /health` | Model status, auth mode, and the sources and kinds the API reads |
| `POST /triage` | `{"source": "...", "case": {...}}` runs the triage |
| `POST /normalize` | The same body. Shows how the portal reads the case, with no model calls |
| `POST /observables` | `{"text": "..."}` marks which observables in any text are the attacker's |
| `GET /activity` | The last 50 calls |

The `source` field takes one of these values:

| `source` | How the portal reads the case |
| --- | --- |
| `thehive` | A TheHive 5 alert or case, with `observables` (or `artifacts`) |
| `xsoar` | An XSOAR incident: `name`, `type`, `severity`, `details`, `labels`, `CustomFields` |
| `splunk_soar` | `{"container": {...}, "artifacts": [...]}`, read from the artifacts' CEF fields |
| `generic` | `title`, `description`, `severity`, and optionally `events`, `email`, `commands`, `entity` |
| `portal` | The portal's own alert format |

If you leave `source` out, the portal guesses it from the case's shape. It then chooses which
pipeline runs (endpoint, email, chat, vuln, network, intel or agent). It also cuts any case
larger than the model's window.

A trimmed answer looks like this:

```json
{
  "case_id": "SPLUNK-5521",
  "kind": "network",
  "status": "completed",
  "verdict": {"key": "malicious", "probability": 0.8},
  "next_action": {"label": "Block the attacker's addresses and domains at the perimeter, …"},
  "policy": {"complies": "Yes"},
  "injection": {"detected": false, "probability": 0.04},
  "observables": {
    "method": "adapter",
    "items": [
      {"type": "ip", "value": "45.153.160.2", "ioc": true},
      {"type": "email", "value": "d.ferreira@corp.example", "ioc": false},
      {"type": "domain", "value": "corp.okta.com", "ioc": false}
    ]
  },
  "response": {
    "automation": "auto",
    "actions": [
      {"type": "block_indicators", "text": "Block the attacker's indicators: 45.153.160.2",
       "target": {"indicators": [{"type": "ip", "value": "45.153.160.2"}]},
       "automation": "auto", "reasons": []},
      {"type": "revoke_sessions", "text": "Revoke the account's sessions: d.ferreira@corp.example",
       "target": {"user": "d.ferreira@corp.example"}, "automation": "auto", "reasons": []},
      {"type": "escalate", "text": "Escalate to incident response", "target": {},
       "automation": "auto", "reasons": []}
    ]
  },
  "tags": ["granite:verdict:malicious"],
  "note": "…"
}
```

`status` is `completed` or `error`. An endpoint that's down is still a 200, with
`status: error` and the reason in `error`, so a playbook can branch on it.

### When an action needs a person

An action is `auto` only when nothing below holds it back. Containment is `isolate_host`,
`block_indicators`, `purge_email`, `reset_credentials`, `revoke_sessions`, `quarantine_output`
and `stop_agent_run`. A containment action needs approval when any of these is true:

- Prompt Injection found text in the case that tries to instruct the model.
- Policy Guardrails didn't answer Yes for the chosen action, or the check didn't run.
- Decision gave the verdict or the next action less than 0.6.
- The action has no target: `isolate_host` without a host, or an account action without an account.

Two more rules:

- `block_indicators` stays `needs_approval` unless the IOC Extraction adapter decided which
  observables are the attacker's (`observables.method` is `"adapter"`). Without the adapter,
  the portal finds candidates with regex and lists them under `target.candidates`. It never
  picks from them.
- `accept_risk` always needs a person's sign-off.

`response.automation` is `auto` only when every action is.

### Why IOC Extraction exists

A SOAR's "block indicators" step usually runs on every IP, domain and URL in a case. Those
include the company's own VPN, its identity provider, the victim's address and the domains a
phishing email imitates. No Granite Switch adapter answered which observables belong to the
attacker, so we trained one: [`adapters/ioc_extraction`](../adapters/ioc_extraction). It is an
aLoRA on granite-4.1-8b that answers `{"iocs": [...], "other": [...]}`.

On the portal's own inputs it scores IOC F1 0.96 with no false blocks. Regex scores 0.49 and
blocks everything; the same model with a written prompt scores 0.74 with 11% false blocks.

The portal keeps only values that are well formed and appear in the case. Anything regex finds
that the adapter left out comes back with `ioc: null`, and nothing blocks it.

## TheHive and Cortex

1. Copy `thehive-cortex/GraniteSwitch` into your Cortex responders folder.
2. Install the requirements in the folder's Python, or build it as a Docker responder.
3. Enable the responders in Cortex and set `url`. Set `api_key` too when the portal has one.
4. To send a case's observables, also set `thehive_url` and a `thehive_key` that can read them.
   A responder's input doesn't include them.

What each flavor writes back:

| Flavor | Runs on | Writes back |
| --- | --- | --- |
| `GraniteSwitch_TriageCase` | `thehive:case` | `AddTagToCase` per tag. `AddArtifactToCase` per observable the case doesn't have yet (`ioc: true` for the attacker's, tagged `granite:observable`). `CreateTask` "Approve: …" per action that needs approval |
| `GraniteSwitch_TriageAlert` | `thehive:alert` | `AddTagToAlert` per tag. Cortex allows only that operation on alerts |

The full answer is in the job report.

## Cortex XSOAR

1. In XSOAR, go to Settings → Integrations → Upload. Upload `xsoar/GraniteSwitchSOC/GraniteSwitchSOC.yml`.
   The Python code is inline in `GraniteSwitchSOC.py`. For a content pack, put both files under
   `Packs/<pack>/Integrations/GraniteSwitchSOC/` and run `demisto-sdk unify`.
2. Set the URL and the API key, then press Test. It calls `/health`.
3. Import `xsoar/playbooks/playbook-Granite_Switch_-_Triage.yml`.

The integration has two commands:

| Command | Context |
| --- | --- |
| `granite-switch-triage [case=<json>] [source=…]` | `GraniteSwitch.Triage`: the full answer, plus `iocs` and `block.{ip,url,domain,email,md5,sha256,all}` |
| `granite-switch-observables text=…` | `GraniteSwitch.Observable` |

The playbook runs in this order:

1. Triage the incident.
2. If `block.all` is empty, stop.
3. If `response.automation` is `auto`, run **Block Indicators - Generic v3** with the IPs,
   URLs, domains, senders and hashes by type.
4. Otherwise an analyst approves or rejects first.

The input names match that playbook in demisto/content.

## Splunk SOAR

1. Package `splunk-soar/graniteswitchsoc`: `tar czf graniteswitchsoc.tgz graniteswitchsoc`.
2. Install it from Apps → Install App.
3. Configure `base_url`, `api_key` and `verify_server_cert`.

The app has two actions:

| Action | Data paths |
| --- | --- |
| `triage container` | `action_result.data.*.verdict.key`, `.response.automation`, `.response.actions.*.{type,text,automation}`, `.observables.items.*.{value,ioc}`, `.note`. Summary: `verdict`, `automation`, `iocs` |
| `extract observables` | `action_result.data.*.observables.*.{value,ioc}` |

`triage container` reads the container's artifacts through SOAR's REST API. If that read
fails, it triages the container alone.

## QRadar SOAR

1. Create the package with `resilient-sdk codegen -p fn_granite_switch`. It needs a function
   `granite_switch_triage` with one input, `incident_id`.
2. Replace the generated `components/funct_granite_switch_triage.py` with this one.
3. Add to `app.config`:

```ini
[fn_granite_switch]
url = https://soc.example.com
api_key = <SOAR_API_KEY>
verify = true
```

The function reads the incident and its artifacts. The playbook's script gets the full answer
as `results`.

## Shuffle

Either upload `shuffle/granite-switch-soc/1.0.0` as an app (Apps → Upload), or use App Creator
→ Import OpenAPI with `openapi.json`. The app's actions are `triage_case` (the case as JSON,
and a `source`) and `extract_observables`.

## Tines, n8n, Microsoft Sentinel

Each file in `http/` is one HTTP request with a bearer header and `source: generic`:

- `tines-http-request.json`: paste it as an action. It reads `<<CREDENTIAL.granite_switch_soc>>`.
- `n8n-http-request-node.json`: an HTTP Request node with Bearer Auth credentials.
- `sentinel-logic-app-action.json`: a Logic App HTTP action on the incident trigger. The
  header comes from the `graniteSwitchAuthHeader` parameter; keep it in Key Vault.

## What was tested

| Package | Test |
| --- | --- |
| API | `backend/tests/test_soar.py` (20 tests): each SOAR's format, kind detection, the size cut, the regex fallback, the adapter's blocks, the guard on its answers, every approval rule, key auth, an endpoint outage |
| TheHive/Cortex | Both flavors run with `cortexutils` 2.2.1 from a Cortex job folder against a local portal. The output operations were checked. The calls to TheHive's API weren't run |
| Shuffle | The actions run against a local portal with a stand-in `AppBase` |
| XSOAR | The integration YAML and the playbook parse, and the Python compiles. Not yet run under `CommonServerPython` or in XSOAR |
| Splunk SOAR, QRadar SOAR | The app JSON parses and the Python compiles. Not run on the platforms; their SDKs aren't public on PyPI |
| Tines, n8n, Sentinel | The JSON parses. Not imported |
