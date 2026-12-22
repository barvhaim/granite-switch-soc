# ioc_extraction

An aLoRA on [`ibm-granite/granite-4.1-8b`](https://huggingface.co/ibm-granite/granite-4.1-8b) for one
SOAR step: of the observables in an alert, which are the attacker's? Its output decides what a
"block indicators" step may block.

- **In**: the alert text alone as the user turn. That can be an email, a log excerpt, an EDR
  detection, a report, or the portal's alert JSON.
- **Out**: one JSON object, `{"iocs": [{"type", "value"}], "other": [...]}`, where types are ip,
  domain, url, email and hash.
  - `iocs` holds what the attacker controls or produced: block, hunt and enrich it.
  - `other` holds everything else: the organization's own domains and addresses, employees,
    private IPs, legitimate services (even abused ones, whose specific URL is the IOC),
    reference links, known-good hashes, and approved scanners.
- Values are refanged and lowercased (except URL paths) and listed once, in order of first
  appearance.

No other Granite Switch adapter answers this question. Regex auto-extract, the usual SOAR
default, blocks everything it finds.

## Files

| File | What it is |
| --- | --- |
| `generate.py` | Deterministic, stdlib-only synthetic data. Each family is one alert format: email, email JSON, EDR, firewall, proxy, DNS, intel, ticket; test only: cloud, note. The test split draws organizations, brands, words and TLDs from pools training never sees. `check()` proves every URL, IP, address and hash in a text is labeled |
| `families2.py` | Round 2's training-only families: `portal` (the portal's alert JSON), `signin`, `sandbox`, `notable` |
| `handmade.py` | 22 hand-labeled rows in real tools' shapes: Splunk, Sysmon, Defender, GuardDuty, Squid, Okta, sandbox reports, IOC appendices, and four portal alerts |
| `handmade2.py` | 14 more, written before round 2 and never used to shape its data: Suricata, Zeek, Proofpoint TAP, CrowdStrike, PAN-OS, Exchange trace, MISP, Umbrella, WAF, GitHub audit, Slack Connect, Jira, Defender for Office, Zscaler |
| `portal_set.py` → `portal.jsonl` | The portal's own inputs: every queue alert with an observables step, rendered exactly as the step sends it, and four cases as SOAR platforms hold them, hand-labeled |
| `score.py` | IOC precision, recall and F1; false-block rate (the share of `other` put in `iocs`); observable recall; bootstrap CIs; and the regex baseline |
| `job.py`, `vela-job.yaml`, `submit.sh` | The Vela job: train, save the library layout, score, and serve the run for download |
| `fetch-job.yaml` | A pod that serves a finished run's files, for when the job's own window has passed |

## Training

The adapter is trained on one GPU on Vela
(`VELA_NAMESPACE=<namespace> COS_CLAIM=<pvc> ./submit.sh`, with the COS volume mounted at
`/cos`):

- aLoRA with r 32, alpha 64 and dropout 0.05 on all seven projections, invoked by
  `<|start_of_role|>assistant<|end_of_role|>` (the same settings as the SOC adapters in
  `barha/granitelib-soc-r1.0`).
- One epoch, lr 1.5e-4 with warmup and cosine decay, and an effective batch of 16.
- Loss only on the answer; nothing is truncated.
- PEFT 0.19.1, Transformers 5.22.2, PyTorch 2.14.

The job writes the library layout `ioc_extraction/granite-4.1-8b/alora/{adapter_config.json,
adapter_model.safetensors, io.yaml}`. The `io.yaml` response format is a JSON schema with the
`$ref`s inlined.

All data is synthetic or hand-written for fictional organizations. No real incident data and
no third-party datasets are used.

## Results

Each system is scored on the same rows:

- **adapter**: this aLoRA.
- **prompted**: the same base model with written instructions.
- **regex**: every match counted as an IOC, the way an auto-extract playbook acts.

IOC F1 is on the attacker's observables. False-block is the share of the not-the-attacker's
observables put in `iocs`. Brackets are 95% bootstrap CIs.

### Round 1 (4,000 training rows, 20 min on one GPU)

Validation loss went from 0.551 to 0.0012.

| Set | System | IOC F1 | False-block | Exact match |
| --- | --- | --- | --- | --- |
| test (400, unseen names and two unseen formats) | adapter | **0.963** [0.952, 0.973] | **1.4%** | 76.5% |
| | prompted | 0.761 [0.733, 0.788] | 13.8% | 7.5% |
| | regex | 0.577 | 98.5% | 0% |
| handmade (22, real tools' shapes) | adapter | 0.786 [0.667, 0.886] | 13.0% | 36.4% |
| | prompted | 0.768 [0.650, 0.870] | 17.4% | 27.3% |
| | regex | 0.641 | 100% | 9.1% |

On benign test alerts, no adapter answer blocked anything, while 54% of the prompted answers
did.

Round 1 did well on the training formats (F1 0.95–1.00) but not elsewhere:

- On the unseen `cloud` format it scored 0.495, below both the prompted base and regex.
  It labeled the attacker's sign-in IPs as other.
- On the hand-labeled rows it was no better than the prompted base. It missed the portal's own
  lookalike `corp-example-support.com`; no training lookalike hyphenated a multi-label org
  domain.
- None of the training data looked like the portal's alert JSON, which is what the portal
  sends.

Round 2 adds those formats for training only (the test split is byte-for-byte unchanged), adds
the portal set, and adds `handmade2` as a held-out check.

### Round 2 (6,000 training rows, 38 min on one GPU)

Validation loss went from 0.581 to 0.0006. The tables are scored the way the portal uses the
adapter, after `observables.read`'s guard (`score.guard`):

- An item is kept only if its value is well formed for a type.
- Its type is read off the value when the answer names another (MISP's `ip-dst`).
- The value must appear in the refanged alert.

The guard drops what the model invents, such as file paths, a person's name, base64
fragments and placeholders; a SOAR shouldn't act on any of those. The unguarded scores are in
`results.json`.

| Set | System | IOC F1 | Precision / recall | False-block | Benign alerts with any false block |
| --- | --- | --- | --- | --- | --- |
| **portal** (15, the deployment inputs) | **round 2** | **0.960** [0.889, 1.0] | 1.00 / 0.92 | **0%** | 0 / 8 |
| | round 1 | 0.833 [0.522, 1.0] | 0.91 / 0.77 | 0% | 0 / 8 |
| | prompted | 0.741 [0.615, 0.903] | 0.71 / 0.77 | 11.1% | 0 / 8 |
| | regex | 0.491 | 0.33 / 1.00 | 100% | 3 / 8 |
| **handmade2** (14, held out, unseen formats) | **round 2** | **0.821** [0.595, 0.930] | 0.84 / 0.80 | **9.1%** | 1 / 3 |
| | round 1 | 0.595 [0.320, 0.800] | 0.65 / 0.55 | 18.2% | 0 / 3 |
| | prompted | 0.698 [0.553, 0.815] | 0.65 / 0.75 | 18.2% | 0 / 3 |
| | regex | 0.548 | 0.38 / 1.00 | 100% | 3 / 3 |
| handmade (22) | **round 2** | **0.846** [0.724, 0.943] | 0.94 / 0.77 | **4.3%** | 0 / 4 |
| | round 1 | 0.805 [0.677, 0.909] | 0.85 / 0.77 | 13.0% | 0 / 4 |
| | prompted | 0.783 [0.659, 0.886] | 0.70 / 0.88 | 17.4% | 1 / 4 |
| | regex | 0.641 | 0.48 / 0.98 | 100% | 4 / 4 |
| test (400, unchanged) | **round 2** | 0.962 [0.952, 0.971] | 0.98 / 0.94 | 1.1% | 0 / 80 |
| | round 1 | 0.963 [0.952, 0.973] | 0.98 / 0.95 | 1.4% | 0 / 80 |
| | prompted | 0.776 [0.747, 0.803] | 0.72 / 0.84 | 13.8% | 43 / 80 |
| | regex | 0.577 | 0.42 / 0.94 | 98.5% | 80 / 80 |

Unguarded, round 1 and the prompted base reproduce their round 1 numbers on `handmade` exactly
(greedy decoding). On the test split their predictions are round 1's.

What round 2 still gets wrong:

- **The test split's unseen `cloud` format:** F1 0.62, up from 0.50, still the weakest family.
- **`handmade2` misses:**
  - The BEC sender and its relay in an Exchange message trace.
  - A Slack Connect lure URL.
  - A domain that appears only as a Zeek `host` field behind a Cloudflare address.
- **`handmade2` false blocks:** the signed `rundll32.exe` hash in a credential-dumping
  detection, a leaked token's own hash, and a Proofpoint threat-insight link.
- **Portal set:** the standalone lookalike `corp-example-support.com` in ALR-24059 (its
  sender and URL are caught now).

The hand-labeled sets are small, so their intervals are wide. On `handmade2`, round 2's
interval overlaps the prompted base's. The direction is the same on all three, though: higher
F1, and about half the false blocks of the prompted base or fewer.

## Using it

The adapter isn't on a served checkpoint yet. Until it is, the portal's observables step
falls back to regex candidates (`ioc: null`), and nothing is blocked on their account. To
serve it:

1. Add `ioc_extraction/granite-4.1-8b/alora` to an adapter library.
2. Compose a Granite Switch checkpoint with it.
3. Point `MODEL_REPO` at the new checkpoint.

The portal reads the adapter's `io.yaml` and sends the response format as structured
output, so its answers are always valid JSON.
