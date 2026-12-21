---
agent: hunter
version: 1
updated: '2026-12-15'
last_confirmed: '2026-12-15'
sources: 1
claims: 16
single_source_claims: 15
uncited_claims: 1
confidence: low
from_proposal: 20261205-164427.json
---

# Testing IoT / smart-TV telemetry opt-outs with differential network traffic analysis (ACR)

## When it applies
- You need to verify whether a device actually stops telemetry after a privacy opt-out. Example: Northeastern University tested 12 smart TVs (10 vendors, 8 OSes); Vizio and Samsung kept sending ACR traffic after opt-out, while LG WebOS, Sony Google TV, Amazon FireTV and VIDAA stopped [ef0939bb986c39cc].
- Enterprise angle: TVs and displays in meeting rooms or executive spaces capture screen content, including HDMI inputs [ef0939bb986c39cc].

## Investigation path (method)
1. **Scenario matrix**: define viewing scenarios (antenna, first-party streaming, third-party apps, HDMI, screen mirroring; 10 in the study) and automate many sessions (5,000+) [ef0939bb986c39cc].
2. **Baseline with telemetry enabled**: per scenario record destination domains, volume, timing and protocol [ef0939bb986c39cc].
3. **Repeat with opt-out**: compare against the baseline; a drop to zero is compliance. Vizio sent 100% of first-party-streaming and antenna traffic to an AWS Kinesis ingestion endpoint after opt-out; Samsung showed ACR-pattern traffic in 7–60% of sessions (60% for HDMI) [ef0939bb986c39cc].
4. **Encrypted payloads**: infer ACR from metadata (destination, periodicity, volume tracking viewing activity) [ef0939bb986c39cc].
5. **Cleartext cases**: inspect payloads; VIDAA sent ACR data unencrypted to unauthenticated servers exposing 57M+ results; Vizio WatchFree+ sent titles in cleartext [ef0939bb986c39cc].
6. **Positive controls**: use the compliant platforms to validate your detection logic (traffic should go to zero) [ef0939bb986c39cc].

## Detection ideas (reconstructed)
- **Opt-out differential (heuristic)**: per device, flag a <10% drop in bytes/connections to known telemetry/ingestion endpoints after the opt-out timestamp. Router DNS logs are the cheapest source; PCAP is highest fidelity [ef0939bb986c39cc].
- **DNS/flow query**: smart-TV device class → ingestion domains (Kinesis, vendor ACR domains; keep lists in the IOC store) after the opt-out date, grouped per device [ef0939bb986c39cc].
- FP: Kinesis is used by many legitimate services; restrict to the device inventory class and correlate with opt-out state [ef0939bb986c39cc].
- Control: put displays on an isolated VLAN with DNS blocking of vendor ACR domains [ef0939bb986c39cc].

## Pitfalls
- Encrypted traffic gives inference, not proof; say so in findings [ef0939bb986c39cc].
- Results depend on firmware version and scenario; test each scenario separately [ef0939bb986c39cc].
- Findings have regulatory value (Vizio's 2017 FTC settlement required working opt-out); document them against stated policy [ef0939bb986c39cc].
- Related: ot-iot-device-behavioural-baselining.md for general IoT traffic baselines.

## Sources
- ef0939bb986c39cc-hunter: https://www.malwarebytes.com/blog/news/2026/11/vizio-samsung-smart-tvs-seem-to-ignore-tracking-opt-outs
