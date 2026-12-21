---
agent: hunter
version: 1
updated: '2026-11-04'
last_confirmed: '2026-11-04'
sources: 3
claims: 14
single_source_claims: 10
uncited_claims: 3
confidence: medium
from_proposal: 20261103-160324.json
---

# OT/IoT device behavioural baselining and asset-role enrichment from flows

## When it applies
- OT/ICS networks where assets have unknown or stale roles, or where attackers live off the land with permitted protocols so signatures miss them [c2bfde2cb2c78e2a].
- Also useful for IoT edge gateways (e.g. Node-RED hosts) and STB fleets as a second line next to behavioural process rules [b9ba4e436fc8e927][540fcda8052543e0].

## Triage signals (the six MLEP-style anomaly classes)
- New external host contacted. New dst IP+port pair. Unusual outbound volume. Activity at atypical hours. New protocol (only if the sensor recognises it). Scanning-like fan-out to neighbours (T1046) [c2bfde2cb2c78e2a].

## Investigation path
1. For an unclassified host: use recognition rules and asset discovery, then active polling where it's safe. If still unknown, compare peers. Hosts with the same destination set, protocol mix, direction and volume as known HMIs, PLCs or historians suggest a role. Record it as a weak label with confidence [c2bfde2cb2c78e2a].
2. Aggregate flows into about 15 s buckets (endpoints, direction, protocol, packet count and size). Keep a bounded history window [c2bfde2cb2c78e2a].
3. Triage an anomaly against the device's own history first, then its role and process criticality. A PLC talking to an external IP outranks an HMI doing the same [c2bfde2cb2c78e2a].
4. Check sensor coverage before trusting "no anomaly": rare talkers, proprietary or encrypted protocols, unmonitored segments [c2bfde2cb2c78e2a].

## Detection ideas
- KQL first-seen: baseline (14 d+) of (SrcMac, DstIp, DstPort, Proto). leftanti join on the recent window, filtered to PLC/RTU/HMI roles. Key by MAC to survive DHCP. Noisy during commissioning and maintenance [c2bfde2cb2c78e2a].
- Per device, per hour-of-day z-score on outbound bytes: alert above mean+4σ, or on any activity in a historically silent hour. Suppress when a change ticket exists [c2bfde2cb2c78e2a].
- Fan-out: distinct internal destinations per device per 15 min compared with its baseline.
- IoT/edge: outbound to non-allowlisted ports from OT/IoT hosts [b9ba4e436fc8e927].

## Pitfalls
- The vendor gave no FP or precision data for MLEP. Measure the local FP rate before relying on it [c2bfde2cb2c78e2a].
- Aggregation loses command content and packet order. Slow, low-volume exfiltration may stay under thresholds.
- Planned upgrades legitimately add peers.

## Sources
- c2bfde2cb2c78e2a-hunter: https://securelist.com/tr/machine-learning-event-processor-in-kics-for-networks/121794/
- b9ba4e436fc8e927-hunter: https://thehackernews.com/2026/11/attackers-exploit-critical-siemens.html
- 540fcda8052543e0-hunter: https://www.bleepingcomputer.com/news/security/google-disrupts-million-device-xcpe-android-malware-botnet-bans-tv-box-maker/
