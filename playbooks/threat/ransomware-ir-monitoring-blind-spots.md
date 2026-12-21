---
agent: threat
version: 1
updated: '2026-12-15'
last_confirmed: '2026-12-15'
sources: 1
claims: 13
single_source_claims: 12
uncited_claims: 1
confidence: low
from_proposal: 20261206-030152.json
---

# Active ransomware response when the source sits outside your monitoring (multi-provider / OT-IT boundaries)

## When it applies
- A managed-detection (MDR) customer has encryption alerts, but the encrypting host has no agent from you. Typical setup: a water plant or OT segment run by a different provider and connected to a government IT network. [a5b59749daec491e]

## Triage signals
- 2–3 alerts within minutes; mass renames to one new extension (Booba: `.booba`). [a5b59749daec491e]
- Encryption or SMB writes coming from an IP that is not in your agent inventory. [a5b59749daec491e]

## Investigation path
1. **Review the alert cluster on managed endpoints** and confirm the ransomware extension. [a5b59749daec491e]
2. **Trace the encryption source over the network.** If the source has no agent, map who monitors that segment. The source is probably in the blind spot. [a5b59749daec491e]
3. **Isolate aggressively from the EDR control plane.** Isolating 48 hosts (40 workstations, 8 servers) saved 45; 3 were already encrypted. [a5b59749daec491e]
4. **Attempt EDR rollback** on the encrypted hosts and record whether it worked. The outcome was not reported here. [a5b59749daec491e]
5. **Coordinate with the other provider.** Take the source segment offline, keep networks apart until cleanup is confirmed, and write down which forensics you cannot see. [a5b59749daec491e]

## Detection ideas
- Join SMB/RDP/WinRM/PsExec flows with a CMDB tagged by agent presence, and alert on admin protocols coming from unmonitored ranges. [a5b59749daec491e]
- Mass renames to one uncommon extension. [a5b59749daec491e]

## Pitfalls
- Containment scope is uncertain when you cannot see the origin. State the gap; do not claim it is contained. [a5b59749daec491e]
- Booba (from summer 2026) reportedly made up 44% of ThreatDown's ransomware cases in 90 days. That is one vendor's share, not market share. [a5b59749daec491e]

## Open questions
- What was Booba's initial access into the plant? Was data exfiltrated? Does the code overlap with other families?

## Sources
- a5b59749daec491e-threat: https://securityaffairs.com/204166/cyber-crime/booba-ransomware-attack-on-water-plant-reveals-monitoring-blind-spot.html
