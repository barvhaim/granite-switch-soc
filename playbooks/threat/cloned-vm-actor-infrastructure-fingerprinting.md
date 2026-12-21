---
agent: threat
version: 1
updated: '2026-12-15'
last_confirmed: '2026-12-15'
sources: 1
claims: 18
single_source_claims: 18
uncited_claims: 0
confidence: low
from_proposal: 20261206-030152.json
---

# Hunting actor infrastructure built from cloned VM images (CyberAv3ngers / TGR-STA-1128 pattern)

## When it applies
- An actor uses VPS fleets running copies of one Windows master image (engineering workstation software, RDP, .NET middleware). Seen in ICS/OT targeting of water and energy, but the pivots work for any actor that clones images. [1b4505000a6fa849]

## Triage signals
- Self-signed RDP certificates with the same subject CN (a default Windows hostname) but a different fingerprint on each host. [1b4505000a6fa849]
- Identical NetBIOS/SMB machine names, MSMQ (1801) responses that match byte for byte, shared RDP private keys, identical IIS ETags. [1b4505000a6fa849]
- Changes made across the fleet at the same time (RDP moved to a high port on 8 hosts within two days). [1b4505000a6fa849]
- Hosting concentrated in a small set of VPS ASNs over many months (6 European providers here). [1b4505000a6fa849]

## Investigation path
1. **Passive enumeration** with internet-scan telemetry (Xpanse/Censys/Shodan-style). Unit 42 found 65+ hosts across 11 ports covering engineering software, licensing and ICS protocols. [1b4505000a6fa849]
2. **Pivot on certificate subject reuse,** not on fingerprints, and set standing CT and scan watches for that subject. New certs mean new hosts were provisioned. [1b4505000a6fa849]
3. **Build a timeline from historical cert, pDNS and scan data.** One host had been under actor control for 2+ years before the advisory. [1b4505000a6fa849]
4. **Fingerprint the middleware layer** (MSMQ 1801, .NET Remoting / ASP.NET errors on 8082) to cluster hosts beyond RDP and NetBIOS. [1b4505000a6fa849]
5. **Grab RDP lock screens and banners.** They exposed a Russian-language Windows 7 UI and the operator's local workstation name. This is operator-artifact grade evidence. [1b4505000a6fa849]
6. **Track capability buildup over time.** On one host, ICS ports were added month by month (OPC-UA → ISO-TSAP + admin console → EtherNet/IP → SCADA gateway), which shows the actor adding vendors one at a time. [1b4505000a6fa849]
7. **Separate discovery from hands-on activity** in flow and payload data. CIP list-identity is discovery; send-rr-data carrying explicit CIP service payloads is hands-on-keyboard. Scanning spread randomly across 9 sources (4,423 probes, 16 orgs) was built to stay under per-source alert thresholds. [1b4505000a6fa849]
8. **Group what you see into lifecycle phases:** fleet deployment, coordinated changes, master rebuild, multi-vendor expansion, exploitation, decommissioning. This helps predict the next move. [1b4505000a6fa849]

## Detection ideas
- CT/scan alerts for the actor's recurring cert subjects; RDP on non-standard high ports; Russian-language ASP.NET errors on hosts talking to OT. [1b4505000a6fa849]
- CIP send-rr-data from unexpected sources or non-engineering VLANs. Baseline legitimate engineering sessions for about 2 weeks first. [1b4505000a6fa849]
- Multi-source scans covering >1000 ports against a sector set within 24 hours. [1b4505000a6fa849]

## Pitfalls
- The actor used legitimate engineering software, so there are no malware signatures. Detect on network anomalies and timing. [1b4505000a6fa849]
- One vendor's view of the cluster; ASN footprint is supporting evidence, not proof on its own. [1b4505000a6fa849]

## Sources
- 1b4505000a6fa849-threat: https://unit42.paloaltonetworks.com/cyberav3ngers-ics-attacks/
