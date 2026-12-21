---
agent: threat
version: 1
updated: '2026-12-15'
last_confirmed: '2026-12-15'
sources: 1
claims: 71
single_source_claims: 29
uncited_claims: 42
confidence: low
from_proposal: 20261122-124220.json
---

# SS7/Diameter signaling abuse for subscriber surveillance via compromised telecom infrastructure

## When it applies
- State-level surveillance investigations where call or SMS interception is suspected without endpoint malware.
- Telecom infrastructure compromise where network equipment inside operators is sending or receiving anomalous SS7/Diameter traffic.
- Mobile subscriber targeting via signaling protocols: UpdateLocation hijacking, silent SMS, 2FA code interception.
- Investigations of GTPDoor backdoor deployments or SCTPE/SIGweaver malware on telecom equipment.
- Incidents where subscribers in one country are targeted via infrastructure compromised in a different country.

## Triage signals
- SS7/Diameter attack traffic originating from operator networks that would not normally send such attacks, especially when operators have no operational reason to send UpdateLocation messages for foreign subscribers. [7f22b6cf300a8942]
- **Networks hosting attacks handling follow-up messages in odd and inconsistent ways** (responses don't match legitimate network behavior patterns). [7f22b6cf300a8942]
- **Bidirectional attack command flow within single operator**: same equipment both sends attack commands and receives responses, indicating internal compromise rather than address spoofing. [7f22b6cf300a8942]
- Large-scale silent SMS traffic (TP-Message-Type-Indicator set to 0x40) with operational patterns: daytime messages to foreign networks, nighttime bulk messages to domestic subscribers, generic promotional/motivational English text content. [7f22b6cf300a8942]
- **Attack timing correlation with specific timezone working hours** (e.g., UTC+8 business hours) with weekend/holiday gaps. [7f22b6cf300a8942]
- **Multi-country infrastructure coordination**: single high-value target receives attacks from compromised equipment in several different countries simultaneously. [7f22b6cf300a8942]
- **2FA SMS interception pattern**: successful UpdateLocation from non-home network followed within seconds/minutes by SMS containing authentication codes being routed to attacker infrastructure. [7f22b6cf300a8942]
- **GTPDoor C2 traffic**: commands hidden in GTP-C Create Session Request/Response protocol fields, or backup C2 in GTP-U user-plane traffic. [7f22b6cf300a8942]

## Investigation path
1. **Monitor signaling traffic patterns from customer operator networks via firewall telemetry to detect anomalous originating networks.** Deploy GTP/SS7/Diameter firewalls on IPX interconnection links and monitor for attack traffic (UpdateLocation messages, Diameter Update Location Requests) originating from operators that have no legitimate reason to serve the targeted subscriber population. Early SilentAir detection came from retrospective analysis starting early 2025. [7f22b6cf300a8942]

2. **Analyze follow-up message handling patterns for diverted targets to distinguish spoofing from internal compromise.** When attack traffic is detected, examine how the source network handles follow-up signaling messages after successful diversion. Legitimate networks exhibit consistent message-handling behavior; compromised networks hosting attacker equipment show odd and inconsistent patterns. This distinguishes internal compromise from external address spoofing. [7f22b6cf300a8942]

3. **Observe bidirectional attack command flow within single operator via deep packet inspection.** The decisive discriminator between internal compromise and external spoofing: check if the same equipment both sends attack commands AND receives response commands. If bidirectional flow is confirmed, the equipment is compromised. Correlate with traces of unauthorized access in system logs. [7f22b6cf300a8942]

4. **Perform multi-month longitudinal analysis of attack metadata for timing, targeting patterns, and operational characteristics.** Analyze:
   - **Interception focus percentage**: 18.3% interception focus (targeting specific MSISDNs for surveillance) vs. 2.1% for typical commercial surveillance vendors indicates state-level operations.
   - **Burst patterns**: attacks occurring in coordinated bursts rather than continuous streams.
   - **Timezone correlation**: working-hours alignment with specific timezone (e.g., UTC+8) with weekend/holiday gaps suggests operator location and work rhythm.
   - **Multi-country coordination**: high-value targets receiving simultaneous attacks from equipment in multiple countries indicates centralized command.
   - **Targeting choices**: heavy focus on specific countries (Taiwan) while avoiding others (Chinese networks) supports attribution hypotheses.
   [7f22b6cf300a8942]

5. **Analyze silent SMS traffic patterns to distinguish operational purposes.** Silent SMS serves two reconnaissance functions:
   - **Daytime traffic to foreign networks**: tests whether diversions succeeded (did message reach attacker infrastructure?).
   - **Nighttime bulk traffic to domestic subscribers**: checks persistence of earlier diversions while phones are less likely to re-register.
   - **Message content analysis**: generic promotional/motivational English text disguises operational traffic as spam if silent flag stripped by intermediate operators.
   [7f22b6cf300a8942]

6. **Hunt for 2FA code interception as confirmation of successful diversion and follow-on activity.** Pivot on temporal correlation: successful UpdateLocation message followed within seconds/minutes by SMS delivery containing authentication codes (detect via content patterns: digits-only, 'code', 'verification', 'OTP') being routed to attacker-controlled infrastructure instead of legitimate serving network. This is high-confidence evidence of operational success and indicates follow-on account compromise attempts. [7f22b6cf300a8942]

7. **Investigate GTPDoor backdoor presence on compromised infrastructure.** Hunt for:
   - **GTP-C control-plane C2**: commands hidden in Create Session Request/Response protocol fields.
   - **GTP-U user-plane C2**: backup channel harder to inspect than control-plane traffic, used when GTP-C inspection is deployed.
   - Inspect both control and user planes for anomalous payloads when investigating telecom-focused actors.
   [7f22b6cf300a8942]

8. **Map VIP target coordination across countries to reveal operational clustering.** When you identify high-value MSISDNs (political VIPs, government officials), pivot to identify which operator sources sent attacks against the same target. Multi-country coordination from compromised infrastructure indicates centralized campaign control and reveals operational clustering. [7f22b6cf300a8942]

9. **Correlate with known malware families: SCTPE/SIGweaver and GTPDoor.** Compare observed behavior with known capabilities:
   - **SCTPE/SIGweaver**: Linux kernel-level trojan designed to send/receive SS7 and Diameter traffic from compromised telecom infrastructure.
   - **GTPDoor**: backdoor hiding commands in GTP-C/GTP-U traffic used to establish mobile data connections.
   - If behavior exceeds known malware capabilities (e.g., answering unsolicited messages when SCTPE samples don't support this), treat as evidence of either tooling evolution or misattribution; request technical samples or traffic captures to confirm family lineage.
   [7f22b6cf300a8942]

10. **Attempt forensic recovery of malware from compromised operator infrastructure.** After containment/blocking, coordinate with operators to recover traces of unauthorized access and attempt to obtain or analyze the malware believed to enable operations. Note: in SilentAir case, Enea could not recover or analyze the malware, so absence of malware samples does not prove absence of compromise. [7f22b6cf300a8942]

## Detection ideas
- **Alert on UpdateLocation (SS7 MAP) or Update Location Request (Diameter S6a) messages originating from operator infrastructure that exhibits**: (1) inconsistent follow-up message handling patterns compared to legitimate network behavior, (2) bidirectional attack command flows within same equipment, (3) correlation with silent SMS bursts to same target MSISDN ranges, (4) operational timing clustering around specific timezone working hours with weekend/holiday gaps. [7f22b6cf300a8942]

- **Detect large-scale silent SMS** (TP-Message-Type-Indicator set to 0x40) originating from single network infrastructure with: (1) daytime traffic primarily to foreign networks, (2) nighttime traffic primarily to domestic subscribers, (3) message content containing generic promotional/motivational English text, (4) temporal correlation with UpdateLocation attacks on same MSISDNs. [7f22b6cf300a8942]

- **Flag equipment sending both SS7/Diameter attack traffic AND receiving response commands**, indicating compromised infrastructure rather than spoofed addressing; correlate with traces of unauthorized access in system logs. [7f22b6cf300a8942]

- **Alert on 2FA SMS interception pattern**: successful UpdateLocation from non-home network followed within seconds/minutes by SMS delivery containing authentication codes (detect via content patterns: digits-only, 'code', 'verification', 'OTP', etc.) being routed to attacker-controlled infrastructure instead of legitimate serving network. [7f22b6cf300a8942]

- **Detect GTPDoor C2** by inspecting GTP-C Create Session Request/Response for anomalous payload patterns or commands hidden in protocol fields; extend inspection to GTP-U user-plane traffic for backup C2 variant. [7f22b6cf300a8942]

## Response checks
- Immediately block attack sources at IPX/interconnection level when bidirectional command flow or inconsistent message handling confirms internal compromise.
- Coordinate with compromised operators to investigate unauthorized access, attempt malware recovery, and remediate infected equipment. Do not rely solely on remote blocking; the equipment must be cleaned or replaced.
- Rotate credentials for all accounts with access to signaling infrastructure, network management systems, and subscriber databases at affected operators.
- For subscribers confirmed as targets: issue security advisories recommending immediate password changes and 2FA re-enrollment for critical accounts (banking, email, government services) where SMS 2FA may have been intercepted.
- Review and strengthen SS7/Diameter firewall rules: block UpdateLocation messages from operators with no legitimate reason to serve your subscriber population; implement MSISDN-based filtering for high-value targets; require mutual authentication for signaling connections.
- For operators: audit recent administrative access to network equipment, review for signs of initial compromise vector (exposed management interfaces, credential stuffing, supply chain), and check for persistence mechanisms beyond the primary malware.
- **Do not assume absence of malware samples proves absence of compromise.** Behavioral indicators (bidirectional command flow, inconsistent message handling, coordinated multi-country attacks) are sufficient evidence for containment and remediation even without recovered binaries.

## Pitfalls
- **Bidirectional command flow is the key discriminator between internal compromise and external spoofing.** Address spoofing can mimic attack sources but cannot receive response traffic; only compromised infrastructure exhibits both send and receive patterns. Do not escalate to "confirmed compromise" without this evidence. [7f22b6cf300a8942]
- **Silent SMS operational purposes differ by time of day.** Daytime silent SMS to foreign networks tests diversion success; nighttime bulk SMS to domestic subscribers checks persistence. Treat timing as an operational indicator, not random variation. [7f22b6cf300a8942]
- **2FA code interception immediately following UpdateLocation is high-confidence evidence of operational success**, but requires temporal correlation (seconds to minutes). Loose time windows produce false positives; tight windows (< 5 minutes) are reliable. [7f22b6cf300a8942]
- **GTPDoor now has GTP-U variant as backup C2.** When hunting Liminal Panda or similar telecom-focused actors, inspect both control-plane (GTP-C) and user-plane (GTP-U) for anomalous payloads. Control-plane inspection alone is insufficient. [7f22b6cf300a8942]
- **Timezone analysis supports but does not prove attribution.** UTC+8 working hours with weekend/holiday gaps suggests Chinese operations tempo, but correlation with targeting patterns (Taiwan focus, Chinese network avoidance) and technical artifacts (malware families, infrastructure) is required for higher confidence. [7f22b6cf300a8942]
- **When vendor reports describe behavior exceeding known malware capabilities** (e.g., SCTPE answering unsolicited messages), treat as evidence of either tooling evolution or misattribution. Do not force-fit observations to known malware families; request technical samples or traffic captures to confirm lineage. [7f22b6cf300a8942]
- **Multi-country coordination against single VIP targets indicates centralized control**, but does not identify the controlling entity. Operational clustering (which sources coordinate) is infrastructure evidence, not actor identity. [7f22b6cf300a8942]
- **Interception focus percentage (18.3% vs. 2.1% baseline) distinguishes state-level surveillance from commercial surveillance vendors**, but requires large sample sizes and longitudinal analysis to calculate reliably. Single-incident measurements are unreliable. [7f22b6cf300a8942]
- **SilentAir attribution to China is low confidence** based solely on operational timing and targeting choices. Enea provides circumstantial indicators, not technical evidence (infrastructure overlap, code artifacts, documented operator attribution). Treat "linked to China" as hypothesis requiring validation. [7f22b6cf300a8942]
- **Liminal Panda temporal overlap with SilentAir at some operators** does not prove they are the same actor. Superior operational security in SilentAir operations suggests either different group or significant capability upgrade. Require infrastructure or code overlap to strengthen linkage. [7f22b6cf300a8942]

## Open questions
- Which specific Asian countries and operators hosted SilentAir infrastructure? Report does not name them.
- Did any account takeover succeed after 2FA code interception? No evidence provided either way.
- Were voice calls successfully intercepted, or only SMS? Report gives evidence only for SMS interception.
- Have the compromised operators cleaned up the hacked equipment? Report states operators were notified but does not confirm remediation.
- What is the full technical specification of the malware SilentAir used? Enea could not recover or analyze it.
- How did SilentAir achieve initial compromise of equipment inside multiple operators? No intrusion vector documented.
- What is the true relationship between SilentAir and Liminal Panda? Temporal overlap at some operators but different operational security posture.
- How does SilentAir's capability to answer unsolicited messages differ from known SCTPE/SIGweaver samples? This suggests either modified tooling or different malware family.
- What was the total number of successfully intercepted targets versus attempted diversions?
- Were subscribers on the compromised operators' own networks also targeted? Enea could not see internal traffic.
- What specific Chinese holidays correlated with operational pauses in SilentAir activity?
- How many total operators were compromised across the six Asian countries? Report mentions 'more than one operator' in some countries.

## Sources
- 7f22b6cf300a8942-threat: https://thehackernews.com/2026/11/silentair-hijacks-asian-telecom.html
