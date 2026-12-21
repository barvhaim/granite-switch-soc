---
agent: threat
version: 1
updated: '2026-12-15'
last_confirmed: '2026-12-15'
sources: 1
claims: 66
single_source_claims: 21
uncited_claims: 45
confidence: low
from_proposal: 20261120-185509.json
---

# Cellular paging slot attacks: IMSI extraction and geolocation without fake towers

## When it applies
- Investigations of targeted surveillance or geolocation of mobile devices.
- Cellular network security assessments and IMSI catcher detection.
- Incident response where device tracking or IMSI harvesting is suspected.
- Analysis of fake cell tower (IMSI catcher, Stingray) capabilities and limitations.
- Understanding cellular identifier protection across 2G/3G/4G/5G generations.

## Triage signals
- Reports of targeted individuals receiving unexplained silent calls, SMS, or push notifications followed by location tracking. [ed023b88beb0d350]
- Presence of IMSI catchers, SMS blasters, or fake cell towers in investigation scope. [ed023b88beb0d350]
- Devices downgrading from 5G/4G to 3G/2G in areas with known good coverage (protocol downgrade attacks). [ed023b88beb0d350]
- Cellular signaling anomalies: failed paging messages to temporary IDs (GUTI) followed by raw IMSI broadcasts. [ed023b88beb0d350]
- SS7/Diameter signaling attacks for call/SMS interception or location queries following IMSI harvesting. [ed023b88beb0d350]

## Background: IMSI vs IMEI and generation differences
- **IMSI (International Mobile Subscriber Identity):** 15-digit unique identifier assigned by carrier, tied to SIM card, used for network authentication and routing. Never changes unless SIM is replaced (exception: rotation-based defenses).
- **IMEI (International Mobile Equipment Identity):** 15-digit unique identifier assigned by manufacturer, tied to physical device hardware, used for device blacklisting and regulatory compliance.
- **2G/3G:** Both IMSI and IMEI transmitted in plaintext on every connection. No encryption or temporary IDs.
- **4G/LTE:** IMSI sent once in plaintext on first connection, then network assigns temporary GUTI (Globally Unique Temporary Identifier). Subsequent connections use GUTI. Some carriers fall back to broadcasting raw IMSI when GUTI pages fail.
- **5G:** IMSI encrypted as SUCI (Subscription Concealed Identifier) using public key cryptography. IMEI sent only after mutual authentication. Vulnerable to downgrade attacks where 5G coverage gaps exist.
[ed023b88beb0d350]

## Investigation path
1. **Understand the paging slot calculation attack (2019 academic research).** In 4G/LTE, devices "sleep" between paging occasions to save battery. The specific paging slot a device monitors is deterministically calculated from its IMSI using a public formula defined in 3GPP specifications. An attacker who knows the target's phone number can:
   - Trigger a silent call, SMS, or push notification to the target
   - Monitor the paging channel with a radio receiver
   - Identify which paging slot activates
   - Use the activated slot to geolocate the target within the coverage area of the base station
   - Repeat the process ~8 times on average to extract the full IMSI
   This technique does not require deploying a fake tower—only a passive receiver and the ability to trigger notifications to the target. [ed023b88beb0d350]
2. **Test or document the paging slot technique validation.** The 2019 research validated this attack against US carriers. Key findings:
   - ~8 attempts on average to extract IMSI via paging slot calculation
   - Silent calls/texts/notifications all trigger paging
   - Technique works in 4G/LTE without downgrade to 2G/3G
   When investigating surveillance, consider whether the attacker used this passive technique rather than deploying active fake towers. [ed023b88beb0d350]
3. **Test or document fake tower fallback behavior (IMSI broadcast when GUTI pages fail).** At least one major US carrier exhibits this behavior:
   - Fake tower blocks legitimate paging messages sent to the device's temporary ID (GUTI)
   - Carrier's network, unable to reach the device via GUTI, falls back to broadcasting the raw IMSI in a new paging message
   - Attacker's receiver captures the IMSI directly over the air, linking phone number to IMSI
   This is a single-interaction IMSI harvest, faster than the paging slot calculation method. When investigating fake tower activity, check whether paging messages contain raw IMSIs during GUTI paging failures. [ed023b88beb0d350]
4. **Map IMSI harvesting techniques by cellular generation:**
   - **2G/3G:** IMSI and IMEI both sent in plaintext on every connection. No authentication required. Fake tower forces downgrade from 4G/5G to harvest identifiers.
   - **4G/LTE:** IMSI sent once in plaintext on first connection, then temporary GUTI used. Paging slot attack extracts IMSI without fake tower; fake tower can block GUTI pages to force IMSI broadcast fallback.
   - **5G:** IMSI encrypted as SUCI, IMEI sent only after mutual auth. Vulnerable to downgrade attacks in areas with 5G coverage gaps.
   [ed023b88beb0d350]
5. **Pivot from harvested IMSI to SS7/Diameter signaling attacks.** Once an attacker has the IMSI, it becomes the pivot point for:
   - Call and SMS interception via SS7/Diameter signaling
   - Location queries to track device movement
   - SIM swap attacks to take over the phone number
   IMSI is the key identifier for cellular network routing; IMEI is secondary and typically used for device blacklisting, not routing. [ed023b88beb0d350]
6. **Assess rotation-based defense effectiveness.** If IMSI changes daily (rotation-based service like Cape mentioned in the article):
   - Harvested IMSIs go stale within 24 hours
   - Paging fingerprints shift to new slots, breaking longitudinal tracking
   - IMSI catchers cannot correlate today's identifier with yesterday's to build movement patterns
   - Real-time harvesting during the 24-hour window is still possible
   Rotation breaks historical tracking but does not prevent real-time surveillance during the active window. [ed023b88beb0d350]
7. **Differentiate real-time vs historical tracking capabilities:**
   - **Real-time:** Fake towers or paging slot attacks can harvest current IMSI and geolocate target during active surveillance window.
   - **Historical:** Longitudinal dataset of IMSI locations over days/weeks/months enables pattern-of-life analysis. Rotation-based defenses defeat historical tracking by breaking the identifier continuity.
   When scoping surveillance risk, clarify whether the threat model is real-time (hours/days) or historical (weeks/months). [ed023b88beb0d350]

## Detection ideas (defensive telemetry)
- **Paging slot fingerprinting attempts:** Pattern of failed silent calls or SMS to the same number from different source numbers or spoofed caller IDs, especially if calls disconnect immediately or produce no voicemail. Network-side detection: abnormal paging channel activity or paging message bursts to the same IMSI from different locations. [ed023b88beb0d350]
- **IMSI broadcast fallback:** Network-side detection: paging messages containing raw IMSI following failed GUTI pages, especially if preceded by paging channel interference or unusually high paging failure rates in specific cells. [ed023b88beb0d350]
- **Protocol downgrade attacks:** Device-side detection: forced downgrade from 5G/4G to 3G/2G in areas with known good higher-generation coverage, especially if accompanied by unusual base station identifiers or signal strength patterns. [ed023b88beb0d350]
- **IMSI catcher presence:** Device-side detection: connection to base stations with unusual characteristics (no 3G/4G support in 4G-capable area, suspicious cell IDs, mismatched MCC/MNC, abnormal timing advance values). Network-side detection: devices connecting to unknown or unauthorized base station identifiers. [ed023b88beb0d350]

## Response checks
- For high-risk targets, consider IMSI rotation services to break historical tracking (e.g., daily IMSI changes defeat longitudinal surveillance).
- Enable LTE-only mode (disable 2G/3G fallback) on devices to prevent protocol downgrade attacks, but note this does not protect against 4G plaintext IMSI on first connection.
- Implement SS7/Diameter signaling protections to mitigate follow-on attacks after IMSI harvesting (call/SMS interception, location queries).
- For enterprise or high-security environments, deploy cellular monitoring to detect IMSI catcher presence (unauthorized base stations, protocol anomalies).
- Educate high-risk users that silent calls, SMS, or push notifications may be surveillance triggers; report patterns of unexplained notifications.

## Pitfalls
- Paging slot attacks do not require deploying a fake tower—only a passive receiver and the ability to trigger notifications to the target. This is a lower-cost, lower-risk technique for attackers compared to active IMSI catchers. [ed023b88beb0d350]
- IMSI rotation defeats historical tracking but does not prevent real-time harvesting during the 24-hour window before rotation. Assess threat model (real-time vs historical) before recommending rotation as sole mitigation. [ed023b88beb0d350]
- LTE-only mode (no 2G/3G fallback) blocks downgrade attacks but does not protect against 4G plaintext IMSI on first connection or paging slot attacks. It is a partial mitigation, not complete protection. [ed023b88beb0d350]
- At least one major US carrier falls back to broadcasting raw IMSI when GUTI pages fail (validated in card source). This behavior is carrier-specific; do not assume all carriers exhibit it. Test or document carrier behavior in your operational environment. [ed023b88beb0d350]
- IMEI harvesting typically requires protocol downgrade to 2G/3G or prior IMSI compromise. IMEI is secondary to IMSI for cellular network routing; prioritize IMSI protection. [ed023b88beb0d350]
- The card is sponsored content for Cape (IMSI rotation carrier); treat the rotation-as-mitigation claims as vendor marketing, not independent research. The paging slot technique and GUTI fallback behavior are independently validated. [ed023b88beb0d350]

## Open questions
- Which specific US carriers were tested in the 2019 paging research and which one(s) exhibited the IMSI fallback behavior? [ed023b88beb0d350]
- What is the exact citation for the 2019 paging attack paper mentioned in the article? [ed023b88beb0d350]
- How effective is IMSI rotation against real-time harvesting during the 24-hour window before rotation? [ed023b88beb0d350]
- What telemetry would detect paging slot fingerprinting attempts from the network side (pattern of failed silent calls, abnormal paging channel activity)? [ed023b88beb0d350]
- How do SS7/Diameter signaling protections interact with IMSI rotation as layered defense? [ed023b88beb0d350]
- What is the actual incidence of IMSI catcher deployment by law enforcement vs criminals in different jurisdictions? [ed023b88beb0d350]

## Sources
- ed023b88beb0d350-threat: https://www.bleepingcomputer.com/news/security/imsi-vs-imei-what-your-phone-broadcasts-and-who-can-read-it/
