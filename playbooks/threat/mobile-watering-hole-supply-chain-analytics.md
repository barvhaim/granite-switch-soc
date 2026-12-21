---
agent: threat
version: 1
updated: '2026-12-15'
last_confirmed: '2026-12-15'
sources: 1
claims: 78
single_source_claims: 32
uncited_claims: 46
confidence: low
from_proposal: 20261114-115935.json
---

# Mobile watering hole attacks via compromised sites and analytics service supply chain

## When it applies
- Mobile device compromise investigations where initial access was through legitimate websites visited by targets.
- Supply chain compromises of third-party analytics, tracking, or tag management services loaded by multiple target websites.
- Investigations involving lookalike domains that proxy legitimate sites while injecting malicious content.
- APT campaigns targeting mobile devices (iOS, Android) through drive-by exploitation rather than phishing or app-based vectors.
- Watering hole attacks where targeting has evolved from filtered (specific victims) to broad collection (all visitors).

## Triage signals
- Anomalous JavaScript served from legitimate websites that fingerprints visitor devices based on User-Agent strings, especially targeting mobile platforms (iOS, Android Chrome). [4d7f634b7425027f]
- Third-party analytics or tracking services (e.g., Plerdy) exhibiting device fingerprinting behavior followed by conditional loading of additional scripts based on OS/browser detection. [4d7f634b7425027f]
- Lookalike domains that proxy legitimate sites while injecting additional JavaScript not present in the original site. [4d7f634b7425027f]
- Mobile browser exploitation attempts delivering n-day CVE exploit chains targeting specific OS versions (iOS 16.7, iOS 18.5, Android Chrome 139-145). [4d7f634b7425027f]
- Non-persistent mobile payloads that collect cookies, device data, and Wi-Fi credentials without establishing persistence mechanisms. [4d7f634b7425027f]
- Exploitation campaigns targeting consecutive Chrome versions with specific version gaps (e.g., 139-142, 144-145 but excluding 143). [4d7f634b7425027f]

## Investigation path
1. **When investigating suspected mobile watering hole activity, start with network traffic analysis from legitimate target websites.** Pull HTTP/HTTPS traffic from Ukrainian, US, Czech, Bulgarian or other suspected compromised domains during the incident timeframe. Look for anomalous JavaScript injection into legitimate page content. In the APT29 case, Sekoia detected malicious scripts injected into legitimate sites serving mobile exploit chains to visitors during mid-October 2026. [4d7f634b7425027f]

2. **Analyze injected scripts for device fingerprinting and conditional exploit delivery.** Extract and reverse engineer JavaScript payloads to identify:
   - User-Agent parsing logic that extracts OS type, OS version, and browser version
   - Conditional loading of secondary payloads based on device fingerprint
   - URLs or domains serving exploit chains
   In the APT29 case, scripts fingerprinted visitors and served device-specific exploit chains for iOS 16.7, iOS 18.5, and Android Chrome 139-145 (excluding 143). [4d7f634b7425027f]

3. **Map exploit chains to CVE timelines and patch status.** For each delivered exploit:
   - Identify CVE numbers and patch dates
   - Calculate the patch gap (time between patch release and observed exploitation)
   - Determine which OS/browser versions remain vulnerable
   The APT29 campaign used eight n-day CVEs (CVE-2025-43529, CVE-2024-27834, CVE-2026-20700, CVE-2025-14174, CVE-2025-43510, CVE-2025-43520, CVE-2026-3910, CVE-2025-27038), all previously patched. This indicates targeting of unpatched devices rather than zero-day usage. [4d7f634b7425027f]

4. **Identify exploit kit signatures and potential commercial procurement.** Reverse engineer payload delivery mechanisms and compare against known exploit kit patterns. For iOS 18.5 exploitation in the APT29 case, the DarkSword exploit kit was identified, suspected to be developed by a commercial surveillance vendor. This suggests external procurement rather than in-house development. [4d7f634b7425027f]

5. **Investigate supply chain compromise of third-party services.** When watering holes affect hundreds of sites simultaneously, check for compromised analytics, tracking, or tag management services. Steps:
   - Enumerate all third-party JavaScript sources loaded by affected sites
   - Pull service integration logs to identify shared services
   - Check service provider security advisories for compromise windows
   In the APT29 case, the Plerdy analytics service was compromised from August 27 to September 3, 2026, exposing hundreds of Ukrainian websites that loaded the service. This massively expanded the victim pool beyond directly compromised sites. [4d7f634b7425027f]

6. **Hunt for lookalike domain infrastructure.** Identify domains impersonating legitimate organizations that proxy real sites while injecting malicious scripts:
   - Domain registration patterns (recent registrations, typosquatting, homoglyphs)
   - Certificate analysis (self-signed, mismatched CN, suspicious issuers)
   - Hosting infrastructure (shared ASN, IP ranges, registrars)
   - Content comparison (diff between real site and lookalike to identify injected scripts)
   The APT29 campaign used lookalike domains impersonating the America250 initiative and a London hotel, which proxied legitimate sites while injecting malicious scripts. [4d7f634b7425027f]

7. **Reconstruct payload behavior and collection objectives.** Analyze what the exploit chains collect after successful exploitation:
   - iOS 16.7 and Android Chrome: collected all browser cookies without filtering
   - iOS 18.5 (DarkSword): collected full device data including cookies, device identifiers, and system information
   - Android Chrome: extracted stored Wi-Fi passwords
   All payloads were designed for non-persistent collection—no persistence mechanisms established. [4d7f634b7425027f]

8. **Compare with historical campaigns to identify tactical evolution.** Pull prior watering hole campaigns by the same actor and compare targeting logic:
   - Check for hardcoded filters (site-specific, user-specific, or geography-specific targeting)
   - Compare payload collection scope (filtered data vs. broad collection)
   - Assess victim pool expansion (narrow vs. broad)
   In the APT29 case, comparison with the 2024 Mongolian government site campaign (documented by Google) showed removal of hardcoded site filters—the 2026 campaign collected all browser cookies indiscriminately, representing tactical evolution toward intelligence volume over precision. [4d7f634b7425027f]

9. **Correlate infrastructure, TTPs, and targeting patterns for attribution.** Cluster evidence:
   - Infrastructure overlap with known actor infrastructure (domains, IPs, certificates, hosting patterns)
   - TTP matches with historical operations
   - Targeting alignment with actor interests (geopolitical, sectoral)
   The APT29 case was attributed with moderate to high confidence based on TTP similarity, targeting (Ukrainian government/military/defense, US chemical, Czech political, Bulgarian military), and operational patterns consistent with Russia's SVR. [4d7f634b7425027f]

10. **Enumerate affected organizations and scope impact.** For supply chain compromises (e.g., Plerdy), enumerate all downstream customers:
    - Pull service provider customer lists or integration telemetry
    - Identify high-value targets (government, defense, critical infrastructure, energy)
    - Correlate visit logs with payload delivery windows to estimate compromise scope
    The Plerdy compromise exposed hundreds of Ukrainian websites for a week, massively amplifying reach. [4d7f634b7425027f]

## Detection ideas
- **Alert on third-party analytics/tracking service JavaScript exhibiting device fingerprinting behavior followed by conditional loading of additional scripts based on User-Agent targeting mobile platforms (iOS, Android Chrome).** [4d7f634b7425027f]
- **Flag websites that proxy legitimate domains while injecting additional JavaScript not present in the original site, identifiable through content comparison or unexpected script sources in lookalike domains.** [4d7f634b7425027f]
- **Monitor for non-persistent mobile browser exploitation attempts that extract cookies, device data, or Wi-Fi credentials without establishing persistence mechanisms, especially targeting unpatched iOS 16.7, iOS 18.5, or Android Chrome 139-145.** [4d7f634b7425027f]
- **Detect anomalous JavaScript loaded from third-party services that performs User-Agent parsing and conditional external resource loading based on parsed values.** [4d7f634b7425027f]
- **Alert on mobile device connections to legitimate websites followed by unusual secondary resource loads from unexpected domains, especially when correlated with specific OS/browser versions.** [4d7f634b7425027f]
- **Hunt for content divergence between original site and proxy/lookalike domains by periodically fetching and comparing HTML/JavaScript from both sources.** [4d7f634b7425027f]

## Response checks
- When a watering hole is identified, immediately notify all potentially affected organizations whose sites were compromised or loaded the compromised service.
- For supply chain compromises of analytics/tracking services, work with the service provider to identify the full customer list and compromise window, then notify all downstream customers.
- Rotate authentication tokens and session cookies for users who visited compromised sites during the exploitation window, as cookie theft was a primary objective in the APT29 case.
- Audit third-party JavaScript sources loaded by high-value target sites and implement Content Security Policy (CSP) to restrict script sources and inline execution.
- Review and enforce mobile device patch management policies, as the APT29 campaign exploited only n-day CVEs—patched devices were not affected.
- For lookalike domain infrastructure, pursue DNS/domain takedowns and notify impersonated organizations.
- Implement mobile threat defense (MTD) solutions that can detect drive-by exploitation attempts on mobile devices.
- Review web proxy and DNS filtering rules to block known malicious domains and lookalike infrastructure.

## Pitfalls
- **Supply chain compromise of analytics/tracking services can expose hundreds or thousands of sites simultaneously for extended periods (Plerdy: 7 days, hundreds of Ukrainian sites).** Do not assume a watering hole affects only directly compromised origin servers—check for shared third-party services. [4d7f634b7425027f]
- **Lookalike domains that proxy legitimate sites represent a distinct delivery method from direct compromise.** Pivot on domain registration, certificates, and hosting for the lookalike infrastructure separately from compromised origin servers. [4d7f634b7425027f]
- **Non-persistent mobile payloads limit forensic artifacts but also mean reinfection requires revisiting compromised sites.** When payloads don't persist, focus investigation on network telemetry and server-side logs rather than endpoint artifacts. [4d7f634b7425027f]
- **Exploit chains targeting consecutive versions with specific gaps (e.g., Chrome 139-142, 144-145 but not 143) likely indicate exploit incompatibility with a specific patch, not targeting choice.** Check vulnerability disclosure timelines and patch notes for the excluded version. [4d7f634b7425027f]
- **Mobile device fingerprinting via JavaScript is the investigation starting point, not the exploit delivery.** The initial script load is visible in web proxy logs before any exploitation occurs—capture and analyze first-stage scripts for fingerprinting logic and conditional delivery URLs. [4d7f634b7425027f]
- **Attribution based solely on TTP similarity is a vendor claim until infrastructure or code overlap is established.** The APT29 link is assessed as moderate to high confidence, but Sekoia does not provide infrastructure overlap evidence in the reporting. [4d7f634b7425027f]
- **Tactical evolution from filtered to broad collection changes detection strategy.** Historical campaigns with hardcoded site filters required site-specific detection; broad collection campaigns require behavioral detection on payload actions (cookie theft, device enumeration) regardless of site. [4d7f634b7425027f]
- **Zero-day absence does not mean low sophistication.** The use of commercial exploit kits (DarkSword) with n-day CVEs suggests external procurement and operational maturity, not lack of capability. [4d7f634b7425027f]

## Open questions
- What specific domains were used as lookalikes for the America250 initiative and the London hotel? [4d7f634b7425027f]
- How was Plerdy initially compromised during August 27-September 3? [4d7f634b7425027f]
- What is the complete list of compromised legitimate websites beyond the sectors mentioned (Ukrainian gas, military, defense; US chemical; Czech political; Bulgarian military)? [4d7f634b7425027f]
- What network infrastructure patterns connect the three delivery methods (injected scripts, lookalikes, Plerdy compromise)? [4d7f634b7425027f]
- Which commercial surveillance vendor is suspected of developing the DarkSword exploit kit? [4d7f634b7425027f]
- What specific data exfiltration method and C2 infrastructure was used after payload execution? [4d7f634b7425027f]
- How many devices were actually compromised during the campaign? [4d7f634b7425027f]
- What infrastructure evidence specifically links this to APT29 beyond TTP similarity? [4d7f634b7425027f]
- Were there any zero-day exploits tested alongside the n-days? [4d7f634b7425027f]
- Why was Chrome version 143 excluded from targeting while 139-142 and 144-145 were included? [4d7f634b7425027f]

## Sources
- 4d7f634b7425027f-threat: https://www.infosecurity-magazine.com/news/apt29-watering-holes-iphones/
