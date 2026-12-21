---
agent: threat
version: 1
updated: '2026-12-15'
last_confirmed: '2026-12-15'
sources: 1
claims: 77
single_source_claims: 25
uncited_claims: 52
confidence: low
from_proposal: 20261113-224140.json
---

# Magento database-resident JavaScript loaders with browser fingerprinting and reinfection via rogue admin accounts

## When it applies
- E-commerce platform compromises, particularly Magento and Adobe Commerce installations.
- Web skimming or card-skimming investigations where injected JavaScript is not found in file system scans.
- Mass exploitation campaigns targeting e-commerce merchants with hundreds of victims compromised in short time windows.
- Incidents where remediation (patching, script removal) is followed by rapid reinfection.
- Investigations where automated security scanners (urlscan.io, malware crawlers) do not retrieve expected payloads from known-malicious domains.

## Triage signals
- JavaScript loaders stored in database tables (Magento cms_block, WordPress options, other CMS configuration tables) rather than file system. [233d9310693a5023]
- Loader scripts that fetch instructions from attacker-controlled domains, with domain rotation observed across multiple victims. [233d9310693a5023]
- Automated security scans (urlscan.io) returning benign content from known-malicious loader domains, indicating browser fingerprinting to evade detection. [233d9310693a5023]
- Mass exploitation waves where hundreds of stores are compromised within hours (e.g., 471 stores in one hour). [233d9310693a5023]
- Reinfection of fully patched stores within hours of remediation, indicating persistent backdoors (rogue admin accounts, webshells, reverse shells). [233d9310693a5023]
- Webshells in unusual locations (writable directories, temp paths) following CVE exploitation (PolyShell CVE-2026-48356, SessionReaper CVE-2025-54236). [233d9310693a5023]
- Rogue admin accounts created during or shortly after exploitation waves. [233d9310693a5023]
- GSocket or similar backdoor processes providing remote access independent of webshells. [233d9310693a5023]

## Investigation path
1. **When investigating e-commerce compromises, check database tables for JavaScript loaders first, not just the file system.** For Magento, query the cms_block table for any content containing `<script>` tags and external fetch/XMLHttpRequest calls. This is the primary persistence mechanism because it survives file integrity checks, AV scans, and standard file-system cleanup. [233d9310693a5023]

2. **Extract loader domains and track rotation cadence.** Pull all domains referenced in database-resident loaders across your victim population. Correlate loader domain registration dates with compromise waves. In the documented campaign, five loader domains cycled since July 2025, with the latest registered October 6 and found in 83 stores (60 of which had previous loader versions). This suggests roughly monthly domain rotation. [233d9310693a5023]

3. **Analyze loader code evolution across time windows.** Collect loader script variants from different compromise dates and diff them to identify tactical evolution:
   - Pre-October loaders: relied on Keitaro TDS for selective payload delivery
   - October 7 loaders: direct domain call with browser-side replay from storage
   - October 23 loaders: added browser fingerprinting (automation checks, hardware, screen, timezone, language)
   Track these changes to predict next-generation evasion techniques. [233d9310693a5023]

4. **Test loader behavior with automated and manual browsers.** When automated scans (urlscan.io) return benign content from known-malicious loader domains, the loader is fingerprinting browsers. Manually browse to the domain using real user-agent profiles (not headless browsers) to retrieve the actual payload. Extract fingerprinting logic from loader samples to understand what checks distinguish automated scanners from real users. [233d9310693a5023]

5. **Hunt for exploitation artifacts tied to mass compromise waves.** When you see hundreds of stores compromised within hours (471 stores in one hour in March), the actor is automating exploitation of a fresh CVE. Forensic indicators for the documented campaign:
   - Webshells placed via PolyShell (CVE-2026-48356) exploitation
   - File uploads via SessionReaper (CVE-2025-54236) on unpatched Magento 2 stores
   - Among 169 unpatched Magento 2 stores, 102 showed evidence of file uploads via PolyShell or SessionReaper
   [233d9310693a5023]

6. **Check for persistent backdoors that outlive patching.** Reinfection of fully patched stores within hours of remediation indicates access mechanisms independent of the initial CVE. Hunt for:
   - Rogue admin accounts: query user/admin tables for accounts created during compromise windows, especially accounts with full privileges
   - Webshells: check writable directories, temp paths, and upload directories for PHP/JSP/ASPX shells
   - Reverse shell backdoors: GSocket or similar tools that provide remote access independent of web-facing services
   In the documented case, a fully patched Magento 2.4.7-p10 store was reinfected one hour after a clean scan because rogue admin account and GSocket backdoor were planted in September. [233d9310693a5023]

7. **Correlate compromise timestamps with CVE publication dates.** When exploitation waves hit immediately after CVE disclosure, the actor has automated scanning and exploitation infrastructure. Map your compromise timeline against:
   - CVE-2026-48356 (PolyShell) publication date
   - CVE-2025-54236 (SessionReaper) publication date
   - Vendor patch release dates
   This establishes the exploitation window and helps scope which stores were vulnerable. [233d9310693a5023]

8. **Pivot on infrastructure patterns across loader domain generations.** Track registration, hosting, and certificate patterns for the five cycled loader domains. Look for:
   - Shared registrars or privacy services
   - Shared hosting providers or ASNs
   - Certificate transparency logs for related domains
   - Passive DNS for sibling domains or subdomains
   This pivoting identifies next-generation infrastructure before it appears in victim telemetry. [233d9310693a5023]

9. **Hunt for Keitaro TDS artifacts from pre-October loaders.** Earlier loader versions used Keitaro traffic distribution system to selectively deliver payloads. Look for:
   - Keitaro-specific HTTP headers or cookies
   - Redirect chains with fingerprinting parameters
   - Keitaro panel infrastructure in passive DNS or certificate data
   Even though October loaders moved to inline fingerprinting, Keitaro infrastructure may still be active for other campaigns. [233d9310693a5023]

10. **Determine the final payload served to real customers.** The documented investigation did not recover the final payload because automated scans were blocked by fingerprinting. Once you bypass fingerprinting (step 4), analyze the payload for:
    - Card skimmer code (form field monitoring, payment data exfiltration)
    - Redirects to phishing or credential harvesting pages
    - PII exfiltration (customer data, login credentials)
    This determines impact for breach notification and legal requirements. [233d9310693a5023]

## Detection ideas
- **Database-resident loader hunt:** Query e-commerce platform databases for JavaScript loaders. For Magento: `SELECT * FROM cms_block WHERE content LIKE '%<script%' AND (content LIKE '%fetch%' OR content LIKE '%XMLHttpRequest%') AND updated_at > '2025-07-01';` [233d9310693a5023]
- Alert on new admin accounts created within 24 hours of web server file upload activity or CVE-2026-48356 / CVE-2025-54236 exploit indicators (unusual POST to /admin endpoints with file upload parameters). [233d9310693a5023]
- Monitor for unexpected processes on e-commerce servers: GSocket, reverse shell utilities, or other remote access tools not part of normal operations. [233d9310693a5023]
- Flag mass compromise patterns: when dozens or hundreds of stores show identical loader code or domain references within hours, treat as automated campaign and hunt for shared CVE exploitation artifacts. [233d9310693a5023]
- Detect loader domain rotation: when a new domain appears in cms_block or similar tables across multiple stores, immediately pivot to infrastructure analysis (registration date, hosting, certificates) to identify related domains. [233d9310693a5023]
- Hunt for web server file upload activity to unusual directories (temp, writable paths, upload directories) correlated with subsequent database modifications (cms_block updates, new admin accounts). [233d9310693a5023]

## Response checks
- Remove database-resident loaders immediately: query and delete malicious cms_block entries or similar CMS configuration table entries. Do not rely on file-system cleanup alone.
- Rotate all credentials: database passwords, admin account passwords, API keys, and integration credentials. Assume attackers harvested credentials during compromise.
- Hunt and remove persistent backdoors: rogue admin accounts, webshells, GSocket or similar remote access tools. A clean file-system scan is not proof of full remediation.
- Patch CVE-2026-48356 (PolyShell) and CVE-2025-54236 (SessionReaper) immediately. Prioritize Magento and Adobe Commerce installations.
- Audit admin accounts: review all accounts with full privileges, check creation dates against compromise timeline, disable accounts created during compromise windows.
- Implement database integrity monitoring: alert on unexpected modifications to cms_block or other CMS configuration tables, especially changes containing `<script>` tags or external domain references.
- Review and harden file upload functionality: restrict upload directories, enforce file type validation, disable execution permissions on upload directories.
- Do not treat a clean automated scan (urlscan.io, malware crawlers) as confirmation of remediation. Fingerprinting-aware loaders evade automated scanners; require manual validation.

## Pitfalls
- Database-resident loaders survive file integrity checks, AV scans, and standard file-system cleanup. Do not rely on file-system hunting alone; always check database tables for JavaScript injection. [233d9310693a5023]
- A clean scan from urlscan.io or similar automated services does not mean the loader is inactive. Fingerprinting-aware loaders return benign responses to automated browsers. Require manual validation with real user-agent profiles. [233d9310693a5023]
- Patching alone does not remove persistent backdoors. Rogue admin accounts and reverse shells outlive CVE patches. Full remediation requires credential rotation, account audits, and backdoor hunting. [233d9310693a5023]
- Reinfection within hours of cleanup indicates persistent access mechanisms were not removed. Do not close the incident until you confirm removal of rogue admin accounts, webshells, and reverse shells. [233d9310693a5023]
- The documented investigation did not recover the final payload, so impact (card skimming, PII exfiltration, phishing redirects) is not confirmed. When you bypass fingerprinting, prioritize payload analysis for breach notification requirements. [233d9310693a5023]
- Mass exploitation waves (hundreds of stores in hours) indicate automated scanning and exploitation. One compromised store is likely part of a broader campaign; immediately check other stores in your estate for the same loader domains or database modifications. [233d9310693a5023]
- Loader domain rotation (five domains since July 2025) means IOC-based blocking is short-lived. Focus on behavioral detection (database modifications, admin account creation, file upload activity) rather than domain blacklists. [233d9310693a5023]
- CVE-2026-48356 and CVE-2025-54236 dates suggest recent exploitation window. Confirm CVE publication dates in primary sources; if these are 2024 vulnerabilities mistyped as 2026, adjust your timeline correlation. [233d9310693a5023]

## Open questions
- What is the final payload served to real customers after fingerprinting passes? (card skimmer, redirect to phishing, PII exfiltration)
- What specific browser fingerprinting checks distinguish urlscan.io and other scanners from real users?
- What are the five loader domains cycled through since July 2025, and what are their registration/hosting patterns?
- What Keitaro infrastructure or configuration artifacts remain from pre-October phase?
- What are the GSocket backdoor IOCs and C2 infrastructure?
- How many stores remain compromised with rogue admin accounts or backdoors after script removal?
- What is the attack cadence for domain rotation and reinfection attempts?
- Are there code or infrastructure overlaps with known Magento-targeting groups (Magecart subgroups)?
- What are the specific webshell file names and paths used in PolyShell/SessionReaper exploitation?
- What percentage of the 953 compromised stores have been fully remediated versus just patched?

## Sources
- 233d9310693a5023-threat: https://www.infosecurity-magazine.com/news/hackers-infect-953-online-stores/
