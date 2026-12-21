---
agent: threat
version: 1
updated: '2026-12-15'
last_confirmed: '2026-12-15'
sources: 1
claims: 72
single_source_claims: 18
uncited_claims: 54
confidence: low
from_proposal: 20261210-134320.json
---

# Ransomware campaigns using BYOVD (SystemKiller pattern) to disable EDR before encryption

## When it applies
- Ransomware incidents where security products are terminated before encryption begins.
- BYOVD (Bring Your Own Vulnerable Driver) attacks using legitimate Microsoft-signed drivers to gain kernel-mode access.
- Investigation of Emperador ransomware or similar groups using custom EDR-killing tools.
- Incidents where security process termination occurs in predictable loops (e.g., 5-second intervals).
- Lateral movement within corporate groups (financial services → manufacturing subsidiary) suggesting shared identity infrastructure.

## Triage signals
- Legitimate Microsoft-signed kernel driver (KSLDriver.sys) loaded by unsigned or unexpected process, followed by rapid termination of multiple security-related processes within 5-second intervals. [e8f6b91cd5774079]
- Process termination loop: same parent process terminating >10 security product processes with consistent 5-second periodicity. [e8f6b91cd5774079]
- Rust-compiled PE with ChaCha20 crypto primitives attempting to disable shadow copies, Safe Mode, Task Manager, and Registry Editor in sequence before encryption. [e8f6b91cd5774079]
- Lateral movement from initial breach at one organization to a related organization within the same corporate group (e.g., financial services company to high-tech manufacturer). [e8f6b91cd5774079]
- Ransomware exclusion of CIS countries in geo-blocking logic combined with Russian-language elements in ransom notes or infrastructure. [e8f6b91cd5774079]

## Investigation path
1. **When you detect security product termination patterns, immediately check for BYOVD driver loads.** Query driver load events (Sysmon EventID 6, Security EventID 4697/4698, EDR driver telemetry) for KSLDriver.sys or other known vulnerable signed drivers loaded by unexpected processes. Correlate driver load timestamp with first security process termination to establish the attack chain. [e8f6b91cd5774079]
2. **Extract the EDR-killing tool binary and perform static analysis.** Look for:
   - Embedded target lists: SystemKiller contains 1,210 hashed process names; extract and identify hashing algorithm (compare against known hash sets from DefenderKiller or other BYOVD tools).
   - Driver files embedded or dropped: check for KSLDriver.sys, RTCore64.sys, DBUtil_2_3.sys, or other legitimate signed drivers packaged with the tool.
   - Base tool lineage: compare code structure, embedded resources, and strings against open-source BYOVD tools (DefenderKiller, Process Hacker driver abuse modules) to identify forks or derivatives.
   [e8f6b91cd5774079]
3. **Trace lateral movement paths through corporate groups.** When initial compromise occurs at one organization (e.g., financial services company) and ransomware deploys at a related organization (e.g., manufacturing subsidiary), investigate:
   - Shared identity infrastructure: Active Directory trusts, federated SSO, VPN access across entities.
   - Network connectivity: site-to-site VPN, shared datacenter, cloud tenant relationships.
   - Credential overlap: service accounts, admin accounts with access to both environments.
   - Initial access broker intelligence: check if IAB provided network topology or credentials with broader reach than single organization.
   [e8f6b91cd5774079]
4. **Analyze the ransomware encryptor binary.** For Rust-based encryptors (Emperador, similar families):
   - Cryptographic implementation: identify algorithm (ChaCha20, AES, RSA), key derivation, nonce generation.
   - Geo-blocking logic: extract excluded country lists (CIS countries suggest Russian nexus but are weak attribution alone).
   - Performance optimizations: check for multi-threading, partial file encryption, fast-mode options.
   - Service and process termination: identify targeted services (databases, backup, Exchange, VMware).
   [e8f6b91cd5774079]
5. **Reconstruct the pre-ransomware reconnaissance phase.** Check for:
   - Network discovery: ARP scans, ping sweeps, SMB enumeration.
   - Share discovery: net view commands, PowerShell Get-SmbShare, manual UNC path access.
   - Backup identification: queries for Veeam, Veritas, Windows Backup, shadow copies.
   - Domain admin hunting: BloodHound, net group /domain, LDAP queries.
   [e8f6b91cd5774079]
6. **Hunt for AI-assisted development artifacts in deployment scripts.** When analyzing batch files, PowerShell scripts, or configuration files associated with the campaign, check for:
   - Rapid iterative revisions: multiple script versions with slight variations within hours.
   - Consistent code patterns: uniform error handling, logging, variable naming that suggests LLM generation.
   - Unusual comments: overly detailed explanations or unnatural phrasing.
   Note: These are weak signals; do not attribute based on coding style alone. [e8f6b91cd5774079]
7. **Pivot on the vulnerable driver across your telemetry.** Check for other campaigns or previous compromises using the same driver:
   - Query historical driver load events for KSLDriver.sys across your environment.
   - Check certificate details: issuer, serial number, timestamp to distinguish legitimate driver versions from attacker-staged versions.
   - Cross-reference known CVE associations with the driver.
   [e8f6b91cd5774079]
8. **Investigate ransomware-as-a-service (RaaS) indicators.** For Emperador or similar groups:
   - Data leak site (DLS) monitoring: track victim listings, ransom note templates, communication channels.
   - Affiliate patterns: compare TTPs, infrastructure, and timelines across multiple victims to distinguish affiliate operations.
   - Payment and negotiation infrastructure: Tox IDs, email addresses, cryptocurrency wallets.
   [e8f6b91cd5774079]

## Detection ideas
- Alert on driver load events where KSLDriver.sys (or other known BYOVD drivers: RTCore64.sys, DBUtil_2_3.sys) is loaded by unsigned or unexpected processes (Sysmon EventID 6, Security EventID 4697/4698). After legitimate uses are baselined, any unexpected load is high severity. [e8f6b91cd5774079]
- Flag process termination loops: parent process terminating >10 security product processes within 30 seconds with consistent periodicity (e.g., 5-in-30-seconds threshold for security process kills). Query process termination events (Sysmon EventID 5, Security EventID 4689) grouped by parent PID and time window. [e8f6b91cd5774079]
- Monitor for Rust-compiled executables with ChaCha20 crypto primitives attempting to disable Windows recovery features (shadow copies via vssadmin delete, bcdedit /set commands, wmic shadowcopy delete, disabling Safe Mode via bcdedit, Task Manager/Registry Editor disablement via registry modifications). [e8f6b91cd5774079]
- Alert on lateral movement between organizations within a corporate group: authentication from financial services entity to manufacturing subsidiary (or similar cross-entity patterns) using service accounts or admin credentials, especially when followed by security tool termination or ransomware deployment. [e8f6b91cd5774079]
- Detect mass file encryption with CIS country exclusions: file rename operations across network shares excluding paths or systems with Russian/CIS locale/timezone indicators, combined with ransom note creation (README.txt, DECRYPT.txt, etc.). [e8f6b91cd5774079]

## Response checks
- Immediately isolate systems showing BYOVD driver loads or security process termination loops. Do not wait for encryption; the driver load + termination pattern is sufficient compromise indicator.
- Rotate credentials for all accounts with access across the corporate group, especially service accounts, domain admins, and VPN/federation credentials. Lateral movement between entities suggests credential overlap or shared infrastructure.
- Revoke and re-issue certificates, tokens, or SSO sessions for accounts that could traverse organizational boundaries within the corporate group.
- Review Active Directory trust relationships, federated SSO configurations, and site-to-site VPN connections between entities. Assess whether trust architecture enabled lateral movement.
- Audit EDR and logging coverage on systems that were compromised. BYOVD attacks often target systems with weak or no EDR coverage first; ensure visibility is uniform.
- Review and remediate shadow copy, backup, and recovery mechanisms. Ransomware disables these before encryption; validate they are functional and test restoration procedures.
- For RaaS groups (Emperador, etc.), monitor data leak sites for victim postings. Engage law enforcement and ransomware negotiation specialists early if data exfiltration is suspected.

## Pitfalls
- Process termination patterns with fixed intervals (like SystemKiller's 5-second loop) are strong behavioral signatures, but attackers can evade by spacing out terminations or switching drivers. Maintain a watchlist of all known BYOVD drivers and alert on any unexpected kernel driver load, not just specific filenames. [e8f6b91cd5774079]
- Open-source tool derivatives (SystemKiller from DefenderKiller) can be clustered by comparing embedded target lists, but absence of exact hash matches does not prove distinct tooling. Extract and diff process name hashes, driver files, and code structure to identify forks and evolution. [e8f6b91cd5774079]
- RaaS groups claiming CIS country exclusions in geo-blocking logic is a weak attribution signal (easily false-flagged). Treat it as a hypothesis strengthened by Russian-language ransom notes, affiliate infrastructure in Russian-speaking forums, or operational timing aligned with Russian business hours, but do not attribute based on geo-blocking alone. [e8f6b91cd5774079]
- Performance metrics advertised by ransomware groups (e.g., "103.47s/100,000 files") are marketing claims, not verified benchmarks. Collect competing claims from other groups and test in sandboxes to assess whether optimizations indicate specific developer skill or are exaggerated. [e8f6b91cd5774079]
- AI-assisted script development leaves artifacts like rapid iterative revisions and consistent code patterns, but these are weak signals. When analyzing PowerShell/batch scripts in campaigns, track modification timestamps and coding style consistency to flag potential LLM use, but do not attribute based on coding style alone. Require infrastructure or operational overlaps for clustering. [e8f6b91cd5774079]
- Lateral movement within corporate groups may appear as "two separate incidents" if you scope investigations by legal entity rather than technical infrastructure. When initial compromise at Organization A is followed by ransomware at Organization B, investigate shared identity, network, and credential infrastructure immediately. [e8f6b91cd5774079]
- KSLDriver.sys is a legitimate Microsoft-signed driver used in some commercial software. Before alerting on every load, inventory legitimate uses in your environment (software inventory, driver signing logs). The decisive signal is unexpected load by unsigned/unexpected process, not the driver filename alone. [e8f6b91cd5774079]

## Open questions
- What are the specific IOC hashes for SystemKiller and Emperador encryptor binaries mentioned in the BleepingComputer article?
- What is the complete list of 1,210 hashed process names embedded in SystemKiller, and what hashing algorithm is used?
- What specific script patterns indicate AI-assisted development that Symantec identified in Emperador campaigns?
- What is the initial access vector used by Emperador to breach the financial services company before lateral movement?
- What infrastructure overlaps exist between Emperador victims (payment sites, C2 infrastructure, data leak site hosting, Tox IDs, cryptocurrency wallets)?
- Is the KSLDriver.sys driver the same vulnerable driver used by other BYOVD tools, and what CVE does it exploit? What privilege escalation mechanism does the driver abuse?
- Where is the full Symantec report with complete IOC list, YARA rules, and detailed technical analysis?
- What is the ransom demand range and payment conversion rate for Emperador?
- How does the "103.47s/100,000 files" encryption speed claim compare to other Rust-based ransomware families (BlackCat, Hive, Agenda)?
- What is the relationship between Emperador and other RaaS groups? Are there operational overlaps or shared affiliate populations?
- What is the dwell time between initial compromise and ransomware deployment for Emperador victims?

## Sources
- e8f6b91cd5774079-threat: https://www.bleepingcomputer.com/news/security/emperador-ransomware-uses-new-systemkiller-tool-to-disable-security/