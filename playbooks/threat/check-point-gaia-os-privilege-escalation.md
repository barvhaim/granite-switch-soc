---
agent: threat
version: 1
updated: '2026-12-15'
last_confirmed: '2026-12-15'
sources: 1
claims: 77
single_source_claims: 40
uncited_claims: 37
confidence: low
from_proposal: 20261122-141531.json
---

# Check Point Gaia OS privilege escalation via unauthenticated socket (CVE-2026-123039)

## When it applies
- Check Point Firewall, Multi-Domain Security Management Server, Scalable Platforms, Security Gateway, or Security Management Server incidents.
- Appliance compromise investigations where initial web exploitation is followed by privilege escalation and backdoor deployment.
- Incidents involving TSGA backdoor or TSProxy malware (previously seen in Ivanti appliance attacks).
- Post-exploitation lateral movement from network security appliances to VMware ESXi hosts.
- Active exploitation reports from late October 2024 onwards affecting Check Point customers.

## Triage signals
- Unauthenticated connections to `/tmp/dynamic_socket` from non-Clish wrapper processes. [02c1dcd61c66dc6c]
- Commands executed via `/tmp/dynamic_socket` without the default Clish wrapper, indicating direct socket usage. [02c1dcd61c66dc6c]
- Use of `system()` sink in commands sent to `dynamic_socket` (uncommon in legitimate traffic). [02c1dcd61c66dc6c]
- Commands commonly associated with exploitation (privilege escalation, persistence mechanisms) sent to DynamicCLI daemon. [02c1dcd61c66dc6c]
- Webshells deployed on Check Point appliances, especially in publicly accessible directories. [02c1dcd61c66dc6c]
- TSGA backdoor or TSProxy malware artifacts on Check Point infrastructure. [02c1dcd61c66dc6c]
- Lateral movement from Check Point gateway appliances to VMware ESXi hosts, especially followed by wiper malware deployment. [02c1dcd61c66dc6c]
- Exploitation of Mobile Access portal (PHP2Shell vulnerabilities) preceding privilege escalation activity. [02c1dcd61c66dc6c]

## Investigation path
1. **When Check Point customer reports compromise in late October 2024 or later, immediately check for CVE-2026-123039 exploitation.** Check Point observed active exploitation against couple dozen customers since late October. This is an active campaign. [02c1dcd61c66dc6c]

2. **Perform incident response triage from Check Point customer telemetry.** Query logs for compromise of Mobile Access portal as initial entry point. Look for PHP2Shell exploitation attempts against Mobile Access endpoints. [02c1dcd61c66dc6c]

3. **Conduct root cause analysis of system logs and process history to identify PHP2Shell vulnerability exploitation.** Check Mobile Access portal logs for injection attempts, file uploads, or unauthenticated access to restricted endpoints. PHP2Shell vulnerabilities in Mobile Access portal are the initial access vector. [02c1dcd61c66dc6c]

4. **Reverse engineer and perform vulnerability analysis of DynamicCLI daemon to understand CVE-2026-123039.** The vulnerability: DynamicCLI daemon runs as root, listens on world-writable Unix socket `/tmp/dynamic_socket` without authentication, allows command execution as root via socket messages. Any unprivileged process can connect to the socket and execute arbitrary commands as root. [02c1dcd61c66dc6c]

5. **Hunt for exploitation artifacts via socket monitoring and command logging.** Check for:
   - Connections to `/tmp/dynamic_socket` from processes other than Clish wrapper
   - Commands executed without Clish wrapper (indicates direct socket abuse)
   - Use of `system()` sink function in commands sent to socket (uncommon in legitimate traffic)
   - Privilege escalation commands (user creation, permission changes, service modifications)
   - Persistence mechanism creation (cron jobs, startup scripts, service modifications)
   [02c1dcd61c66dc6c]

6. **Perform malware and artifact analysis via file system forensics.** Hunt for:
   - Webshells on compromised Check Point gateways (look in web-accessible directories)
   - TSGA backdoor artifacts
   - TSProxy malware artifacts
   - Unusual binaries in `/tmp`, `/var/tmp`, `/opt`, or other writable directories
   [02c1dcd61c66dc6c]

7. **Correlate malware samples with historical threat intelligence.** TSGA backdoor and TSProxy were previously observed in Ivanti appliance attack campaigns. If you find these families on Check Point infrastructure, check for infrastructure overlap (C2 domains/IPs, certificates, build artifacts) with known Ivanti campaigns to assess whether same or affiliated threat actor. [02c1dcd61c66dc6c]

8. **Track lateral movement from compromised gateway to VMware ESXi hosts.** Check network logs for:
   - Connections from Check Point appliance to ESXi management interfaces (port 443, 902)
   - ESXi API calls originating from Check Point appliance IPs
   - File transfers from Check Point to ESXi hosts
   - Credential use on ESXi hosts that may have been harvested from Check Point appliance
   [02c1dcd61c66dc6c]

9. **Investigate ESXi host forensics for wiper malware deployment.** When lateral movement to ESXi is confirmed, immediately check for:
   - Destructive malware samples on ESXi datastores
   - VM disk files that have been encrypted or destroyed
   - ESXi system files that have been deleted or corrupted
   - Ransom notes or attacker communications
   [02c1dcd61c66dc6c]

10. **Cross-reference with PHP2Shell and other Check Point CVEs.** The post mentions PHP2Shell vulnerabilities in Mobile Access portal but provides no specific CVE identifiers. Also mentions CVE-2026-93616 and CVE-2026-85102 (RCE flaws from September). Check whether these were used in the same campaign or by the same actor; correlation strengthens attribution. [02c1dcd61c66dc6c]

## Detection ideas
- **Unauthenticated socket access:** Monitor `/tmp/dynamic_socket` for connections from processes other than Clish wrapper. Alert on any non-Clish process opening socket connection. [02c1dcd61c66dc6c]
- **Commands without Clish wrapper:** Log all commands executed via DynamicCLI daemon; alert when commands are executed without default Clish wrapper (indicates direct socket usage bypassing legitimate interface). [02c1dcd61c66dc6c]
- **system() sink usage:** Flag commands sent to `dynamic_socket` that use `system()` sink function (uncommon in legitimate traffic, indicates code execution attempt). [02c1dcd61c66dc6c]
- **Privilege escalation commands:** Alert on commands associated with privilege escalation sent to DynamicCLI: user creation, permission changes, sudo modifications, service account changes. [02c1dcd61c66dc6c]
- **Webshell deployment:** Hunt for new PHP, JSP, or CGI files in web-accessible directories on Check Point appliances; check file creation timestamps and content for webshell signatures. [02c1dcd61c66dc6c]
- **TSGA/TSProxy IOCs:** Alert on TSGA backdoor or TSProxy malware artifacts (hashes, C2 domains, file paths, process names). Cross-reference with Ivanti campaign IOCs. [02c1dcd61c66dc6c]
- **Lateral movement to ESXi:** Monitor network connections from Check Point appliances to ESXi management interfaces (port 443, 902); alert on ESXi API calls from unexpected source IPs. [02c1dcd61c66dc6c]
- **Wiper deployment:** Alert on destructive malware indicators on ESXi hosts: bulk file deletion, disk encryption, ransom note creation. [02c1dcd61c66dc6c]

## Response checks
- Immediately patch CVE-2026-123039 on all Check Point Gaia OS systems. Check Point released patches; apply them urgently.
- Audit `/tmp/dynamic_socket` permissions and access controls. While patching, consider temporarily restricting socket access via file permissions or SELinux policies as interim mitigation (verify compatibility with legitimate processes).
- Rotate all credentials that could have been harvested from compromised Check Point appliances: administrator passwords, SSH keys, certificates, VPN credentials, API tokens.
- Review and remove unauthorized persistence mechanisms: cron jobs, startup scripts, service modifications, backdoor accounts.
- Hunt for and remove webshells from Check Point appliances; check web server logs for access patterns to identify other compromised systems or attacker infrastructure.
- When TSGA backdoor or TSProxy malware is found, immediately scope to all Check Point and Ivanti appliances in environment—these families pivot between appliance vendors.
- Isolate compromised Check Point appliances from network until full remediation; do not simply patch and return to service without forensic validation.
- When lateral movement to ESXi is confirmed, immediately check for wiper deployment and prioritize ESXi host isolation, snapshot restoration, and data recovery procedures.
- Audit all network segmentation between Check Point appliances and ESXi management networks; compromised edge security appliances should not have direct access to hypervisor management.
- Review firewall rules and access controls on ESXi hosts; restrict management access to known-good administrative jump hosts only.
- Coordinate with Check Point support and threat intelligence teams for additional IOCs and detection guidance; active exploitation campaign may have additional TTPs not yet public.

## Pitfalls
- **PHP2Shell CVE identifiers are not provided.** The post references 'PHP2Shell vulnerabilities' in Mobile Access portal but provides no CVE numbers or technical details. Hunt from behavior (unauthenticated access, file upload, code execution) until primary Check Point advisory is located. [02c1dcd61c66dc6c]
- **Timeline between initial PHP2Shell exploitation and CVE-2026-123039 privilege escalation is unknown.** Understanding dwell time helps scope incident response and determine what credentials or data may have been accessed. Check logs for time delta between initial compromise indicators and privilege escalation. [02c1dcd61c66dc6c]
- **TSGA and TSProxy sample similarity between Check Point and Ivanti campaigns is unconfirmed.** Are samples identical, or do they show evolution/customization for Check Point environments? Infrastructure overlap is stronger attribution evidence than shared malware family names alone. [02c1dcd61c66dc6c]
- **Wiper malware variant on ESXi hosts is not specified.** Understanding payload helps attribute and assess blast radius. Check for ransomware, destructive wipers, or data exfiltration components. [02c1dcd61c66dc6c]
- **Geographic or vertical distribution of 'couple of dozen customers' is not disclosed.** Targeting patterns (geography, industry verticals, organization size) may reveal attacker objectives or victim selection criteria. [02c1dcd61c66dc6c]
- **Relationship between CVE-2026-93616, CVE-2026-85102 (September RCE flaws) and this campaign is unclear.** Were these used in the same campaign or by the same actor? Correlation strengthens attribution but requires infrastructure or tooling overlap. [02c1dcd61c66dc6c]
- **BleepingComputer article is secondary reporting.** Primary vendor report from Check Point likely contains more technical detail, IOCs, detection guidance, and remediation steps. Locate and review original Check Point advisory. [02c1dcd61c66dc6c]
- **Absence of specific exploit commands or payloads means detection rules must be behavioral.** Focus on socket access patterns, command characteristics, and post-exploitation artifacts rather than signature-based IOCs. [02c1dcd61c66dc6c]

## Open questions
- What are the specific PHP2Shell CVE identifiers exploited in the Mobile Access portal? [02c1dcd61c66dc6c]
- What is the timeline between initial PHP2Shell exploitation and CVE-2026-123039 privilege escalation? Understanding dwell time helps scope incident response. [02c1dcd61c66dc6c]
- Are TSGA backdoor and TSProxy samples from this campaign identical to Ivanti campaign samples, or do they show evolution/customization for Check Point environments? [02c1dcd61c66dc6c]
- What specific commands or payloads were sent to `/tmp/dynamic_socket` during exploitation? Sample exploit traffic would enable precise detection rules. [02c1dcd61c66dc6c]
- What wiper malware variant was deployed on ESXi hosts? Understanding payload helps attribute and assess blast radius. [02c1dcd61c66dc6c]
- What is the geographic or vertical distribution of affected customers? This could reveal targeting patterns. [02c1dcd61c66dc6c]
- Were CVE-2026-93616 and CVE-2026-85102 (September RCE flaws) used in the same campaign or by the same actor? [02c1dcd61c66dc6c]
- What is the primary Check Point vendor report referenced by this article? Original advisory likely contains more technical detail and IOCs. [02c1dcd61c66dc6c]
- What authentication or access controls were intended for `/tmp/dynamic_socket` before the vulnerability? Understanding design helps assess whether this is a configuration issue or code defect. [02c1dcd61c66dc6c]
- Has Check Point identified the initial compromise method for attacker credentials used to access Mobile Access portal (phishing, credential stuffing, previous breach)? [02c1dcd61c66dc6c]

## Sources
- 02c1dcd61c66dc6c-threat: https://www.bleepingcomputer.com/news/security/check-point-patches-zero-day-that-lets-hackers-get-root-access/