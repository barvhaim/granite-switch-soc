---
agent: vuln
version: 2
updated: '2026-12-15'
last_confirmed: '2026-12-15'
sources: 2
claims: 37
single_source_claims: 22
uncited_claims: 10
confidence: medium
from_proposal: 20261130-044038.json
---

# Ivanti Connect Secure zero-day vulnerability chains (authentication bypass + privilege escalation)

## When it applies
- Enterprise SSL VPN appliances, especially Ivanti Connect Secure (formerly Pulse Secure)
- Other network edge devices with web-based management interfaces that handle authentication, file upload, and system administration functions
- Appliances with legacy CGI interfaces and complex request routing logic

## Root cause pattern
Ivanti Connect Secure has a history of chained zero-day exploitation. The October 2026 campaign by UTA0576 demonstrates a three-stage chain:

1. **Authentication bypass (CVE-2026-104935)**: HTTP header manipulation (X-DSCGI-PATH) in requests to `/dana-na/auth/url_default/welcome.cgi` routes requests to privileged CGI endpoints without authentication checks. [0d73801f83967f60-vuln]
2. **Privilege escalation (CVE-2026-111357)**: Missing authentication for a critical function (CWE-306) allows an authenticated user to escalate to root privileges. The internal broker component (dsinvoked) trusts configuration cache (DSCache) data without authentication checks, allowing web server privileges to execute commands as root. [0d73801f83967f60-vuln, ab05c63a337904f3-vuln]
3. **File upload to known path (CVE-2026-118527)**: Predictable identifier generation (CWE-340) allows an attacker to upload files to predictable paths on the appliance file system (e.g., `/home/runtime/tmp/<MD5(filename)>`). [0d73801f83967f60-vuln, ab05c63a337904f3-vuln]

The chain delivers unauthenticated root access, enabling credential theft, Active Directory reconnaissance, and anti-forensics (selective log deletion). [0d73801f83967f60-vuln]

## Patch gap and residual risk
Ivanti released a staged patch on October 13, 2026 that fixed only CVE-2026-104935 (authentication bypass), leaving CVE-2026-111357 (privilege escalation) and CVE-2026-118527 (predictable upload) unpatched until October 29. This created a **16-day window** where:
- Systems patched on Oct 13 remained vulnerable to authenticated attackers
- Any credentials stolen before Oct 13 patching could still be used to achieve root access via the remaining chain links
- The moderate-severity file upload bug (CVSS 4.3) remained critical when chained with stolen credentials [ab05c63a337904f3-vuln]

## Investigation path
1. **Check for CVE-2026-104935 authentication bypass indicators**: Review web server logs for requests to `/dana-na/auth/url_default/welcome.cgi` with unusual `X-DSCGI-PATH` header values, especially paths pointing to `/home/webserver/htdocs/dana/fb/smb/wu.cgi` or `/home/runtime/tmp/<MD5-pattern>`. [0d73801f83967f60-vuln]
2. **Hunt for file system artifacts in temporary directories**: Check `/tmp/`, `/home/runtime/tmp/`, and `/data/.icscap/` for attacker-staged tools. In the UTA0576 campaign, these included Python scripts (ml.py, rq5.py, mk.py, rr.py, h.py) and Perl scripts (ics-root-run-inband-*.pl). [0d73801f83967f60-vuln]
3. **Investigate privilege escalation to root**: Look for evidence of CVE-2026-111357 exploitation—authenticated sessions that gain root privileges without expected administrative actions. Check process execution logs for unexpected child processes spawned by web server or system daemon processes. Specifically, baseline normal interaction patterns between web server processes and the dsinvoked broker before alerting on anomalies (reduces false positives from legitimate admin actions). [0d73801f83967f60-vuln, ab05c63a337904f3-vuln]
4. **Check for credential theft and AD reconnaissance**: Review Active Directory audit logs for unusual queries targeting Windows LAPS passwords and BitLocker recovery keys. These are high-value targets for attackers with root access to VPN appliances. [0d73801f83967f60-vuln]
5. **Detect anti-forensics activity**: Look for selective deletion or temporal gaps in `/home/runtime/dlogs/debuglog` and `/var/log/audit/audit.log`. Compare file modification times against expected logging frequency to identify evidence destruction. [0d73801f83967f60-vuln]
6. **Validate Ivanti's Integrity Checker Tool results**: UTA0576 evaded the Integrity Checker by deleting log entries. Run the tool but also perform independent file system and log analysis to catch gaps the tool might miss. [0d73801f83967f60-vuln]
7. **Assess patch-gap exploitation risk**: For systems patched on Oct 13 but not Oct 29, correlate any credential access (phishing, brute-force, prior compromise, stolen backups) during the vulnerable period with privileged operations. Attackers with credentials stolen before Oct 13 could exploit CVE-2026-111357 + CVE-2026-118527 for root access through Oct 29. [ab05c63a337904f3-vuln]
8. **Internet-scale asset enumeration**: Use Criminal IP Asset Search with multiple strategies:
   - Product name in page title
   - Default login path exposed (e.g., `/dana-na/auth/url_default/welcome.cgi`)
   - SSL VPN service classification
   - Expired SSL certificates (indicates poor maintenance, likely unpatched)
   - Each search strategy reveals different subsets of exposed assets; combine results for complete coverage [ab05c63a337904f3-vuln]

## Variant hypotheses
- Other enterprise VPN and network security appliances with similar architectural patterns: SSL VPNs (Fortinet FortiGate, Palo Alto GlobalProtect, Cisco AnyConnect), web proxies, and network edge devices with web-based management interfaces and CGI backends. [0d73801f83967f60-vuln]
- HTTP header/URL routing mismatches in other web application frameworks, especially those with custom request routing logic or legacy CGI interfaces. To hunt variants, enumerate all custom HTTP headers used for internal routing (X-DSCGI-PATH, X-Forwarded-*, X-Original-URL) and test whether they bypass authentication checks. [0d73801f83967f60-vuln]
- Missing authentication checks (CWE-306) in admin, debug, or maintenance endpoints. When auditing similar appliances, enumerate all endpoints and verify that privilege checks are consistently enforced, especially for file upload, command execution, and configuration change functions. Check for internal brokers or IPC mechanisms that trust configuration caches or message queues without verifying caller authentication. [0d73801f83967f60-vuln, ab05c63a337904f3-vuln]
- Predictable file upload paths (CWE-340) in other appliances. Audit file upload handlers for path construction logic; check if temporary file paths use weak randomness, deterministic naming (MD5 of filename), or allow attacker-controlled path components. [0d73801f83967f60-vuln]

## Detection ideas
- **Authentication bypass detection**: Alert on HTTP requests to `/dana-na/auth/url_default/welcome.cgi` where the `X-DSCGI-PATH` header value does not match the requested URL path, or points to internal CGI paths like `/home/webserver/htdocs/dana/fb/smb/wu.cgi` or `/home/runtime/tmp/`. [0d73801f83967f60-vuln]
- **File system artifact hunting**: Scan `/tmp/`, `/home/runtime/tmp/`, and `/data/.icscap/` for unexpected Python or Perl scripts, especially those with short random names or patterns like `ics-root-run-inband-*.pl`. [0d73801f83967f60-vuln]
- **Anti-forensics detection**: Monitor for selective deletion or temporal gaps in appliance audit logs (`/var/log/audit/audit.log`) and debug logs (`/home/runtime/dlogs/debuglog`). [0d73801f83967f60-vuln]
- **Credential access detection**: Alert on unusual Active Directory queries from VPN appliance service accounts, especially queries targeting LAPS passwords or BitLocker recovery keys. [0d73801f83967f60-vuln]
- **IPC abuse detection**: Baseline normal web server to dsinvoked broker interaction patterns before alerting on anomalies (reduces false positives from legitimate admin actions). Alert on unusual commands or payloads sent to privileged brokers from web handlers. [ab05c63a337904f3-vuln]
- **Patch-gap exploitation**: During known patch gaps, monitor for authenticated administrative actions from accounts that may have been compromised before the first patch. Correlate credential exposure timelines with privileged operations. [ab05c63a337904f3-vuln]

## Pitfalls
- A moderate-severity file upload vulnerability (CVSS 4.3) becomes critical when chained with authentication bypass. Do not dismiss low/moderate CVEs in edge devices; assess them in the context of other known vulnerabilities. [0d73801f83967f60-vuln, ab05c63a337904f3-vuln]
- Ivanti's Integrity Checker Tool can be evaded by deleting specific log entries. Use it as one signal among many, not as a definitive compromise indicator. [0d73801f83967f60-vuln]
- Appliances with internet exposure and privileged network access (like VPN gateways) are high-value targets. Treat any authentication bypass on such devices as critical, even if standalone impact seems limited. [0d73801f83967f60-vuln]
- **Patch gaps leave residual risk**: After a partial fix, any credentials stolen before patching can still be used to exploit remaining unpatched chain links. Don't assume patching the authentication bypass eliminates the threat if privilege escalation and file upload remain vulnerable. [ab05c63a337904f3-vuln]
- **Internet-scale asset searches miss subsets**: Single-criterion searches (e.g., only product name) will miss assets findable via other methods (default paths, certificate status, service tags). Use multiple complementary search strategies. [ab05c63a337904f3-vuln]

## Sources
- 0d73801f83967f60-vuln: https://www.rapid7.com/blog/post/etr-additional-ivanti-connect-secure-zero-days-exploited-in-the-wild-cve-2026-111357-cve-2026-118527 (Ivanti Connect Secure CVE-2026-104935, CVE-2026-111357, CVE-2026-111857, UTA0576, October 2026)
- ab05c63a337904f3-vuln: https://osintteam.blog/inside-the-ivanti-connect-secure-triple-zero-day-attack-an-analysis-of-three-cves-d4b48642d58d (Ivanti Connect Secure detailed chain analysis: dsinvoked broker trust, DSCache without authentication, 16-day patch gap, Criminal IP Asset Search enumeration)
