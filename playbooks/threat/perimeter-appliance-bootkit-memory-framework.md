---
agent: threat
version: 1
updated: '2026-12-15'
last_confirmed: '2026-12-15'
sources: 2
claims: 76
single_source_claims: 20
uncited_claims: 25
confidence: medium
from_proposal: 20261212-075034.json
---

# Perimeter appliance bootkits and memory-only Windows frameworks for long-term espionage

## When it applies
- Investigations of compromised network appliances (NetScaler, F5, Palo Alto, Fortinet) showing suspicious persistence through firmware upgrades.
- APT espionage campaigns targeting telecommunications, aerospace, or critical infrastructure with multi-month dwell times.
- Memory-only malware frameworks on Windows servers (IIS, SharePoint, Exchange, StoreFront) that survive reboots via re-entry mechanisms.
- Webshells targeting ASP.NET machine keys (ValidationKey, DecryptionKey) for session forgery.
- Zero-day exploitation of internet-facing enterprise applications (SharePoint, Citrix, etc.).

## Triage signals
- Network appliance showing persistence through firmware upgrades, configuration resets, or reboots. [78a5104c9a35517d, 63c17351d4500ae2]
- Modified system utilities on appliances (tar, shell binaries) with unexpected checksums or compilation timestamps. [78a5104c9a35517d, 63c17351d4500ae2]
- Apache/IIS modules that suppress their own access log entries. [78a5104c9a35517d, 63c17351d4500ae2]
- Hidden configuration rules on network appliances allowing specific HTTP headers to bypass authentication or MFA. [78a5104c9a35517d, 63c17351d4500ae2]
- IIS worker processes (w3wp.exe) or WinRM processes (wsmprovhost.exe) with large memory allocations and no corresponding disk artifacts. [78a5104c9a35517d]
- IIS log gaps or timestamp anomalies on SharePoint, Exchange, or StoreFront servers. [78a5104c9a35517d]
- WinRM sessions originating from w3wp.exe processes. [78a5104c9a35517d]
- Webshells disguised as legitimate application pages (SharePoint SignOut.aspx, etc.) that access ASP.NET cryptographic keys. [78a5104c9a35517d, 63c17351d4500ae2]
- Large base64-encoded payloads in HTTP cookies or Set-Cookie headers. [78a5104c9a35517d, 63c17351d4500ae2]
- LSASS memory reads from w3wp.exe or wsmprovhost.exe. [78a5104c9a35517d]
- Compressed archives in C:\ProgramData disguised as .log or .logs files. [78a5104c9a35517d]
- Kerberos PKINIT authentication (Event ID 4768 with preauth type 16) from workstations using server or domain controller identities. [78a5104c9a35517d]

## Investigation path
1. **When a network appliance (NetScaler, F5, Palo Alto, Fortinet) shows signs of compromise, immediately check bootloader and core system utility integrity before assuming firmware upgrade will clean it.** Compare checksums of FreeBSD/Linux bootloader components, tar/compression utilities, and shell binaries against known-good baselines. Look for compilation timestamps that are significantly older than expected (e.g., 2011 driver in 2026 system). In the FLASHHILL case, the bootkit replaced the FreeBSD bootloader and patched in-memory filesystems before kernel start without modifying the compressed kernel file on disk—standard firmware upgrade detection missed it. [78a5104c9a35517d, 63c17351d4500ae2]

2. **For appliances showing bootkit indicators, analyze the firmware update process for weaponization.** Look for trojanized system utilities that back up and restore malicious components during legitimate upgrades. SMOKEHILL trojanized the bsdtar utility on NetScaler to back up FLASHHILL before firmware upgrades and restore it afterward, weaponizing the appliance's own update process for persistence. Check how the appliance's update process works (what tools it calls, what it preserves) and hunt for modifications to those tools. [78a5104c9a35517d, 63c17351d4500ae2]

3. **Enumerate all loaded Apache/IIS modules and compare against baseline.** On NetScaler, FreeBSD, or Linux appliances, check Apache module directories for non-standard modules. On IIS servers, enumerate application pool modules and native modules. WINDHILL (Apache backdoor module in C) provided command execution, file manipulation, and network proxying while actively suppressing its own access log entries. The module used a static RC4 key in handshakes, allowing post-capture decryption if you have PCAP. [78a5104c9a35517d, 63c17351d4500ae2]

4. **Inspect network appliance configuration files for hidden authentication bypass rules.** Look for routing rules that allow requests with specific HTTP headers to skip normal login or MFA. On NetScaler, these rules were copied between HA-paired devices and survived configuration backups—cleaning one gateway is insufficient. Check both members of HA pairs plus configuration backup files. [78a5104c9a35517d, 63c17351d4500ae2]

5. **For compromised IIS/SharePoint/Exchange/StoreFront servers, perform memory forensics on w3wp.exe and wsmprovhost.exe processes.** Look for reflectively loaded .NET assemblies, large memory allocations without corresponding disk files, and patterns indicating modular frameworks. COLDSTART operated entirely in memory with 9 core assemblies and 30 plugins, one of the most expansive memory-only frameworks Mandiant observed in 2026. Memory forensics is required because reboots wipe the framework, leaving only re-entry mechanisms on disk. [78a5104c9a35517d, 63c17351d4500ae2]

6. **Hunt for ASP.NET machine key theft webshells.** Search SharePoint application directories (C:\inetpub\wwwroot\wss) and StoreFront directories for: (a) legitimate-looking pages with unexpected code (SignOut.aspx reading ValidationKey/DecryptionKey), (b) global.asax modifications with decryption capabilities, (c) pages responding to unusual HTTP headers with ASP.NET auto-generated key material. PEATWIRE disguised as SharePoint SignOut page, FLOATWIRE targeted StoreFront servers, PHASEWIRE hid in malicious global.asax. These webshells enable session forgery by stealing the keys used to protect ViewState and session cookies. [78a5104c9a35517d, 63c17351d4500ae2]

7. **If ASP.NET machine key theft is confirmed, immediately rotate all keys and invalidate existing sessions.** Modify web.config to set new ValidationKey and DecryptionKey values, restart application pools, and force user re-authentication. Stolen keys allow attackers to forge legitimate-looking session data indefinitely until keys are rotated. [78a5104c9a35517d, 63c17351d4500ae2]

8. **Reconstruct memory-only framework capabilities from plugin artifacts.** For frameworks like COLDSTART, catalog plugins by function: reconnaissance (AD discovery, system discovery, share enumeration), lateral movement (WinRM, WMI), privilege escalation (ADCS certificate abuse, credential dumping), collection (file harvesting, database credential theft), exfiltration (protocol tunneling, traffic disguise), and anti-forensics (AMSI/ETW patching, log editing, timestomping). Expect 20-40 plugins in mature frameworks. [78a5104c9a35517d, 63c17351d4500ae2]

9. **Hunt for LSASS memory dumping from web application processes.** w3wp.exe and wsmprovhost.exe should never read LSASS memory under legitimate operations. EDR query: `process_name:("w3wp.exe" OR "wsmprovhost.exe") AND (action:"memory_read" AND target_process:"lsass.exe")`. When memory frameworks have this capability, they harvest credentials without dropping tools like Mimikatz to disk. [78a5104c9a35517d]

10. **Trace multi-hop WinRM lateral movement chains.** Look for EventID 4648 (logon with explicit credentials) where the source process is w3wp.exe or wsmprovhost.exe and the target is a remote system (TargetServerName != localhost). Chain these events across SCCM servers, Exchange servers, and domain controllers. COLDSTART used multi-hop WinRM proxying to hide lateral movement within legitimate administrative protocols. [78a5104c9a35517d]

11. **Hunt for ADCS PKINIT certificate abuse for privilege escalation.** Check for: (a) unusual certificate requests to Active Directory Certificate Services from service accounts (e.g., SCCM service accounts), (b) Kerberos AS-REQs using PKINIT (Event ID 4768 with preauth type 16) from workstations authenticating as domain controllers or servers, (c) certificate requests immediately following suspected compromise. COLDSTART included a plugin to create fraudulent certificates through AD CS; Plume Castle used this to escalate from SCCM service accounts to Domain Admin. [78a5104c9a35517d]

12. **Check for data staging and exfiltration disguised as legitimate traffic.** Look for: (a) compressed archives in C:\ProgramData with .log or .logs extensions (check magic bytes for ZIP/RAR/7z), (b) exfiltration disguised as JPEG or other image traffic (check for unusual file sizes/frequency from enterprise servers), (c) chained WinRM proxy paths used for exfiltration. COLDSTART staged archives as .log/.logs files and had a plugin to split exfiltrated files into smaller pieces disguised as JPEG images. [78a5104c9a35517d]

13. **Investigate IIS log gaps and timestamp anomalies.** Cross-reference IIS logs with network flow records to identify missing entries that correspond to actual traffic. COLDSTART systematically edited IIS logs to erase malicious requests—gaps or timestamp anomalies indicate anti-forensic activity. [78a5104c9a35517d]

14. **Hunt for AMSI and ETW patching in memory.** Monitor for suspicious SetThreadContext, VirtualProtect, or similar API calls targeting AMSI/ETW components from web application processes or unusual contexts. COLDSTART plugins interfered with AMSI and ETW to disable security monitoring. Memory integrity protections (HVCI) help but are not universal. [78a5104c9a35517d]

15. **For zero-day exploitation timing, correlate compromise events with vendor patch release dates.** Plume Castle exploited CVE-2026-56164 as a zero-day in May 2026, two months before Microsoft's July patch, to re-establish access to SharePoint servers they had previously compromised and lost access to after earlier patches. If an adversary goes quiet for weeks after detection, anticipate return with zero-day or novel technique rather than assuming successful eviction. [78a5104c9a35517d, 63c17351d4500ae2]

16. **Trace C2 infrastructure routing through compromised intermediate devices.** Look for traffic routed through VoIP systems, PBX equipment, NAS devices, residential routers, or other compromised infrastructure. Plume Castle routed attacks through suspected compromised devices to hide true attacker location. Source IP reputation and geolocation become unreliable—fingerprint the C2 protocol itself (JARM, JA3, HTTP patterns). [78a5104c9a35517d, 63c17351d4500ae2]

## Detection ideas
- **NetScaler/appliance bootloader integrity:** Compare bootloader hash against known-good baseline; alert on modification of FreeBSD/Linux bootloader or boot sequence. Check for trojanized system utilities (tar, shell binaries). [78a5104c9a35517d, 63c17351d4500ae2]
- **Apache/IIS module anomaly detection:** Enumerate loaded modules and compare against baseline; alert on presence of non-standard modules or modules that modify logging behavior. Inspect for static encryption keys in module handshakes. [78a5104c9a35517d, 63c17351d4500ae2]
- **Network appliance authentication bypass rules:** Inspect configuration files for routing rules that allow HTTP requests with specific headers to skip authentication or MFA; alert on hidden or non-standard authentication bypass rules that persist in HA sync or backup configurations. [78a5104c9a35517d, 63c17351d4500ae2]
- **Memory-only .NET framework detection:** Monitor for in-memory .NET assembly loading patterns indicative of modular frameworks; alert on process memory containing multiple related .NET assemblies without corresponding disk artifacts; correlate with AMSI/ETW suppression attempts. [78a5104c9a35517d, 63c17351d4500ae2]
- **ASP.NET key theft webshell detection:** Monitor SharePoint/ASP.NET application directories for pages exhibiting non-standard behavior such as access to ViewState ValidationKey or DecryptionKey; alert on global.asax modifications or unexpected code execution contexts. Enable Enhanced IIS Logging and inspect Set-Cookie headers for large base64-encoded payloads. [78a5104c9a35517d, 63c17351d4500ae2]
- **LSASS memory reads from web processes:** `process_name:("w3wp.exe" OR "wsmprovhost.exe") AND (action:"memory_read" AND target_process:"lsass.exe")`. [78a5104c9a35517d]
- **WinRM from IIS worker processes:** `process_name:"w3wp.exe" AND network_connection:(protocol:"WinRM" OR port:5985 OR port:5986)`. IIS worker processes should not normally initiate WinRM sessions. [78a5104c9a35517d]
- **Multi-hop WinRM lateral movement:** `SecurityEvent | where EventID == 4648 and ProcessName has "w3wp.exe" and TargetServerName != "localhost" | extend IsMultiHop = iff(TargetServerName != ComputerName, true, false) | where IsMultiHop == true`. [78a5104c9a35517d]
- **ADCS fraudulent certificate creation:** Alert on unusual certificate requests or issuance through AD CS from web application service accounts or unexpected principals; monitor for Kerberos AS-REQs using PKINIT (Event ID 4768 with preauth type 16) from unexpected sources. [78a5104c9a35517d]
- **Archive staging in ProgramData:** Identify files in C:\ProgramData with .log or .logs extensions that are actually compressed archives (check magic bytes for ZIP/RAR/7z headers). [78a5104c9a35517d]
- **IIS log editing detection:** Monitor IIS logs for systematic edits or gaps in timestamp sequences, particularly after suspicious SharePoint endpoint requests. Cross-reference IIS logs with network flow records to identify missing entries. [78a5104c9a35517d]
- **AMSI/ETW tampering:** Alert on attempts to disable, modify or interfere with AMSI or ETW from web application processes; monitor for suspicious SetThreadContext, VirtualProtect or similar API calls targeting AMSI/ETW components. [78a5104c9a35517d, 63c17351d4500ae2]
- **Timestamp manipulation:** Monitor for file timestamp modifications on SharePoint, StoreFront or other web-facing servers where timestamps are set to dates significantly in the past or matching nearby legitimate files; alert on suspicious SetFileTime API calls from web application contexts. [78a5104c9a35517d, 63c17351d4500ae2]
- **Suspicious exfiltration traffic patterns:** Identify outbound connections from SharePoint/StoreFront/NetScaler to VoIP systems, PBX equipment, NAS devices or residential routers; alert on data exfiltration disguised as JPEG image transfers with unusual size/frequency patterns from enterprise servers. [78a5104c9a35517d, 63c17351d4500ae2]

## Response checks
- When bootkit on network appliance is confirmed, do not rely on firmware upgrade or configuration reset for remediation. Completely re-image from known-good firmware, and audit all HA-paired devices and configuration backups for the same compromise.
- After bootkit removal, change all appliance credentials (admin passwords, SSH keys, API tokens) and rotate any certificates issued by the appliance.
- When ASP.NET machine key theft is confirmed, immediately rotate ValidationKey and DecryptionKey in web.config, restart application pools, and force user re-authentication across all affected applications.
- Memory-only frameworks are wiped by reboot, but rebooting is not remediation—hunt for re-entry mechanisms (webshells, zero-days, authentication bypasses, stolen keys) that bring the framework back.
- After IIS/SharePoint/Exchange compromise, audit all application pool identities and service accounts for privilege escalation. Rotate credentials for accounts that could have been harvested from LSASS or used for lateral movement.
- Review and restrict WinRM access: disable WinRM on servers that don't require it, enforce credential guard to protect credentials in memory, and audit which accounts can initiate remote WinRM sessions.
- Audit certificate enrollment permissions in Active Directory Certificate Services; restrict which accounts can request certificates for server or domain controller identities.
- Enable Enhanced IIS Logging to capture request/response bodies and cookies—this helps detect ViewState exploitation and large base64 payloads.
- Implement network segmentation to prevent web servers from directly accessing domain controllers, SCCM servers, or backup infrastructure via WinRM/WMI.
- Review backup architecture: ensure offline or air-gapped backups exist and are tested. Memory frameworks with collection plugins will exfiltrate and potentially delete on-network backups.

## Pitfalls
- Firmware upgrades on network appliances do not remove bootkits that weaponize the update process itself (SMOKEHILL restoring FLASHHILL). Complete re-imaging from known-good source is required. [78a5104c9a35517d, 63c17351d4500ae2]
- Rebooting servers to wipe memory-only frameworks is insufficient if the re-entry mechanism (webshell, stolen ASP.NET keys, authentication bypass rules) remains. The framework will return. [78a5104c9a35517d, 63c17351d4500ae2]
- IIS log gaps or missing entries are anti-forensic activity, not logging misconfigurations. Always cross-reference logs with network flow data and Windows event logs. [78a5104c9a35517d]
- WinRM sessions from w3wp.exe are not normal administrative activity—they indicate post-exploitation frameworks with lateral movement capabilities. [78a5104c9a35517d]
- ASP.NET auto-generated machine keys (when no explicit key is set in web.config) are weaker than expected—FLOATWIRE revealed them via crafted HTTP headers. Always set explicit ValidationKey and DecryptionKey. [78a5104c9a35517d, 63c17351d4500ae2]
- Zero-day re-entry after patching shows sophisticated actors track their lost access and research new vulnerabilities to regain it. When an adversary goes quiet for weeks after detection, anticipate return with zero-day or novel technique. [78a5104c9a35517d, 63c17351d4500ae2]
- C2 routed through compromised VoIP/PBX/NAS/router infrastructure makes source IP reputation and geolocation unreliable. Fingerprint the protocol itself (JARM, JA3, HTTP patterns) and look for behavioral anomalies. [78a5104c9a35517d, 63c17351d4500ae2]
- The specific HTTP headers used in NetScaler authentication bypass rules, the exact RC4 key in WINDHILL, and the full COLDSTART plugin catalog are not disclosed in public reporting. Hunt from behavior and patterns, not from IOC lists. [78a5104c9a35517d, 63c17351d4500ae2]
- Attribution overlap between vendor names (PLUME CASTLE, UNC6851, Storm-2562) is claimed but not proven with disclosed evidence. Treat as vendor tracking names for the same activity cluster unless you have independent infrastructure or code overlap. [78a5104c9a35517d, 63c17351d4500ae2]

## Open questions
- What specific HTTP headers or header values were used in the NetScaler authentication bypass rules?
- What is the exact RC4 key used in WINDHILL's handshake for post-capture decryption?
- What are the specific plugin names and hashes for COLDSTART's 30 plugins beyond the general categories described?
- What specific VoIP systems, PBX equipment, NAS devices and router models were observed as compromised infrastructure proxies?
- How did Plume Castle initially discover and exploit CVE-2026-56164 as a zero-day—internal research capability or purchased?
- What is the typical dwell time for Plume Castle intrusions before detection, and what collection methods allowed discovery of the FLASHHILL bootkit?
- What is the evidence overlap linking UNC6851, Storm-2562, and PLUME CASTLE beyond vendor attribution claims?
- Did any NetScaler deployments without high-availability configuration get compromised, or were HA pairs specifically targeted for rule persistence?
- What is the suspected NetScaler vulnerability that allowed initial access alongside SharePoint CVE-2026-56164? Citrix confirmed evidence but technical details are not public.
- What specific 'earlier fixes' had Microsoft shipped that caused Plume Castle to lose SharePoint access before re-entering via CVE-2026-56164?

## Sources
- 78a5104c9a35517d-threat: https://thehackernews.com/2026/12/sharepoint-0-day-exploited-2-months-pre.html
- 63c17351d4500ae2-threat: https://securityaffairs.com/205275/apt/sharepoint-zero-day-exploited-two-months-before-patch-as-hackers-compromise-netscaler-firewalls.html