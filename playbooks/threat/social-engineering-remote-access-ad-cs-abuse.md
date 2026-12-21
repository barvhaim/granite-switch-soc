---
agent: threat
version: 5
updated: '2026-12-15'
last_confirmed: '2026-12-15'
sources: 3
claims: 100
single_source_claims: 63
uncited_claims: 21
confidence: medium
from_proposal: 20261130-010937.json
---

# Social engineering via Teams/RMM leading to AD CS abuse (ESC1/ESC8) or domain-wide compromise

## When it applies
- IT/help desk impersonation via Microsoft Teams, Slack, or collaboration platforms followed by remote access tool (Quick Assist, TeamViewer, AnyDesk) usage.
- Portable runtime staging (Python, Bun, Java, Node.js) from user-writable directories after unexpected remote sessions.
- Active Directory Certificate Services (AD CS) compromise investigations involving certificate template abuse (ESC1) or NTLM relay to Web Enrollment (ESC8).
- Privilege escalation from workstation access to domain admin via certificate-based authentication.
- **Vishing (voice phishing) targeting IT help desks to reset credentials and MFA devices without malware deployment.** [21c5dafdec70168c]
- **MSI-based Node.js backdoor campaigns that pivot from initial user access to domain infrastructure via WinRM lateral movement.** [3906a981456d9259]

## Triage signals
- Teams/Slack messages or calls from external tenants with IT support, help desk, or admin-themed display names requesting remote access approval. [e26238c5b4c5c7e7, 3906a981456d9259]
- **Google Voice or VoIP-originated calls to IT help desk followed within 30 minutes by MFA device resets or credential resets for the same user account.** [21c5dafdec70168c]
- Quick Assist (or approved RMM tool) process spawning archive extraction followed by creation of KB-prefixed, numbered, or temp directories under user AppData/profile. [e26238c5b4c5c7e7, 3906a981456d9259]
- **PowerShell downloading MSI packages from cloud storage (Azure Blob, OneDrive, Dropbox) during or immediately after remote support tool sessions.** [3906a981456d9259]
- Portable runtimes (bun.exe with version metadata, python.exe, java.exe, javaw.exe, node.exe) executing scripts (.js, .py, .java) from non-standard paths immediately after remote session initiation. [e26238c5b4c5c7e7, 3906a981456d9259]
- **Node.js runtime executing loaders from LocalAppData with nonstandard file extensions (.tmp, .ini, .dat, .bin, .cfg) or receiving JavaScript through standard input rather than a .js file.** [3906a981456d9259]
- Renamed runtimes launching reconnaissance commands (ipconfig, tasklist, Windows version queries, WMI SecurityCenter2 queries) from uncommon locations. [e26238c5b4c5c7e7, 3906a981456d9259]
- LDAPS (port 636), SMB (port 445), or Kerberos (port 88) connections from workstations initiated by portable runtimes to domain infrastructure. [e26238c5b4c5c7e7]
- **WinRM network connections (TCP 5985) from workstations initiated by user-context processes (Node.js, PowerShell) to domain controllers, certificate authorities, or multiple domain-joined systems.** [3906a981456d9259]
- Certificate requests where requester identity ≠ Subject/SubjectAltName (ESC1 indicator). [e26238c5b4c5c7e7]
- AD CS Web Enrollment access (/certsrv/) by machine accounts from devices that don't match the machine account name (ESC8 identity-to-source mismatch). [e26238c5b4c5c7e7]
- Kerberos PKINIT authentication (Event ID 4768 with preauth type 16) from workstations using domain controller or server identities. [e26238c5b4c5c7e7]
- Automated containment blocking 1,000+ authentication attempts but data exfiltration succeeding via excluded privileged account. [e26238c5b4c5c7e7]
- **Privilege escalation from initial access to domain administrator in under 1 hour (40-minute median observed in 2025 Muddled Libra activity).** [21c5dafdec70168c]
- **NTDS.dit dumping combined with password vault access in the same incident timeline.** [21c5dafdec70168c]

## Investigation path
1. **When Teams/collaboration platform shows suspicious remote access requests, correlate external tenant metadata with session approval.** Pull Teams collaboration telemetry for: external tenant creation date, display names (IT support, help desk, admin themes), chat/call timestamps, and Quick Assist (or RMM tool) process start times. The signal is not the RMM tool itself but the staging and runtime execution that follows user approval. [e26238c5b4c5c7e7, 3906a981456d9259]

2. **For vishing campaigns, correlate help desk call logs with VoIP provider patterns and MFA reset events.** Check for: (a) Google Voice or other VoIP numbers (70%+ of attacker calls in 2025 Muddled Libra activity); (b) calls claiming lost MFA devices or locked accounts; (c) MFA device enrollment events (StrongAuthenticationMethodAdded, UserAuthenticationMethodRegistered) or password resets within 30 minutes of call; (d) first authentication from newly enrolled device to privileged accounts or sensitive resources within 1 hour. This chain proves vishing-driven credential compromise. [21c5dafdec70168c]

3. **Trace the portable runtime staging chain from remote session to network connections.** Query endpoint telemetry for: Quick Assist parent → archive extraction child → KB-prefixed directory creation → portable runtime (bun.exe, python.exe, java.exe, node.exe) execution → script launch → network connections on ports 636, 445, 88, 5985. Use ProcessVersionInfoOriginalFileName to survive renaming. [e26238c5b4c5c7e7, 3906a981456d9259]

4. **For MSI-based Node.js implants, reconstruct the installation and execution chain.** Look for: (a) PowerShell or cmd.exe downloading .msi from cloud storage during remote session; (b) msiexec /qn silent installation to LocalAppData; (c) MSI custom actions extracting encrypted implant, loader, and legitimate Node.js runtime; (d) persistence via Run key or Startup folder named EdgeUpdate or similar masquerading names; (e) node.exe executing loader with nonstandard extension or via standard input; (f) JavaScript implant performing HTTPS long-polling C2, host/domain reconnaissance, screen capture, and lateral movement tasking. [3906a981456d9259]

5. **Reconstruct reconnaissance activity from renamed or legitimate runtimes.** Look for: ipconfig /all, tasklist, systeminfo, Windows version registry queries, WMI SecurityCenter2 AntivirusProduct queries, display adapter checks (VM/sandbox detection), disk information queries. These are benign admin commands but become high-confidence compromise indicators when launched by portable runtimes from user-writable directories following unauthorized remote sessions. [e26238c5b4c5c7e7, 3906a981456d9259]

6. **For domain reconnaissance, hunt ADSI queries and lateral movement preparation.** Check for: (a) ADSI searches for objectClass=computer with operatingSystem filters targeting Windows Server; (b) ADSI user enumeration including description attributes; (c) net user /domain, net session, net use; (d) Test-Connection or Get-CimInstance Win32_PingStatus with randomized sleep jitter (anti-detection); (e) resolution of domain controller and certificate authority addresses. TLS hides LDAP query content from passive inspection; require endpoint process telemetry + directory service logs to confirm AD reconnaissance intent. [e26238c5b4c5c7e7, 3906a981456d9259]

7. **Identify AD CS assessment activity.** Check for: LDAPS connections from workstations to domain controllers, SMB connections to CA servers, certificate template enumeration. TLS hides LDAP query content from passive inspection; require endpoint process telemetry + directory service logs to confirm AD CS reconnaissance intent. [e26238c5b4c5c7e7]

8. **For ESC1 exploitation: correlate CA request/issuance events with requester vs. subject identity mismatch.** Pull Certification Authority audit logs (Event IDs 4886 certificate request, 4887 certificate issuance). ESC1: low-privileged account requests certificate with Subject/SubjectAltName containing high-privilege identity (domain admin, enterprise admin, privileged service) and template allows client authentication. Certificate issuance = privilege escalation regardless of template name. [e26238c5b4c5c7e7]

9. **For ESC8 exploitation: identify NTLM relay via identity-to-source mismatch.** Check: (a) EFSRPC activity on legitimate machine (PetitPotam coercion indicators); (b) CA Web Enrollment logs (/certsrv/certfnsh.asp, /certsrv/certnew.cer) showing machine account authentication from wrong device; (c) certificate issuance to machine account; (d) Kerberos PKINIT from attacker workstation using obtained certificate. The chain proves relay. [e26238c5b4c5c7e7]

10. **Trace post-certificate activity.** For ESC1: check for DCSync replication (domain controller replication telemetry, Defender for Identity alerts) within seconds of certificate issuance. For ESC8: check for PKINIT authentication (Event ID 4768 with preauth type 16 - PKINIT) from workstations using domain controller identities, followed by privileged access attempts. [e26238c5b4c5c7e7]

11. **For WinRM lateral movement, correlate credential-backed access to identity infrastructure.** Look for: (a) WinRM connections (TCP 5985) initiated by PowerShell, Node.js, or user-context processes to domain controllers, certificate authorities, or high-value servers; (b) RemoteUrl patterns ending in ':5985/wsman'; (c) bulk connection attempts to dozens of domain-joined systems within hours; (d) NTDS.dit access or password vault dumping following WinRM access. This indicates shift from reconnaissance to Active Directory compromise. [3906a981456d9259, 21c5dafdec70168c]

12. **Hunt for containment bypass via excluded accounts.** When automated disruption blocks 1,000+ attempts, enumerate every compromised identity and validate exclusion lists. In the Microsoft case, one excluded privileged account supported data exfiltration (renamed Rclone as SearchApp.exe, 20 concurrent SFTP transfers, 3-year file scope). Manual containment required for accounts that cannot be automatically restricted. [e26238c5b4c5c7e7]

13. **Check for persistence via issued certificates or RMM tools.** Issued authentication certificates remain valid until expiration or revocation. Query CA database for certificates issued to compromised identities during the incident window. Revoke certificates AND reset account passwords/terminate Kerberos sessions, because certificate revocation does not retroactively invalidate TGTs or service tickets already issued via PKINIT. For RMM persistence, check for newly installed remote access tools, scheduled tasks, or modified RMM configurations. [e26238c5b4c5c7e7, 21c5dafdec70168c]

14. **For ransomware-focused intrusions, check for data exfiltration before encryption.** Look for: (a) Microsoft 365/SharePoint access outside normal patterns; (b) bulk file downloads or archive creation; (c) uploads to external cloud storage (Google Drive, OneDrive external tenants, Dropbox); (d) >50-100 GB exfiltration within 24-48 hour window preceding ransomware deployment. Average dwell time for Muddled Libra in 2025 was 1.3 days from initial access to ransomware. [21c5dafdec70168c]

15. **Map data exfiltration paths.** Look for: renamed file transfer tools (Rclone, curl, wget with unexpected names), recursive copy operations, external SFTP/FTP/WebDAV destinations, high-concurrency transfers. In the Microsoft case, SearchApp.exe was Rclone with 20 concurrent transfers targeting files up to 3 years old. [e26238c5b4c5c7e7]

16. **For Node.js implants, analyze C2 infrastructure and fallback mechanisms.** Extract: (a) active C2 domains (often Azure cloudapp domains); (b) HTTPS long-polling patterns; (c) JavaScript task delivery format; (d) dormant blockchain-based C2 discovery logic (e.g., Ethereum smart contract queries for updated C2 URLs). Even disabled fallback mechanisms indicate operator sophistication and should be documented for infrastructure resilience assessment. [3906a981456d9259]

## Detection ideas
- Alert on Teams/Slack messages or calls from external tenants with IT/support/admin display names followed within 1 hour by Quick Assist or RMM tool execution and subsequent archive extraction or unusual directory creation under user profiles. [e26238c5b4c5c7e7, 3906a981456d9259]

- **CloudAppEvents ChatCreated with IsExternalUser==true followed by MessageEvents/CallActivityEvents within same ThreadId, then remote support tool process tree in DeviceProcessEvents within same timeframe (1-hour window).** [3906a981456d9259]

- **Google Voice or VoIP-originated calls to IT help desk phone numbers followed within 30 minutes by AuditLogs operations 'Reset password', 'Reset user password', 'Add strong authentication method', or Entra ID events StrongAuthenticationMethodAdded, UserAuthenticationMethodRegistered.** [21c5dafdec70168c]

- **New device enrollment in Microsoft Entra ID (AuditLogs OperationName 'Add device' or 'Update device') followed within 1-2 hours by high-risk sign-ins (SigninLogs with RiskLevelDuringSignIn=='high') or privileged access from that device.** [21c5dafdec70168c]

- Flag portable runtimes (bun.exe, python.exe, java.exe, javaw.exe, node.exe) executing scripts from KB-prefixed directories, temp directories, or user-writable AppData locations, especially when parent process is RMM tool. Use ProcessVersionInfoOriginalFileName to detect renamed binaries. [e26238c5b4c5c7e7, 3906a981456d9259]

- **Node.exe executing from LocalAppData with nonstandard file extensions (.tmp, .ini, .dat, .bin, .cfg) OR receiving JavaScript through standard input rather than a .js file (ProcessCommandLine contains node.exe but not .js).** [3906a981456d9259]

- **PowerShell spawning from remote support tool process tree and writing .msi files to Downloads, AppData, or Temp directories.** [3906a981456d9259]

- Detect reconnaissance commands (ipconfig, tasklist, systeminfo, WMI SecurityCenter2 queries, display adapter checks) launched by non-standard parent processes (portable runtimes, node.exe) from uncommon paths. [e26238c5b4c5c7e7, 3906a981456d9259]

- **ADSI queries enumerating objectClass=computer with operatingSystem filters OR user objects with description attributes, spawned from PowerShell or Node.js, followed by Test-Connection or Get-CimInstance Win32_PingStatus with randomized sleep intervals.** [3906a981456d9259]

- **Screen capture via PowerShell spawned from Node.js parent: command line contains 'CopyFromScreen', 'ToBase64String', 'System.Drawing.Bitmap', and 'WriteAllText'.** [3906a981456d9259]

- Alert on LDAPS (636), SMB (445), Kerberos (88) network connections from workstations initiated by portable runtimes, especially when destination is domain controller or CA server. [e26238c5b4c5c7e7]

- **WinRM connections (TCP 5985, RemoteUrl ending in ':5985/wsman') initiated by user-context processes (Node.js, PowerShell with '-NoLogo -NoProfile -ExecutionPolicy Bypass', or non-administrative tools) targeting domain controllers, certificate authorities, or bulk connections to 10+ domain-joined systems within 1 hour.** [3906a981456d9259]

- **ESC1 detection:** Monitor CA audit logs (Event IDs 4886, 4887) for certificate requests where requester account ≠ certificate Subject/SubjectAltName identity AND template allows client authentication AND Subject/SAN contains privileged account (domain admin, enterprise admin, privileged service). Requires joining CA database, audit logs, and directory membership data. [e26238c5b4c5c7e7]

- **ESC8 detection:** Alert on CA Web Enrollment access (/certsrv/) by machine accounts where source device does not match machine account name, especially for domain controller or high-value server accounts. Correlate with EFSRPC activity on legitimate machine and Kerberos PKINIT from attacker workstation. [e26238c5b4c5c7e7]

- Detect Kerberos PKINIT authentication (Event ID 4768 with preauth type 16) from workstations authenticating as domain controller or server machine accounts, especially when preceded by CA certificate issuance to same identity. [e26238c5b4c5c7e7]

- Flag DCSync replication attempts (directory replication telemetry, Defender for Identity DCSync alerts) within 1 hour of certificate issuance to newly privileged accounts. [e26238c5b4c5c7e7]

- **NTDS.dit file access or dumping (comsvcs.dll MiniDump, ProcDump, ntdsutil) combined within same incident window with password vault access (KeePass, LastPass, 1Password file access or process injection).** [21c5dafdec70168c]

- **Bulk data exfiltration: >50-100 GB uploaded to external cloud storage (Google Drive, OneDrive external tenants, Dropbox, SFTP endpoints) within 24-48 hour window, especially from accounts with recent MFA resets or new device enrollments.** [21c5dafdec70168c]

- Alert on file transfer tools (rclone, curl, wget, scp, sftp) running from unexpected names (SearchApp.exe, SystemUpdate.exe, etc.) with recursive copy parameters or high concurrency flags. [e26238c5b4c5c7e7]

## Response checks
- Immediately isolate workstations showing portable runtime staging or AD CS reconnaissance activity. Do not wait for certificate issuance; the staging + LDAPS connections are sufficient compromise indicators.

- **For vishing-driven compromise, immediately revoke MFA device enrollments and reset passwords for all accounts where help desk performed resets within 24 hours of suspected vishing calls. Query VoIP call logs if available and block Google Voice or identified VoIP ranges at help desk phone system.** [21c5dafdec70168c]

- **When rapid privilege escalation detected (<1 hour to domain admin), assume full AD compromise and initiate emergency response: revoke all privileged credentials, terminate all Kerberos sessions, isolate domain controllers, and check for NTDS.dit or password vault access. Dwell time for ransomware deployment can be as low as 1.3 days from initial access.** [21c5dafdec70168c]

- Revoke all certificates issued during the incident window to compromised or potentially compromised identities. Query CA database for issuances, then revoke via CA management console or certutil.

- Reset passwords AND terminate Kerberos sessions for all accounts with certificates issued during the incident. Certificate revocation alone does not invalidate already-issued TGTs/service tickets obtained via PKINIT.

- Review and remediate AD CS misconfigurations: (a) ESC1: remove requester-supplied Subject/SAN from authentication-capable templates, enforce manager approval for privileged account certificates; (b) ESC8: enable Extended Protection for Authentication (EPA) on CA Web Enrollment, enforce HTTPS with channel binding, consider disabling Web Enrollment if not required.

- Audit automated containment exclusion lists. When disruption blocks 1,000+ attempts but one privileged account remains usable, the exclusion list is a single point of failure. Validate each exclusion and assign manual containment procedures for accounts that cannot be automatically restricted.

- Rotate credentials for all engineers with CA management rights, domain admin privileges, or access to certificate templates. Assume AD CS reconnaissance exposed CA topology and privileged identities.

- Review and enforce remote access policies: (a) restrict Quick Assist or RMM tool usage to authorized IT accounts only; (b) require manager approval for external remote sessions; (c) block portable runtime execution from user-writable directories via AppLocker or WDAC policies; (d) require external Teams contact approval workflows; (e) implement help desk verification procedures for MFA reset requests.

- **For Microsoft Entra ID environments, audit and enforce Conditional Access Policies: (a) block unmanaged device access to privileged resources; (b) enforce geo-restrictions for administrative accounts; (c) require MFA for VDI/VPN access; (d) configure risk-based conditional access. Proper CAP configuration significantly slows attacker progression.** [21c5dafdec70168c]

- **For Node.js implant incidents, hunt for MSI persistence mechanisms: check Run keys, Startup folders, scheduled tasks named EdgeUpdate or similar masquerading names. Remove persistence AND terminate orphaned Node.js processes running from LocalAppData (use setsid-detached process hunting). Container/VM teardown is most reliable for detached processes.** [3906a981456d9259]

- **When WinRM lateral movement to domain controllers or certificate authorities detected, immediately isolate source hosts, rotate all credentials accessible from compromised systems, and audit domain controller/CA logs for credential dumping, certificate issuance, or administrative changes.** [3906a981456d9259]

- Hunt for persistence beyond certificates: SSH authorized_keys additions, scheduled tasks, service installations, registry run keys, backdoor accounts. In the Microsoft case, certificate-based access was primary persistence but file transfer tools indicated preparation for sustained access. [e26238c5b4c5c7e7, 21c5dafdec70168c]

## Pitfalls
- Quick Assist or RMM tool execution alone is not compromise evidence; many organizations use these legitimately. The decisive signal is the staging chain (archive extraction → KB-prefixed directory → portable runtime → scripts → domain connections) that follows user approval. Correlate the full chain before escalating. [e26238c5b4c5c7e7, 3906a981456d9259]

- ProcessVersionInfoOriginalFileName survives file renaming and is the best pivot for hunting portable runtimes. File name alone (bun.exe, python.exe, node.exe) is easily evaded; version metadata is harder to strip. [e26238c5b4c5c7e7, 3906a981456d9259]

- **Vishing calls from Google Voice or VoIP services appear as legitimate caller IDs if the help desk system does not validate origin. 70%+ of Muddled Libra attacker calls in 2025 used Google Voice. Implement VoIP origin detection and treat VoIP-originated help desk calls as higher risk.** [21c5dafdec70168c]

- **Average time from vishing-driven initial access to domain admin in 2025 Muddled Libra activity was under 40 minutes. When you identify help desk MFA reset as compromise vector, assume hours—not days—to contain before full AD compromise.** [21c5dafdec70168c]

- ESC1 detection requires correlating CA audit events with directory membership. A low-privileged user requesting a certificate for a "User" template is benign; the same user requesting a certificate with a domain admin SAN is privilege escalation. The template name itself is not decisive; check Subject/SAN vs. requester identity. [e26238c5b4c5c7e7]

- ESC8 identity-to-source mismatch is only visible when you correlate CA Web Enrollment logs (which show authenticated identity) with source IP/device (which shows origin). IIS logs alone won't show the mismatch; you need CA request records that include both identity and source. [e26238c5b4c5c7e7]

- Certificate revocation and Kerberos session termination are separate response steps. Revoking a certificate does not terminate TGTs or service tickets already issued via PKINIT. Reset passwords or use "Revoke-AzureADUserAllRefreshToken" equivalents to force re-authentication. [e26238c5b4c5c7e7]

- Automated containment exclusions are operational necessities (break-glass accounts, monitoring services) but also single points of failure. When automated disruption blocks 1,000+ attempts but exfiltration succeeds, the exclusion list bypassed your controls. Exclusions must be continuously validated. [e26238c5b4c5c7e7]

- KB-prefixed directories are observed attacker OPSEC (possibly mimicking Microsoft KB article naming) but not universal. Hunt on the pattern (user-writable directory + portable runtime + scripts + domain connections), not only on "KB" prefix. [e26238c5b4c5c7e7]

- The Microsoft case documented two intrusions with different outcomes: Case 1 succeeded via ESC1 + DCSync + excluded account exfiltration; Case 2 was stopped by device isolation after Defender ESC8 alerts. Detection alone is not containment; isolation and credential revocation are required. [e26238c5b4c5c7e7]

- **MSI loaders staging portable runtimes (Node.js, Python) from official software distributions will have validly signed runtime binaries. Static hash-based detection will fail; hunt on behavioral chains (msiexec → download from official mirror → execution of nonstandard file extensions from that directory).** [3906a981456d9259]

- **Node.js implants can fork detached child processes using setsid() to outlive the parent interpreter. Removing the malicious package and killing the parent process is insufficient—search for orphaned Node.js processes running payload modules. Container/VM teardown is the only reliable containment.** [3906a981456d9259]

- **Dormant blockchain-based C2 discovery logic (Ethereum smart contract queries) can persist in malware even when disabled. Always reverse both active and commented-out fallback mechanisms; these indicate operator sophistication and longer campaign lifespans.** [3906a981456d9259]

- **Properly configured Conditional Access Policies significantly slow attacker progression but do not prevent compromise. Organizations with CAPs in 2025 Muddled Libra incidents had longer dwell times before ransomware, but were not immune. CAPs are defense-in-depth, not silver bullets.** [21c5dafdec70168c]

## Open questions
- What specific AD CS template names were ESC1-vulnerable in Case 1, and what enrollment permissions were configured?
- What was the time delta between Quick Assist session approval and first KB-prefixed directory creation?
- Were the external Teams tenants newly registered or existing tenants repurposed for impersonation?
- What specific EFSRPC calls did PetitPotam use in Case 2, and were MS-EFSRPC RPC filters present but bypassed?
- What was the infrastructure/tooling overlap between Case 1 and Case 2 beyond the initial Teams phishing pattern?
- Why was one privileged account excluded from automated containment in Case 1—what was its operational justification?
- What file types and total volume were exfiltrated via Rclone to the external SFTP destination?
- Were the staged Python/Bun/Java payloads custom-developed or commercially available frameworks?
- Did the attacker attempt certificate-based authentication in Case 1 after DCSync, or rely solely on dumped credentials?
- What proportion of the 16 targeted users in the second Teams wave approved remote sessions?
- **What specific Google Voice phone number patterns or registration artifacts can be fingerprinted for proactive blocking?** [21c5dafdec70168c]
- **How does Muddled Libra identify which help desk personnel are most susceptible to social engineering before calling?** [21c5dafdec70168c]
- **What is the technical mechanism used to achieve domain admin in 40 minutes—password vault exploitation, Kerberos attacks, or token manipulation?** [21c5dafdec70168c]
- **What specific authentication phrases or internal verification workflows prevent helpdesk impersonation effectively against persuasive social engineering?** [3906a981456d9259]
- **Why was the Ethereum smart contract C2 discovery mechanism disabled in recovered Node.js implant builds—operational security concerns, reliability issues, or replaced by different resilience approach?** [3906a981456d9259]
- **What credential harvesting or privilege escalation techniques were used between initial user-context Node.js access and credential-backed WinRM lateral movement to high-value systems?** [3906a981456d9259]
- **What follow-on objectives did the Node.js implant campaign achieve after establishing WinRM access to domain controllers and certificate authorities—ransomware, data exfiltration, or both?** [3906a981456d9259]

## Sources
- e26238c5b4c5c7e7-threat: https://www.microsoft.com/en-us/security/blog/2026/10/30/help-desk-impersonation-ad-cs-abuse-investigating-esc1-esc8-intrusion-paths/
- 21c5dafdec70168c-threat: https://unit42.paloaltonetworks.com/muddled-libra/
- 3906a981456d9259-threat: https://www.microsoft.com/en-us/security/blog/2026/09/02/impersonating-it-support-threat-actors-turn-remote-session-into-enterprise-wide-access/