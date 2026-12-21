---
agent: threat
version: 1
updated: '2026-12-15'
last_confirmed: '2026-12-15'
sources: 1
claims: 91
single_source_claims: 18
uncited_claims: 73
confidence: low
from_proposal: 20261130-161233.json
---

# Vulnerabilities in remote connection and credential management software

## When it applies
- Enterprise environments using remote connection managers (MRemoteNG, RoyalTS, mRemote, Remote Desktop Manager, etc.) with SQL Server or other database backends.
- Incident response in environments where credential theft is suspected and remote management tools are deployed.
- Vulnerability assessments of IT administrator workstations and jump boxes where connection managers aggregate credentials for lateral movement.
- Post-exploitation analysis where encrypted credential stores (.confCons, .rtsz, database tables) were exfiltrated.

## Triage signals
- Network traffic between remote connection manager clients and SQL Server backend where TLS certificate validation failures or self-signed certificate acceptance is logged. [b205feb4b9e021f2]
- File access events where non-connection-manager processes (PowerShell, cmd, file explorers, archiving tools) read or modify connection manager config files (confCons.xml, .rtsz, database connection strings). [b205feb4b9e021f2]
- Database connection logs showing remote connection manager authentication followed by unusual queries against credential storage tables or columns. [b205feb4b9e021f2]
- Exfiltration of connection manager configuration files in incident telemetry (file copies, network uploads, staging in temp directories). [b205feb4b9e021f2]
- Authentication attempts using credentials that were only stored in remote connection managers, especially after credential store files were accessed. [b205feb4b9e021f2]

## Investigation path
1. **When investigating credential theft in environments using remote connection managers, check if SQL Server backend connections are used and look for network positioning (ARP/DNS spoofing) that could enable MITM against improperly validated TLS.** CVE-2026-87867 (MRemoteNG): client accepts any certificate from SQL Server without validation, enabling MITM attacks to intercept encrypted credential tables and database login credentials. The vulnerability allows an attacker with network positioning (same subnet, compromised gateway/switch, ARP spoofing capability) to present a fraudulent certificate and capture the encrypted credential payload in transit. Pivot to network logs for ARP anomalies, unexpected gateway MAC addresses, or DNS poisoning attempts targeting SQL Server hostnames used by connection managers. [b205feb4b9e021f2]

2. **For remote connection manager credential stores, analyze the key derivation and encryption implementation to identify weak KDF vulnerabilities.** CVE-2026-87868 (MRemoteNG): uses single MD5 hash with no salt or iterations for key derivation; default passphrase is publicly known, allowing instant decryption or trivial brute-force of weak passphrases. Even with strong user-chosen passphrases, the unsalted MD5 KDF is vulnerable to offline brute-force at extreme speed (billions of attempts per second on GPU). Check vendor documentation or reverse-engineer the encryption implementation to identify:
   - Hash algorithm (MD5, SHA-1, SHA-256, bcrypt, Argon2)
   - Salt usage (none, static, per-file random)
   - Iteration count (1, 1000, 100000+)
   - Default/fallback passphrase if implemented
   Hunt for exfiltrated credential store files (.confCons, .rtsz, database exports) in incident telemetry and assess offline attack feasibility. [b205feb4b9e021f2]

3. **Reconstruct the combined exploitation pattern when both vulnerabilities are present.** The highest-impact attack path:
   1. Use CVE-2026-87867 (MITM via improper certificate validation) to intercept SQL backend traffic and obtain encrypted credential table
   2. Use CVE-2026-87868 (weak KDF) to brute-force the encryption passphrase offline and decrypt all stored RDP/SSH/VNC/database passwords
   3. Use decrypted credentials for lateral movement, privilege escalation, or data access
   This chain converts network positioning into full credential compromise. When investigating lateral movement or privilege escalation, check if the attacker had network MITM capability during the timeframe when connection manager clients were active. [b205feb4b9e021f2]

4. **Hunt for credential store file exfiltration by monitoring file access patterns.** Look for:
   - Non-connection-manager processes reading confCons.xml (MRemoteNG), .rtsz (RoyalTS), or similar config files
   - File copies to temp directories, user Downloads, or external storage
   - Network uploads via FTP, HTTP, SMB, cloud storage APIs
   - Archive operations (zip, 7z, rar) including connection manager config paths
   - Process: (NOT mRemoteNG.exe, RoyalTS.exe) AND FileAccess: (*confCons.xml, *.rtsz)
   Exfiltrated credential stores can be cracked offline at the attacker's convenience; detection must occur at the file-access stage, not at credential usage. [b205feb4b9e021f2]

5. **For SQL Server backend MITM investigations, correlate certificate validation events with connection manager sessions.** Query SQL Server logs, connection manager logs, and network packet captures for:
   - SQL Server TLS handshakes with certificate validation failures that did not terminate the connection
   - Self-signed or unexpected certificate presentations on SQL Server port (default 1433)
   - Connection manager client source IPs that differ from expected workstation inventory
   - Multiple connections to SQL Server from same client with different certificates
   Tools like Wireshark can inspect TLS handshakes; look for Certificate messages with unexpected issuers/subjects that were accepted without client-side errors. [b205feb4b9e021f2]

6. **When you discover compromised connection manager credentials, immediately scope adjacent Windows infrastructure for abnormal access.** Connection managers aggregate credentials for:
   - RDP/SSH access to servers, workstations, network devices
   - Database administrator accounts (SQL Server, MySQL, PostgreSQL, Oracle)
   - VNC/remote control tools
   - Hypervisor management (vCenter, Hyper-V)
   - Cloud provider consoles and CLI tools
   Treat connection manager compromise as potential domain-wide credential exposure. Hunt authentication logs for use of harvested credentials, especially privileged accounts or infrastructure access outside normal patterns. [b205feb4b9e021f2]

7. **Coordinate disclosure and patching with vendor, documenting version ranges and evidence.** For MRemoteNG CVE-2026-87867/87868, only version 1.76.20 was confirmed vulnerable, but vendor did not provide range of affected versions. When coordinating disclosures:
   - Explicitly document tested version(s)
   - Request affected version range from vendor
   - If vendor does not respond, caveat that other versions may be affected
   - Note disclosure timeline, CVD process used (e.g., CERT Polska), and vendor responsiveness
   Incomplete version information creates false sense of security; clearly communicate uncertainty in advisories and investigations. [b205feb4b9e021f2]

## Detection ideas
- Monitor network telemetry for connection manager processes (mRemoteNG.exe, RoyalTS.exe, etc.) connecting to SQL Server ports (1433, 1434) with TLS metadata showing certificate validation failures or self-signed cert acceptance. Requires deep packet inspection or SSL/TLS decryption (with appropriate legal/policy authorization). [b205feb4b9e021f2]
- Alert on file access events (DeviceFileEvents, Sysmon Event ID 11) where non-connection-manager processes read or modify files ending in confCons.xml, .rtsz, or in paths like \mRemoteNG\, \RoyalTS\, \RemoteDesktopManager\. Baseline legitimate access patterns first to reduce false positives from backup/sync tools. [b205feb4b9e021f2]
- Flag ARP spoofing or DNS poisoning attempts targeting SQL Server hostnames used by connection manager clients. Monitor for ARP cache changes, duplicate IP announcements, or DNS responses with unexpected IPs for known SQL Server FQDNs. [b205feb4b9e021f2]
- For environments with EDR, create behavioral detection: connection manager process (parent) → credential usage (RDP, SSH, database connection) from unexpected source, correlated with recent file exfiltration or network anomalies. This detects post-compromise use of stolen credentials. [b205feb4b9e021f2]
- In SQL Server audit logs, detect unusual queries against connection manager credential storage tables (if connection manager uses SQL backend for credential storage rather than local files). Look for SELECT statements against credential tables from unexpected source IPs or at unusual times. [b205feb4b9e021f2]

## Response checks
- Immediately patch affected remote connection manager versions. For MRemoteNG: check if vendor has released patches for CVE-2026-87867/87868 and determine fixed version number. If patches are not available, consider migrating to alternative connection managers with proper certificate validation and strong KDF (bcrypt, Argon2, PBKDF2 with high iteration counts).
- Rotate all credentials stored in connection manager credential stores, prioritizing:
   1. Domain administrator and privileged service accounts
   2. Database administrator credentials
   3. Infrastructure management credentials (vCenter, Hyper-V, network devices)
   4. Any credentials used for lateral movement or sensitive system access
   Assume compromised if exfiltration or MITM evidence exists; rotate even without confirmed credential usage.
- Review and enforce network segmentation to prevent ARP spoofing and MITM attacks. Implement:
   - Dynamic ARP Inspection (DAI) on switches
   - Port security and MAC address binding
   - Private VLANs or microsegmentation for management networks
   - IPsec or encrypted tunnels for SQL Server backend connections
   Treat connection manager backend connections as high-value attack paths requiring dedicated security controls.
- Audit and lock down connection manager configuration files. Implement:
   - File system ACLs restricting read/write to connection manager process and IT administrators only
   - File integrity monitoring (FIM) alerting on unauthorized access
   - Disable user ability to export credential stores or change encryption passphrases without admin approval
   - Consider using Windows EFS or BitLocker to encrypt volumes containing credential stores
- For SQL Server backend connection managers, enforce certificate pinning or certificate validation at application layer. If the connection manager does not support proper validation:
   - Deploy SQL Server with valid, trusted CA-signed certificates
   - Use VPN or IPsec tunnels for connection manager → SQL Server traffic
   - Monitor for certificate changes or unexpected certificate presentations
- Review connection manager usage policies. Consider:
   - Restricting connection manager deployment to dedicated jump boxes or bastion hosts
   - Implementing just-in-time (JIT) credential retrieval instead of persistent storage
   - Using PAM solutions (CyberArk, Thycotic, HashiCorp Vault) instead of local credential stores
   - Requiring multi-factor authentication before connection manager unlocks credential store
- Hunt authentication logs for abnormal use of credentials stored in connection managers, especially after suspected exfiltration or MITM. Look for:
   - Credential usage from unexpected source IPs or geolocations
   - Lateral movement patterns using administrative credentials
   - Database access outside normal business hours or by accounts that rarely authenticate
   - Failed authentication attempts that could indicate brute-force testing of harvested credentials

## Pitfalls
- Remote connection manager tools are high-value targets for APT and ransomware operators because they aggregate credentials for lateral movement. Do not treat connection manager compromise as a single-user incident; scope impact assumes domain-wide credential exposure until proven otherwise. [b205feb4b9e021f2]
- Weak KDF vulnerabilities (MD5 without salt, single-iteration hashes) enable offline brute-force at extreme speed. GPU cracking rigs can test billions of MD5 hashes per second; a weak passphrase (8 characters, lowercase + digits) can be cracked in minutes. Even 'strong' passphrases (12+ characters, mixed case, symbols) are vulnerable to dictionary + rule-based attacks given enough time. Do not assume credential stores are safe just because a passphrase is set. [b205feb4b9e021f2]
- Improper certificate validation (CVE-2026-87867) requires network positioning (ARP spoofing, compromised gateway, etc.) to exploit. This does NOT mean the vulnerability is low-severity or unexploitable. Attackers with initial workstation compromise or guest network access can often achieve network MITM, especially on flat networks or networks with weak segmentation. Assess your network architecture before dismissing MITM risks. [b205feb4b9e021f2]
- MRemoteNG vulnerability disclosure did not provide affected version range beyond 1.76.20. When only one version is confirmed vulnerable but vendor does not clarify range, treat all versions as potentially affected until vendor issues explicit guidance. Update advisories and playbooks when vendor provides complete version information. [b205feb4b9e021f2]
- File reputation checks alone are insufficient for detecting connection manager credential store exfiltration—the files are legitimate configuration files with valid digital signatures (if any). Detection must focus on access patterns (unexpected process, unusual timing, file staging) rather than file hash or signature. [b205feb4b9e021f2]
- Default passphrases for connection manager encryption are publicly documented or trivially discoverable. When assessing offline brute-force risk, test against default passphrase first; if default was used, decryption is instant regardless of encryption algorithm strength. Audit connection manager deployments for default passphrase usage. [b205feb4b9e021f2]
- Credential manager compromise during incident response may not leave direct evidence if the attacker used MITM or exfiltration techniques. Absence of 'credential accessed' or 'password decrypted' logs does not mean credentials were not stolen. Correlate network anomalies (ARP spoofing, file access, SQL connections) with subsequent lateral movement to infer credential theft even without explicit evidence. [b205feb4b9e021f2]

## Open questions
- What is the actual range of MRemoteNG versions affected by CVE-2026-87867 and CVE-2026-87868 beyond 1.76.20? Has vendor released patches and what are fixed version numbers?
- What is the default passphrase value that allows instant decryption of MRemoteNG credential stores? (Likely documented in source code or public advisories, but not stated in this card.)
- Are there known exploitations of these vulnerabilities in the wild, particularly targeting enterprise credential stores or IT administrator workstations?
- What proportion of MRemoteNG deployments use SQL Server backends vs. local file storage? This determines exposure scope for CVE-2026-87867.
- Do other remote connection managers (RoyalTS, Remote Desktop Manager, mRemote) share similar vulnerabilities (improper cert validation, weak KDF)? Are there CVEs or advisories for competing products?
- What detection coverage exists for SQL Server TLS MITM attacks in common EDR/NDR products? Can they identify certificate validation failures that do not terminate connections?
- How many organizations deploy connection managers on dedicated jump boxes vs. general-purpose IT workstations? Jump box deployment limits exposure scope.
- What is best practice for connection manager encryption: local encryption with strong KDF, PAM integration with JIT retrieval, or hardware-backed key storage (TPM, HSM)?

## Sources
- b205feb4b9e021f2-threat: https://cert.pl/en/posts/2026/11/CVE-2026-87867/
