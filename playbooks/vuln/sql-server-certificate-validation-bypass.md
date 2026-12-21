---
agent: vuln
version: 1
updated: '2026-12-15'
last_confirmed: '2026-12-15'
sources: 1
claims: 40
single_source_claims: 25
uncited_claims: 15
confidence: low
from_proposal: 20261202-081747.json
---

# SQL Server Backend Certificate Validation Bypass and Weak KDF in Thick Clients

## When it applies
- Auditing thick-client applications (desktop apps, remote connection managers, admin tools) that connect to Microsoft SQL Server backends
- Reviewing credential managers, password vaults, or connection storage applications
- Investigating certificate validation in database client libraries (ADO.NET, ODBC, JDBC)
- Hunting for weak key-derivation functions in credential encryption code

## Root cause pattern
Two related vulnerability classes in thick-client database applications:

1. **Certificate validation bypass**: The client accepts any certificate (including self-signed) when establishing TLS connections to SQL Server, often by setting `TrustServerCertificate=true` or implementing a certificate validation callback that always returns true. This enables MitM attacks to intercept the encrypted channel and steal credentials. [b205feb4b9e021f2-vuln]

2. **Weak key-derivation function**: The application encrypts stored credentials using a KDF based on unsalted, single-iteration MD5 hashing, allowing extreme-speed offline brute-force attacks when the encrypted data is obtained. Default or publicly known passphrases exacerbate the issue. [b205feb4b9e021f2-vuln]

## How it was found
MRemoteNG 1.76.20 vulnerabilities were discovered through source code analysis and network traffic inspection, examining certificate validation during SQL Server connection establishment and reverse-engineering the credential encryption implementation. [b205feb4b9e021f2-vuln]

## Trust boundaries
- **Client → SQL Server backend**: The encrypted channel should protect credentials in transit. Certificate validation bypass allows an attacker positioned between client and server to intercept this channel.
- **Encrypted credential storage → plaintext credentials**: The KDF should provide sufficient computational cost to prevent brute-force. Weak KDF allows an attacker with file access to recover plaintext credentials offline.

## Investigation path
1. **Enumerate database connection code**: Identify all code paths that establish SQL Server connections. Check for ADO.NET connection strings, SqlConnection objects, or ODBC/JDBC drivers. [b205feb4b9e021f2-vuln]
2. **Check certificate validation settings**: Search for `TrustServerCertificate=true`, `IgnoreCertificateErrors`, or custom certificate validation callbacks (`ServerCertificateValidationCallback` in .NET). If validation is disabled or always returns true, it's vulnerable to MitM. [b205feb4b9e021f2-vuln]
3. **Analyze credential encryption**: Locate where the application encrypts stored credentials (passwords, connection strings). Trace the key-derivation function. Look for MD5, SHA1, or other hash functions used directly as encryption keys without iteration or salt. [b205feb4b9e021f2-vuln]
4. **Check for default passphrases**: Search for hardcoded strings passed to KDF functions or used as encryption keys. Test if the application ships with a default passphrase that enables immediate decryption. [b205feb4b9e021f2-vuln]
5. **Test certificate validation bypass**: Set up a test SQL Server with a self-signed or invalid certificate. Configure the client to connect and observe whether it accepts the connection without warnings. Use a MitM proxy (mitmproxy, Burp) to intercept the TLS handshake and verify that credentials are captured. [b205feb4b9e021f2-vuln]
6. **Test KDF strength**: Obtain the encrypted credential file (typically an XML or config file in the user profile). Measure the key-derivation speed (hashes per second) and calculate the time to brute-force passwords of varying complexity. [b205feb4b9e021f2-vuln]
7. **Check for credential file locations**: Document where the application stores encrypted credentials (file paths, registry keys). These are the targets for attacker file exfiltration. [b205feb4b9e021f2-vuln]

## Variant hypotheses
- **Other remote connection managers**: Check similar applications (mRemoteNG forks, Remote Desktop Manager, PuTTY-based tools, SSH/RDP managers) for the same certificate validation and KDF patterns. [b205feb4b9e021f2-vuln]
- **Other database client applications**: Audit admin tools, ETL utilities, and reporting applications that connect to SQL Server, Oracle, PostgreSQL, or MySQL backends for certificate validation bypasses. [b205feb4b9e021f2-vuln]
- **Other credential encryption implementations**: Search for applications using MD5/SHA1 as KDF (instead of PBKDF2, Argon2, scrypt) in credential managers, password vaults, and browser sync features. [b205feb4b9e021f2-vuln]
- **Multi-database connection managers**: Applications supporting multiple database backends (SQL Server, MySQL, PostgreSQL) may have inconsistent certificate validation across drivers. [b205feb4b9e021f2-vuln]

## Exploitability
CVE-2026-87867 (certificate validation bypass) requires attacker to be positioned on the network path (ARP/DNS spoofing, malicious Wi-Fi). CVE-2026-87868 (weak KDF) requires attacker to obtain the encrypted credential file (via file access, malware, backup exfiltration). Both are realistic in enterprise environments. Combined impact: MitM captures current session credentials, weak KDF recovers stored credentials for all saved connections. [b205feb4b9e021f2-vuln]

## Detection ideas
- **Monitor for certificate validation warnings suppressed**: Alert on applications that connect to SQL Server with `TrustServerCertificate=true` or where certificate validation callbacks return true unconditionally. [b205feb4b9e021f2-vuln]
- **Detect ARP/DNS spoofing on network segments with thick clients**: Flag ARP cache poisoning or DNS hijacking attempts targeting segments where remote connection managers are deployed. [b205feb4b9e021f2-vuln]
- **Alert on unauthorized credential file access**: Monitor for non-application processes reading or modifying credential configuration files (e.g., `confCons.xml` for mRemoteNG). [b205feb4b9e021f2-vuln]
- **Bulk file exfiltration from user profiles**: Detect mass copying of XML/config files from user profile directories, especially those matching credential manager patterns. [b205feb4b9e021f2-vuln]
- **Network TLS metadata analysis**: Flag connections to SQL Server ports (1433/1434) where TLS handshakes show self-signed certificates accepted by clients. [b205feb4b9e021f2-vuln]

## Pitfalls
- **TrustServerCertificate=true is sometimes required**: In development or non-production environments, certificate validation is often disabled intentionally. Distinguish between acceptable risk and production exposure. [b205feb4b9e021f2-vuln]
- **Default passphrases may not be documented**: Hardcoded encryption keys or default passphrases may only be discoverable through binary analysis or source code review, not through user documentation.
- **Certificate pinning alone doesn't fix weak KDF**: Even with proper certificate validation, weak KDF still allows offline credential recovery if the attacker obtains the encrypted file through other means.
- **Credential managers may use different encryption for different connection types**: Check if the application uses strong encryption for some backends (e.g., SSH keys) but weak encryption for others (e.g., SQL Server passwords).

## Takeaways
- When auditing thick-client applications that connect to SQL Server backends, immediately check certificate validation implementation: search for `TrustServerCertificate`, `IgnoreCertificateErrors`, or `ServerCertificateValidationCallback` returning true unconditionally. [b205feb4b9e021f2-vuln]
- Weak KDF vulnerabilities are findable by searching for MD5/SHA1 hash functions used in conjunction with encryption key generation, especially where the hash output is directly used as an encryption key without iteration or salt. [b205feb4b9e021f2-vuln]
- Default passphrases in credential managers represent immediate decryption risk: search for hardcoded strings passed to KDF functions or encryption routines, especially in initialization code. [b205feb4b9e021f2-vuln]
- Connection managers that store credentials for multiple systems are high-value targets: prioritize reviewing their encryption and certificate validation code paths, as compromise exposes all stored credentials. [b205feb4b9e021f2-vuln]
- To find variants: enumerate database connection managers and admin tools, trace their TLS certificate validation callbacks, and reverse-engineer their credential encryption implementations. Check if KDF uses PBKDF2/Argon2/scrypt or just raw hash functions. [b205feb4b9e021f2-vuln]
- Certificate validation bypass + weak KDF is a powerful combination: the former enables active MitM attacks, the latter enables offline credential recovery. Applications with both vulnerabilities should be treated as storing credentials in plaintext. [b205feb4b9e021f2-vuln]

## Open questions
- What is the exact default passphrase value in MRemoteNG that requires no cracking?
- What percentage of MRemoteNG deployments use SQL Server backends versus other storage options (file-based, local encryption)?
- Are there existing exploits in the wild leveraging these vulnerabilities?
- Do other mRemoteNG forks or derivatives share these vulnerabilities?
- What is the specific code path in MRemoteNG's SQL Server connection routine that handles certificate validation?
- How fast can the MD5-based KDF be brute-forced with modern GPUs (hashes per second)?

## Sources
- b205feb4b9e021f2-vuln: https://cert.pl/en/posts/2026/11/CVE-2026-87867/ (MRemoteNG 1.76.20: CVE-2026-87867 certificate validation bypass, CVE-2026-87868 weak MD5-based KDF with no salt)