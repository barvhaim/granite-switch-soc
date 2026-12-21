---
agent: threat
version: 1
updated: '2026-12-15'
last_confirmed: '2026-12-15'
sources: 1
claims: 52
single_source_claims: 27
uncited_claims: 25
confidence: low
from_proposal: 20261130-063420.json
---

# Modified open-source tool reverse engineering: systematic source-to-binary comparison to identify threat actor modifications

## When it applies
- Investigations where known dual-use or penetration-testing tools appear in APT campaigns but exhibit unusual behavior or fingerprints.
- Malware samples that contain recognizable project/library names but fail standard signature detection.
- Incidents where legitimate remote access, VPN, or administration tools are found on compromise targets but with altered network protocols or obfuscation.
- Situations where initial static analysis identifies version strings, PDB paths, or embedded project names that reference public repositories.

## Triage signals
- PE metadata, PDB paths, or cleartext strings referencing open-source project names (SoftEther, OpenVPN, Cobalt Strike beacon loaders, Metasploit stagers, pentest frameworks). [62fd7d8cf0fbc73a]
- Version strings or build numbers that match tags or releases in public repositories. [62fd7d8cf0fbc73a]
- Low VirusTotal detection rates (single-digit detections) for samples that have been public for weeks or months, suggesting effective fingerprint removal. [62fd7d8cf0fbc73a]
- Rebranding artifacts: internal strings, service names, or registry keys that reference the original project alongside new cosmetic names. [62fd7d8cf0fbc73a]
- Embedded resources that are normally external files (e.g., configuration archives, language packs) or encrypted configurations with custom ciphers replacing plaintext defaults. [62fd7d8cf0fbc73a]
- Protocol anomalies: HTTP endpoints, TLS handshake watermarks, or authentication sequences that differ from documented behavior of the identified tool. [62fd7d8cf0fbc73a]

## Investigation path
1. **Extract version, build number, and project path from the binary.** Use PE metadata (FileVersion, ProductVersion, OriginalFileName, CompanyName), PDB paths, or cleartext strings to identify the base project and exact version. Example: PDB path indicating SoftEtherVPN_Stable and version string v4.44 build 9807. [62fd7d8cf0fbc73a]

2. **Retrieve the corresponding source code from the public repository.** Check the project's GitHub, GitLab, SourceForge, or official website for the identified version tag or commit. Clone or download the exact version referenced in the binary to ensure an accurate comparison baseline. For SoftEther example, checkout tag matching build 9807 from SoftEtherVPN_Stable repository. [62fd7d8cf0fbc73a]

3. **Decompile or disassemble the suspect binary.** Use IDA Pro, Ghidra, Binary Ninja, or similar tools to generate pseudocode or assembly listings. Focus on sections with high string density, network initialization routines, configuration loaders, and cryptographic functions. [62fd7d8cf0fbc73a]

4. **Perform systematic source-to-binary comparison.** Diff decompiled code against the original source to identify:
   - **Rebranding:** Changes to product names, company names, service names, internal identifiers.
   - **Network stealth modifications:** HTTP endpoint path changes (e.g., /vpnsvc/* → /update/*), altered User-Agent strings, modified protocol handshakes or watermarks.
   - **Embedded resources:** Files that are normally external (configuration archives, plugins, language packs) now embedded as PE resources with custom loaders.
   - **Configuration encryption:** Plaintext config files replaced with encrypted versions using custom ciphers (e.g., RC4-like with magic bytes like RCEN).
   - **Anti-fingerprinting:** Removal or replacement of unique identifiers, version strings, default ports, certificate patterns, or error messages that security tools use for detection.
   [62fd7d8cf0fbc73a]

5. **Analyze configuration files and encryption.** If the tool uses configuration files, extract and examine them. Look for custom magic bytes, encryption headers, or changed file extensions. Reverse engineer the decryption routine if encrypted—often the key is embedded in the binary or included in the file format. Develop a decryptor script (Python, Ruby, PowerShell) to process collected configs and extract C2 infrastructure. [62fd7d8cf0fbc73a]

6. **Extract and cluster infrastructure indicators.** Decrypt configurations to retrieve:
   - C2 domains, IPs, and ports
   - Remote network segments (for VPN bridges)
   - ASNs, hosting providers, and certificate details
   - Correlate these with known actor infrastructure from prior reporting or threat intelligence feeds.
   [62fd7d8cf0fbc73a]

7. **Identify protocol-level fingerprints that survive recompilation.** Even when strings and metadata are changed, protocol handshakes, watermark bytes, and TLS certificate patterns may remain. Example: modified watermark bytes in VPN handshake (GIF → PNG with Windows logo) become a network detection signature. Document these as detection opportunities. [62fd7d8cf0fbc73a]

8. **Check for size anomalies.** When normally-external resources are embedded as PE resources, the binary size increases significantly. Compare file size against stock builds—this delta is a reliable fingerprint until the actor optimizes. Example: stock vpnbridge_x64.exe vs ~1.5MB larger modified build. [62fd7d8cf0fbc73a]

9. **Cross-reference low AV detection with modification timeline.** Check VirusTotal or other malware repositories for the sample's upload date and detection history. If the sample has been public for weeks/months but has single-digit detections, the modifications successfully evade signature-based AV. This validates that fingerprint removal is effective and reinforces the need for behavioral and network-based detections. [62fd7d8cf0fbc73a]

10. **Attribute and cluster via build artifacts and infrastructure.** PDB paths, project directory names, build timestamps, and infrastructure ASNs are clustering signals. When multiple samples share the same PDB path structure, build environment, or C2 ASN, they likely originate from the same actor working copy or infrastructure tier. [62fd7d8cf0fbc73a]

## Detection ideas
- **File size anomaly:** Alert on executables matching known dual-use tool names (e.g., vpnbridge, openvpn, meterpreter) with file sizes significantly larger than official builds, indicating embedded resources. [62fd7d8cf0fbc73a]
- **PE metadata inconsistencies:** Flag binaries with OriginalFileName, CompanyName, or ProductName mismatches—e.g., service name references stock project but CompanyName is fictional. [62fd7d8cf0fbc73a]
- **Configuration file magic bytes:** Hunt for files with custom encryption headers (e.g., RCEN magic bytes for SoftEther variant) in directories associated with known dual-use tools. [62fd7d8cf0fbc73a]
- **HTTP endpoint anomalies:** Monitor for HTTP requests to paths that deviate from documented tool behavior (e.g., /update/* instead of /vpnsvc/* for SoftEther). [62fd7d8cf0fbc73a]
- **TLS handshake watermark changes:** Inspect VPN/remote access tool handshakes for non-standard watermark bytes (e.g., PNG instead of GIF magic bytes in SoftEther case). TLS inspection or SSL/TLS decryption required. [62fd7d8cf0fbc73a]
- **Process ancestry:** Dual-use tools executing from non-standard paths (user temp, downloads, hidden directories) or with unexpected parent processes (phishing email clients, browsers). [62fd7d8cf0fbc73a]
- **Network behavior clustering:** Group hosts by C2 ASN, certificate issuer, or port patterns extracted from decrypted configs—stable infrastructure choices persist across campaigns. [62fd7d8cf0fbc73a]

## Response checks
- When you identify a modified open-source tool, immediately hunt the environment for other samples with the same PDB path, build timestamp, or size profile—actors often deploy the same build across multiple targets.
- Rotate credentials and reset sessions for any systems where the tool established persistence (VPN bridges, remote access, proxy tunnels).
- If the tool bridges networks (VPN, proxy, tunnel), audit all network segments accessible via the compromised host—the actor may have lateral movement access to previously isolated networks.
- Extract and decrypt all configuration files found in the environment using your reverse-engineered decryptor, then pivot on C2 infrastructure (IPs, domains, ASNs) to find additional compromised hosts.
- Review firewall and proxy logs for HTTP endpoint or TLS handshake patterns that match the modified tool's protocol fingerprints—this may reveal historical compromise or additional victims.
- Check for other dual-use tools in the environment (remote desktop, remote support, tunneling, pentest frameworks) and audit their integrity—if the actor modified one tool, they may have done the same to others.

## Pitfalls
- Not all open-source tool detections are malicious. Many organizations legitimately use dual-use tools for administration, testing, or development. Correlate with other compromise indicators (phishing, lateral movement, data staging) before escalating. [62fd7d8cf0fbc73a]
- PDB paths and build metadata can be stripped or forged. When a PDB path is present, it's high-confidence clustering material; when absent, focus on protocol behavior, infrastructure, and embedded resource patterns. [62fd7d8cf0fbc73a]
- Low VirusTotal detection validates the effectiveness of actor modifications but does not indicate rarity—the sample may be widespread but undetected. Use telemetry and infrastructure pivots to scope exposure, not AV vendor counts. [62fd7d8cf0fbc73a]
- Protocol fingerprints (watermarks, endpoint paths) that survive recompilation are your most durable detection opportunities, but they require network visibility. If you lack TLS inspection or deep packet inspection, focus on endpoint process behavior and configuration artifacts. [62fd7d8cf0fbc73a]
- Embedded resources increase binary size, but actors can optimize or strip unused code to reduce this delta. File size alone is not conclusive—use it in combination with other indicators. [62fd7d8cf0fbc73a]
- When the original project is open-source, actors can rebuild with minimal traces. The absence of obvious backdoors does not mean the tool is benign—systematic fingerprint removal and protocol changes are often the only actor artifacts. [62fd7d8cf0fbc73a]

## Open questions
- How do actors discover which fingerprints to remove—through trial and error against AV vendors, or by reviewing security research on the original tool?
- What is the typical time delta between an open-source tool's release and the first appearance of actor-modified variants?
- Are there common build environments, compilers, or toolchains that leave traces across different actors' modified builds?
- How often do actors update their modified tools to incorporate security patches or new features from the upstream project?

## Sources
- 62fd7d8cf0fbc73a-threat: https://www.rapid7.com/blog/post/tr-spying-on-governments-no-malware-custom-webworms-toolkit-softether-bridge
