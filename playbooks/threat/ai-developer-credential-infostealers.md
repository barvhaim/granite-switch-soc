---
agent: threat
version: 1
updated: '2026-12-15'
last_confirmed: '2026-12-15'
sources: 1
claims: 131
single_source_claims: 22
uncited_claims: 109
confidence: low
from_proposal: 20261112-232554.json
---

# Infostealers targeting AI application credentials and developer environments

## When it applies
- Investigations of credential theft where developers, DevOps engineers, or AI service users are victims.
- Incidents involving unauthorized access to AI services (ChatGPT, Claude, GitHub Copilot, Cursor, Windsurf) without credential compromise at the service provider level.
- Cloud environment compromises where AWS/Azure/GCP credentials or SSH keys were stolen from developer workstations.
- Supply-chain risk assessments where developer environment compromise could lead to repository or cloud infrastructure access.

## Triage signals
- **File access to AI application credential paths:** Claude credentials.json, ChatGPT Desktop storage, Cursor/Windsurf state.vscdb, GitHub Copilot config.json, Gemini CLI workspace token, JetBrains AI Assistant auth files. [252d20ba57f6ec12]
- **Collection of developer environment secrets:** .ssh/ directory (private keys), .aws/credentials, .azure/credentials, .config/gcloud/, Git credential files, VS Code/Cursor/Windsurf/JetBrains config directories. [252d20ba57f6ec12]
- **HTTP POST to /gate/handshake endpoint** with User-Agent: Microsoft-CryptoAPI/10.0, X-Build-ID, X-Gate-Token, X-Session, X-HWID, X-KEX: x25519 headers, and 32-byte body containing X25519 public key. [252d20ba57f6ec12]
- **HTTP POST to /gate/chunk endpoint** with X-Chunk header containing module names like `aisessions`, `ide`, `browsers`, `wallets`, `discord`, `telegram`, `steam`, `passman`, `clipper`. [252d20ba57f6ec12]
- **Process creates files under C:\Microsoft\Vault** (clipper drop location) followed by clipboard monitoring behavior. [252d20ba57f6ec12]
- **Embedded PE section named .stgcfg** with STGC magic header in malware samples. [252d20ba57f6ec12]
- **Keyboard/UI language checks against bitmask 0x6C0400C8601** (excludes Russian, Ukrainian, Belarusian, Central Asian locales). [252d20ba57f6ec12]

## Investigation path
1. **When you suspect AI/developer credential theft, pivot immediately to filesystem access logs for AI application credential paths:**
   - Claude: `%APPDATA%\.claude\credentials.json`
   - ChatGPT Desktop: `%APPDATA%\Packages\OpenAI.ChatGPT-Desktop_*\LocalCache\Roaming\ChatGPT\`
   - Cursor: `%APPDATA%\Cursor\User\globalStorage\state.vscdb`
   - Windsurf: `%APPDATA%\Windsurf\User\globalStorage\state.vscdb`
   - GitHub Copilot: `%APPDATA%\.copilot\config.json`
   - Gemini CLI: `%APPDATA%\gemini-cli-workspace-token.json`
   - JetBrains AI Assistant: JetBrains product-specific paths
   
   Cross-reference with process telemetry to identify which process accessed these files. [252d20ba57f6ec12]

2. **Check for developer environment credential access:**
   - SSH keys: `%USERPROFILE%\.ssh\` (id_rsa, id_ed25519, id_ecdsa, etc.)
   - AWS: `%USERPROFILE%\.aws\credentials`, `%USERPROFILE%\.aws\config`, `%USERPROFILE%\.aws\sso\cache\`
   - Azure: `%USERPROFILE%\.azure\credentials`, `%USERPROFILE%\.azure\azureProfile.json`
   - GCP: `%APPDATA%\gcloud\credentials.db`, `%APPDATA%\gcloud\application_default_credentials.json`
   - Git: `.git-credentials`, `.gitconfig` in home directory
   - Docker: `%USERPROFILE%\.docker\config.json`
   - Kubernetes: `%USERPROFILE%\.kube\config`
   [252d20ba57f6ec12]

3. **Hunt for Aokigahara C2 protocol fingerprints in HTTP/TLS traffic:**
   - User-Agent: `Microsoft-CryptoAPI/10.0`
   - Endpoint pattern: `/gate/handshake`, `/gate/chunk`, `/gate/complete`
   - Request headers: `X-Build-ID`, `X-Gate-Token`, `X-Session`, `X-HWID`, `X-KEX: x25519`, `X-Chunk`, `X-Chunk-Index`
   - Handshake body: exactly 32 bytes (X25519 public key)
   - Chunk body structure: 4-byte little-endian chunk index + encrypted data
   
   Extract destination IPs/domains for infrastructure pivot. [252d20ba57f6ec12]

4. **If you recover a suspected Aokigahara sample, extract and decrypt the configuration:**
   - Locate .stgcfg PE section (STGC magic + 4-byte length + 16-byte IV + ciphertext)
   - Use the seed-to-key derivation algorithm:
     ```python
     def derive_key_from_seed(seed):
         key = bytearray(32)
         for i in range(32):
             seed ^= (seed >> (8*(i&3))) & 0xFF
             seed = (seed * 0x01000193) & 0xFFFFFFFF
             seed ^= seed >> 16
             key[i] = seed & 0xFF
         return bytes(key)
     ```
   - Decrypt with AES-256-CBC (key from seed, IV from section)
   - Parse config fields: C2 URLs, X25519 server public key, build ID, gate token, module bitmask, CIS region exclusion flag, TLS pinning flag
   [252d20ba57f6ec12]

5. **Check module_mask bitmask to determine enabled capabilities.** The bitmask controls which collection handlers are active:
   - Standard modules: `browsers`, `firefox`, `wallets`, `discord`, `telegram`, `steam`, `outlook`, `vpn`, `ftp`, `passman`, `gaming`, `thunderbird`, `websessions`, `discordforks`
   - **Novel modules:** `aisessions` (AI application credentials), `ide` (developer environments)
   - Other modules: `screenshot`, `clipboard`, `clipper`, `filegraber`
   
   Correlate enabled modules with observed file access patterns. [252d20ba57f6ec12]

6. **Analyze X-Chunk headers from captured traffic to identify exfiltrated data types.** Each module uploads via `/gate/chunk` with X-Chunk header identifying the content:
   - `sysinfo`: system information
   - `aisessions`: AI application credentials
   - `ide`: developer environment secrets
   - `browsers`, `firefox`: browser credentials and cookies
   - `wallets`: cryptocurrency wallet files
   - `clipper`: clipboard contents
   - etc.
   
   Prioritize incident response and credential rotation based on observed module uploads. [252d20ba57f6ec12]

7. **Check for CIS region exclusion as family marker.** Aokigahara configuration includes bitmask 0x6C0400C8601 that excludes Russian, Ukrainian, Belarusian, and Central Asian keyboard/UI language locales. Check for:
   - GetKeyboardLayout API calls
   - GetUserDefaultUILanguage API calls
   - Conditional execution based on language code checks
   
   This exact bitmask value is a strong family fingerprint. [252d20ba57f6ec12]

8. **Hunt for clipper component in C:\Microsoft\Vault directory.** Aokigahara drops a separate clipper binary (cryptocurrency address replacement) to this unusual path—different from typical %APPDATA% or %TEMP% locations. Look for:
   - File creation in C:\Microsoft\Vault
   - Clipboard API calls (GetClipboardData, SetClipboardData)
   - Cryptocurrency address regex patterns
   [252d20ba57f6ec12]

9. **Assess monetization risk and operational impact for stolen credentials:**
   - **AI service credentials:** Enable unauthorized use of paid AI services, bypass MFA, access conversation history, enumerate organization API keys
   - **Developer SSH keys:** Access to production servers, Git repositories, CI/CD pipelines
   - **Cloud credentials (AWS/Azure/GCP):** Ability to provision resources, access secrets managers, modify IAM policies, exfiltrate data from storage
   - **Git credentials:** Clone private repositories, access hardcoded secrets, push malicious commits
   - **Docker/Kubernetes configs:** Access to container orchestration, deploy malicious containers, access secrets
   
   Prioritize rotation based on scope of access each credential type provides. [252d20ba57f6ec12]

10. **Pivot on infrastructure using /gate protocol fingerprints:**
    - Three-endpoint pattern: handshake/chunk/complete
    - X25519 key exchange with SHA-256 KDF using fixed string 'aokigahara'
    - AES-256-GCM uploads with 12-byte nonce structure (4-byte LE index + 8 random bytes)
    - TLS certificate pinning (if tls_pin_enabled flag is set in config)
    - User-Agent: Microsoft-CryptoAPI/10.0 (track for version changes)
    
    Query TLS certificate databases (crt.sh, Censys, Shodan) and passive DNS for related infrastructure. [252d20ba57f6ec12]

11. **Check for anti-analysis evasion and environment checks:**
    - PEB debugger flags
    - Process debug port/object queries
    - Hardware breakpoint register (DR0-DR3) inspection
    - CPUID hypervisor detection
    - VM-related registry entries and process names
    - SMBIOS firmware checks
    - Cursor movement monitoring
    - Process count thresholds
    - Analysis-related usernames/computer names
    
    These checks may cause the malware to exit without executing on analysis systems. Use evasion-resistant analysis environments. [252d20ba57f6ec12]

## Detection ideas
- **File access monitoring for AI credential paths:** Alert on file reads of Claude credentials.json, ChatGPT Desktop storage, Cursor/Windsurf state.vscdb, Copilot config.json, Gemini workspace token, JetBrains auth files by non-IDE processes. [252d20ba57f6ec12]
- **Developer environment secret access:** Alert on file reads of .ssh/ private keys, .aws/credentials, .azure/credentials, .config/gcloud/, .git-credentials, .docker/config.json, .kube/config by non-development-tool processes. [252d20ba57f6ec12]
- **Aokigahara C2 protocol detection:** HTTP POST to /gate/handshake with User-Agent: Microsoft-CryptoAPI/10.0, X-KEX: x25519 header, 32-byte body; HTTP POST to /gate/chunk with X-Chunk header containing module names (aisessions, ide, browsers, wallets, etc.). [252d20ba57f6ec12]
- **Clipper component detection:** File creation in C:\Microsoft\Vault combined with clipboard API calls. [252d20ba57f6ec12]
- **Configuration section detection:** PE files with .stgcfg section containing STGC magic header. [252d20ba57f6ec12]
- **CIS region exclusion fingerprint:** Keyboard/UI language checks against bitmask 0x6C0400C8601 or individual checks for Russian/Ukrainian/Belarusian/Central Asian language codes. [252d20ba57f6ec12]
- **Anti-analysis behavior clustering:** Multiple VM/debugger/sandbox checks in rapid succession (PEB flags + CPUID + SMBIOS + hardware breakpoints + cursor movement). [252d20ba57f6ec12]

## Response checks
- **Immediately rotate all potentially stolen credentials:**
  - AI service sessions: revoke active sessions for Claude, ChatGPT, Copilot, Cursor, Windsurf, Gemini CLI, JetBrains AI Assistant
  - SSH keys: rotate all private keys and remove public keys from authorized_keys on all accessible servers
  - Cloud credentials: rotate AWS access keys/secret keys/session tokens, Azure service principal credentials, GCP service account keys, revoke SSO sessions
  - Git credentials: rotate Git PATs, revoke OAuth tokens, reset Git credential store passwords
  - Docker/Kubernetes: rotate Docker registry credentials, regenerate kubeconfig certificates
- **Audit cloud environment for unauthorized activity during compromise window:**
  - Check CloudTrail/Azure Activity Log/GCP Cloud Audit Logs for API calls from victim's credentials
  - Hunt for new IAM users/service principals, privilege escalations, secret manager access, data exfiltration
  - Review resource provisioning (EC2/VM/GCE instances, storage buckets) for cryptomining or C2 infrastructure
- **Audit Git repositories for malicious commits:**
  - Review commit history for suspicious changes during compromise window
  - Check for added backdoors, secret exfiltration, CI/CD pipeline modifications
  - Rotate repository deploy keys and webhooks
- **Check for unauthorized AI service usage:**
  - Review AI service billing/usage logs for anomalous activity
  - Check conversation history for data exfiltration or unauthorized queries
  - Audit API key usage if organization API keys were accessible
- **Scan for persistence mechanisms:**
  - Check for new scheduled tasks, registry run keys, startup folder items
  - Hunt for other malware families that may have been delivered via the same infection vector
  - Remove clipper component from C:\Microsoft\Vault
- **Assess supply-chain risk:**
  - If victim had commit access to shared repositories, audit downstream consumers
  - If victim had cloud admin privileges, audit for privilege escalations or backdoor accounts
  - If victim's AI service was shared/organizational, rotate organization API keys

## Pitfalls
- **AI session tokens bypass MFA.** Rotating passwords alone is insufficient; revoke active sessions at the service provider level. [252d20ba57f6ec12]
- **Stolen SSH keys enable passwordless access.** Key rotation requires removing public keys from authorized_keys on all servers, not just generating new key pairs. [252d20ba57f6ec12]
- **Cloud credential rotation must be immediate.** Stolen AWS access keys can provision resources in minutes; delay enables cryptomining, data exfiltration, or ransomware deployment. [252d20ba57f6ec12]
- **Git credential theft enables repository access even after password resets.** Personal Access Tokens (PATs) and OAuth tokens remain valid until explicitly revoked. [252d20ba57f6ec12]
- **Configuration decryption requires the exact seed value.** Without the seed, you cannot decrypt the config. Seed extraction from the binary requires reverse engineering the seed derivation or locating hardcoded seed values. [252d20ba57f6ec12]
- **Module_mask bitmask interpretation requires knowing bit positions for each module.** The card does not provide the complete bitmask-to-module mapping. [252d20ba57f6ec12]
- **Anti-analysis checks may cause the malware to exit silently in sandbox environments.** Use evasion-resistant analysis techniques (physical machines, production-like environments, anti-anti-VM patches). [252d20ba57f6ec12]
- **The relationship between Aokigahara, Kamidere, and Stygian is unclear.** These may be rebrands, forks, or distinct families with shared code. Treat attribution claims with caution. [252d20ba57f6ec12]

## Open questions
- What is the relationship between Aokigahara, Kamidere, and Stygian? Are these rebrands, forks, or distinct families?
- How are stolen AI credentials monetized? Is there an underground market for ChatGPT/Claude/Copilot session tokens?
- What cryptocurrency address formats does the clipper component target?
- What is the full extension/filter list for the filegraber module?
- What are the delivery mechanisms for Aokigahara? No infection vector or distribution infrastructure described.
- How widespread is Aokigahara deployment? 160+ samples suggests active distribution but no telemetry volume or target geography provided.
- What triggers different module_mask configurations? Do different campaigns enable different capability subsets?
- Has TLS certificate pinning (tls_pin_enabled flag) been observed active in the wild, and which certificates are pinned?
- What is the complete bitmask-to-module mapping for module_mask?
- What specific seed values are used in observed samples for configuration encryption?

## Sources
- 252d20ba57f6ec12-threat: https://research.checkpoint.com/2026/infostealer-riding-the-ai-train/
