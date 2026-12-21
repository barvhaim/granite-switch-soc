---
agent: threat
version: 1
updated: '2026-12-15'
last_confirmed: '2026-12-15'
sources: 1
claims: 83
single_source_claims: 37
uncited_claims: 46
confidence: low
from_proposal: 20261119-201624.json
---

# Malicious security tools and automation scripts on GitHub: whitespace obfuscation, Electron loaders, and infostealer payloads

## When it applies
- GitHub repositories advertising as security scanning tools, log parsers, penetration testing utilities, or automation scripts, especially those targeting cybersecurity professionals or developers.
- Infections traced to Visual Studio projects, Python scripts, or Go source files cloned from GitHub with malicious code hidden behind excessive whitespace.
- Electron-based loaders with names mimicking legitimate Microsoft executables (e.g., Microsoft.exe) deployed via PowerShell after repository build.
- AsyncRAT backdoors, clipper malware, or infostealers that collect browser credentials, VPN configs, gaming accounts, Discord tokens, exfiltrating via Telegram.
- Supply-chain attacks where pre-build events in Visual Studio projects execute malicious code before compilation.

## Triage signals
- GitHub repositories with excessive whitespace in code files (Visual Studio project files, Python scripts, Go source files), especially in security/automation tool repos with recent creation dates and low star counts. [b432728a569b5bf4]
- Visual Studio projects with pre-build event routines executing PowerShell or downloading external resources. [b432728a569b5bf4]
- PowerShell retrieving encrypted download links followed by fetching an Electron-based loader named 'Microsoft.exe' or similar Microsoft-themed naming. [b432728a569b5bf4]
- ONENOTE.EXE, WINRAR.EXE, or legitimate development tools spawning PowerShell, cmd.exe, or scripting engines (wscript.exe, cscript.exe, mshta.exe). [b432728a569b5bf4]
- Registry modifications disabling Windows Smart App Control, adding Microsoft Defender exclusions. [b432728a569b5bf4]
- Suspicious RegAsm.exe execution without typical build tool parent (msbuild.exe, devenv.exe). [b432728a569b5bf4]
- Processes attempting to remove specific AV products (ESET, McAfee, Malwarebytes) and disconnect them from update servers. [b432728a569b5bf4]
- Exfiltration to Telegram bot API sendDocument endpoint from non-browser processes, preceded by file collection and archival activity. [b432728a569b5bf4]

## Investigation path
1. **When a developer reports installing a security tool from GitHub that resulted in suspicious behavior, immediately request the repository URL and clone timestamp.** Pull GitHub repository metadata (creation date, star count, fork count, commit history, contributor profiles) to assess legitimacy. Security tools with <6 month age, <10 stars, and single contributor are high-suspicion. [b432728a569b5bf4]

2. **Analyze the repository contents for obfuscation techniques.** Look for:
   - Excessive whitespace (hundreds or thousands of blank lines) in Visual Studio project files (.csproj, .vcxproj), Python scripts (.py), or Go source files (.go)
   - Pre-build event routines in Visual Studio projects that execute PowerShell, cmd, or download external resources
   - Base64-encoded strings in project files or scripts
   - External resource downloads in build scripts (curl, wget, Invoke-WebRequest)
   Use text editors with whitespace visualization (VS Code with "Render Whitespace" enabled) to detect hidden code. [b432728a569b5bf4]

3. **Reconstruct the infection chain via endpoint telemetry.** Trace from repository clone to payload execution:
   - Developer clones repository, opens Visual Studio project or runs build script
   - Pre-build event or build script executes PowerShell
   - PowerShell retrieves encrypted download link, fetches Electron-based loader (e.g., Microsoft.exe)
   - Loader establishes persistence, disables security features, injects payloads
   Pull process creation events for the full chain: git.exe → devenv.exe/MSBuild.exe → PowerShell.exe → Microsoft.exe → RegAsm.exe (injection target). [b432728a569b5bf4]

4. **Analyze the Electron loader's evasion techniques.** Reverse engineer the loader (often Electron-packaged JavaScript) to identify:
   - **Mode3 (default):** Six evasion techniques: parent process spoofing via explorer.exe, Smart App Control registry disable, ntdll.dll unhooking from disk, direct syscalls, EtwEventWrite patching, AmsiScanBuffer patching
   - **Mode2 (fallback):** Adds Defender exclusions, uses PowerShell to inject into RegAsm.exe
   Check registry changes (`HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System` for Smart App Control), file access to ntdll.dll, and process injection into RegAsm.exe. [b432728a569b5bf4]

5. **Extract and analyze final payloads.** The loader typically deploys three components:
   - **AsyncRAT backdoor:** C++ or .NET RAT; extract C2 config (single-byte XOR 0x50 over .data/.rdata for C++ variant; look for host:port and URL paths). Beacons over HTTP with `client_id=<USER>_<HOST>`.
   - **Clipper malware:** Monitors clipboard for cryptocurrency wallet addresses; hooks clipboard APIs (GetClipboardData, SetClipboardData) to replace addresses.
   - **Infostealer:** Collects browser data (Chrome, Firefox, Edge) including stored credentials, VPN settings (.ovpn), FTP configs, gaming accounts, Discord tokens. Exfiltrates via Telegram bot.
   Memory dump RegAsm.exe or the Electron loader process to extract injected payloads. [b432728a569b5bf4]

6. **Pivot on Telegram exfiltration infrastructure.** Extract Telegram bot tokens and channel IDs from:
   - Network traffic to `api.telegram.org/bot<TOKEN>/sendDocument`
   - Embedded strings in infostealer binaries
   Query Telegram bot API with extracted tokens (if still active) to enumerate exfiltration channels. Cross-reference token/channel IDs with prior campaigns via OSINT (paste sites, malware sandboxes, threat intel feeds). [b432728a569b5bf4]

7. **Hunt for campaign targeting shift.** This campaign initially targeted crypto/gaming users (2024-early 2026) but pivoted to cybersecurity professionals (mid-2026). Check for:
   - Earlier repository names with crypto/gaming themes (wallet tools, game mods, mining utilities)
   - Later repository names with security/infosec themes (Fscan parsers, log analyzers, pentest tools)
   - Overlapping C2 infrastructure, Telegram bots, or loader hashes between targeting phases
   Pull historical GitHub repository data via Wayback Machine or GitHub archive services. [b432728a569b5bf4]

8. **Correlate with Dr. Web telemetry.** According to Dr. Web, over 2,000 Windows systems were compromised. If you have access to Dr. Web's IOC feed or telemetry, cross-reference:
   - Loader hashes (Microsoft.exe variants)
   - AsyncRAT C2 domains/IPs
   - Telegram bot tokens
   - GitHub repository URLs or account names
   This may provide additional infrastructure or victimology. [b432728a569b5bf4]

9. **Check for unfinished components and development artifacts.** The report mentions an "unfinished component for loader persistence and re-download capability." Look for:
   - Scheduled tasks or startup registry keys that attempt to re-download the loader
   - Update check URLs or version strings in the loader binary
   - PDB paths, build timestamps, or internal comments in binaries that reveal development environment (language, tools, timezone)
   These artifacts can cluster samples and track campaign evolution. [b432728a569b5bf4]

## Detection ideas
- **GitHub repository behavioral patterns:** Monitor for repositories advertising as security tools with excessive whitespace in code files, pre-build events executing PowerShell or downloading external resources, and repository age <6 months with <10 stars. [b432728a569b5bf4]
- **Process chain:** git.exe → devenv.exe/MSBuild.exe → PowerShell.exe → (Microsoft.exe or Electron-based executable) → RegAsm.exe without typical build tool parent. [b432728a569b5bf4]
- **Registry modification:** Changes to `HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System` disabling Smart App Control, especially when Details value set to 'Off'. [b432728a569b5bf4]
- **File access anomaly:** Electron executables or RegAsm.exe reading ntdll.dll from `C:\Windows\System32\` (unhooking technique). [b432728a569b5bf4]
- **Command-line pattern:** `Add-MpPreference -ExclusionPath` executed by Microsoft.exe or PowerShell spawned by Microsoft.exe. [b432728a569b5bf4]
- **Suspicious RegAsm.exe:** RegAsm.exe with empty command line, parent not msbuild.exe/devenv.exe. [b432728a569b5bf4]
- **AV interference:** Processes attempting to remove ESET, McAfee, Malwarebytes or modify their update server configurations. [b432728a569b5bf4]
- **Telegram exfiltration:** POST requests to `api.telegram.org/bot*/sendDocument` from non-browser processes, preceded by file collection (browser data, VPN configs) and archival activity. [b432728a569b5bf4]
- **Clipboard monitoring:** Hooks to clipboard APIs (GetClipboardData, SetClipboardData) by non-standard processes, especially monitoring for cryptocurrency address patterns (Bitcoin, Ethereum, Monero). [b432728a569b5bf4]

## Response checks
- Immediately quarantine affected systems and rotate all credentials accessible from compromised developer environments (GitHub tokens, cloud API keys, internal service accounts).
- Review and enforce developer tool installation policies: block execution of projects cloned from GitHub without code review, require use of corporate-managed package repositories, enforce code-signing verification for development tools.
- Audit GitHub repository access logs for the past 6 months to identify other developers who may have cloned malicious repositories; scope investigation to all systems where suspicious repos were cloned.
- Rotate Discord tokens, VPN credentials, gaming account passwords, and browser-stored credentials for affected users.
- Monitor cryptocurrency wallets for unauthorized transactions if clipper malware was active; coordinate with exchanges to freeze suspicious destination addresses.
- Revoke Telegram bot tokens if extracted and report to Telegram abuse team.
- Implement application allowlisting or enhanced monitoring for Electron-based executables with Microsoft-themed naming.
- Review Windows Smart App Control and Microsoft Defender exclusion configurations across estate; remove unauthorized exclusions.

## Pitfalls
- **Whitespace obfuscation evades basic code review.** Developers may visually inspect repository files without noticing hidden code. Enforce automated static analysis that detects excessive whitespace or base64-encoded strings in build scripts and project files. [b432728a569b5bf4]
- **Legitimate use of pre-build events.** Not all pre-build events are malicious; legitimate projects use them for code generation, version stamping, or dependency checks. Correlate with external resource downloads or PowerShell execution to reduce false positives. [b432728a569b5bf4]
- **Electron framework is widely used.** Many legitimate applications use Electron (VS Code, Slack, Discord). The loader's evasion techniques (unhooking, AMSI patching, Defender exclusions) are the key indicators, not the Electron framework itself. [b432728a569b5bf4]
- **RegAsm.exe is a legitimate .NET tool.** Injection into RegAsm.exe is an evasion technique; the presence of RegAsm.exe alone is not malicious. Check for empty command line and suspicious parent process. [b432728a569b5bf4]
- **AV removal attempts indicate prior detection.** The malware targets ESET, McAfee, and Malwarebytes specifically, suggesting the actor experienced detection by these tools. This does not mean other AV products are ineffective; absence of targeted removal may reflect lack of prior detection experience. [b432728a569b5bf4]
- **Telegram bot tokens may be rotated.** By the time you extract a token, the actor may have created a new bot. Pivot on channel IDs, bot naming patterns, and account metadata to track infrastructure. [b432728a569b5bf4]
- **Campaign targeting shift suggests operational adaptation.** The pivot from crypto/gaming lures to security tools indicates the actor is experimenting with target populations. Do not assume the campaign is limited to one demographic; hunt for both lure types. [b432728a569b5bf4]
- **Dr. Web's '2,000+ systems' figure is a lower bound.** This reflects Dr. Web's telemetry, not total campaign reach. Actual victim count may be higher. [b432728a569b5bf4]
- **Unfinished persistence component suggests ongoing development.** The presence of incomplete code indicates the campaign is actively evolving. Expect new TTPs, persistence mechanisms, or payload variants in future waves. [b432728a569b5bf4]

## Open questions
- What is the specific encrypted format used for the download link retrieved by PowerShell, and how is it decrypted? [b432728a569b5bf4]
- What are the complete IOCs from Dr. Web's report (domains, IPs, hashes, Telegram bot identifiers)? [b432728a569b5bf4]
- How does the persistence mechanism work, and what registry keys or scheduled tasks does it create? [b432728a569b5bf4]
- What is the Telegram bot token or channel used for exfiltration, and are there patterns in the bot naming? [b432728a569b5bf4]
- What are the specific GitHub repository names and account names used in this campaign? [b432728a569b5bf4]
- How does the unfinished component for loader re-download work, and what triggers it? [b432728a569b5bf4]
- What is the overlap between the crypto/gaming targeting phase and the security tool targeting phase—same infrastructure, same loader versions? [b432728a569b5bf4]
- Are there code-signing certificates used on any of the binaries, and if so, what are the issuer patterns? [b432728a569b5bf4]
- What network infrastructure is used for the encrypted download links—bulletproof hosting, compromised servers, or legitimate cloud services? [b432728a569b5bf4]
- What is the exact mechanism for interfering with ESET, McAfee, and Malwarebytes update servers? [b432728a569b5bf4]

## Sources
- b432728a569b5bf4-threat: https://www.bleepingcomputer.com/news/security/fake-security-tools-on-github-push-backdoors-and-infostealers/
