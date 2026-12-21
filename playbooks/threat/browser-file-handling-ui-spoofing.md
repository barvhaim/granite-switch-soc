---
agent: threat
version: 1
updated: '2026-12-15'
last_confirmed: '2026-12-15'
sources: 1
claims: 42
single_source_claims: 11
uncited_claims: 31
confidence: low
from_proposal: 20261119-053741.json
---

# Browser file-handling UI spoofing and Save As dialog manipulation vulnerability research

## When it applies
- You are conducting browser security research or fuzzing file-handling APIs.
- Investigating phishing or malware delivery campaigns where users report downloading files with unexpected extensions or behaviors.
- Analyzing browser-based social engineering attacks where file type display does not match actual file type.
- Reports of users being tricked into saving executable files (.lnk, .exe, .scr) disguised as documents or images.
- Chrome File System Access API (showSaveFilePicker, getFileHandle) or similar browser file APIs are involved.

## Triage signals
- User reports of files downloaded from browsers where the file extension displayed during save differs from the actual saved file.
- LNK files (Windows shortcuts) downloaded from browsers that execute PowerShell or other commands when opened.
- Save As dialogs showing image or document types (JPEG, PDF) but saving executable file types.
- Browser download prompts with unusual formatting: excessive whitespace, RTL (right-to-left) Unicode characters, super long descriptions, trailing spaces or periods in extensions.
- Browser-delivered malware campaigns targeting specific Chrome versions (especially 86-88 for CVE-2021-21123 cluster).

## Investigation path
1. **Test file extension display manipulation in the browser's Save As dialog using the File System Access API.** Create test HTML files that call `showSaveFilePicker()` or `getFileHandle()` with crafted parameters. For CVE-2021-21123, the Save As dialog showed 'JPEG (.jpg)' while actually saving .lnk files that could execute code. [ca1264fa62fe1a49-threat]

2. **Enumerate multiple bypass techniques using various encoding and formatting tricks:**
   - Whitespace padding in file type descriptions
   - RTL (right-to-left) Unicode characters (U+202E, U+202D) in description and extension fields
   - Super long descriptions that overflow or truncate display
   - Extensions containing spaces or ending with space/period
   - Multiple extensions in filename
   Test each variation across browser versions to identify which are vulnerable. [ca1264fa62fe1a49-threat]

3. **Test across platforms and browser versions.** For CVE-2021-21123 cluster, testing on Windows, Mac, and Linux revealed that extension spoofing worked cross-platform but LNK execution only worked on Windows. Chrome 86-87 were vulnerable to most CVEs; CVE-2021-21172 (getFileHandle method) persisted through Chrome 88. [ca1264fa62fe1a49-threat]

4. **Create proof-of-concept chains demonstrating real-world impact.** For CVE-2021-21123, the PoC showed .lnk files designed to execute PowerShell commands to download and run malware (virus.exe) upon user interaction—demonstrating full attack chain from UI spoofing to code execution. [ca1264fa62fe1a49-threat]

5. **Report vulnerabilities through vendor bug bounty programs (Google VRP, Mozilla, etc.).** Document: exact API calls and parameters, which browser versions are affected, which platforms, and the severity/impact of the spoofing. For CVE-2021-21123 cluster, Google assigned 6 CVEs (1 HIGH, 4 MEDIUM, 1 LOW severity) and paid $5,000. [ca1264fa62fe1a49-threat]

6. **Track patches and verify fixes.** Patches for most CVEs in this cluster were released in Chrome 88, with CVE-2021-21172 fixed in Chrome 89. Verify that the bypass techniques no longer work in patched versions. [ca1264fa62fe1a49-threat]

7. **Monitor for exploitation in the wild.** After vulnerability disclosure, check Chrome release blogs, security advisories, and threat intelligence feeds for reports of CVEs being incorporated into malware delivery chains. Check if malware campaigns start checking Chrome versions client-side before triggering downloads. [ca1264fa62fe1a49-threat]

## Detection ideas (for defenders)
- **Monitor for Chrome File System Access API usage anomalies:** flag calls to `showSaveFilePicker()` or `getFileHandle()` where the file extension in the description parameter mismatches the actual file type being saved, especially .lnk/.scr/.exe disguised as document/image types. [ca1264fa62fe1a49-threat]
- **Flag files saved via browser with suspicious extension combinations:** filename contains multiple extensions, uses RTL Unicode characters (U+202E, U+202D), or has excessive whitespace before extension. [ca1264fa62fe1a49-threat]
- **Alert on .lnk file creation from browser process (chrome.exe) in user Downloads directory,** especially if target path contains PowerShell, cmd, or remote download commands (curl, wget, Invoke-WebRequest). [ca1264fa62fe1a49-threat]
- **JavaScript-based browser fingerprinting detection:** monitor for client-side JavaScript that checks Chrome version or presence of File System Access API before serving downloads. This may indicate targeted exploitation of known patched CVEs.
- **Network-level detection:** monitor downloads from websites that serve different file types based on User-Agent or browser version—attackers may serve malicious files only to vulnerable versions.

## Response checks (for incident responders)
- When investigating suspicious browser downloads, check Chrome version and release date against known CVE timelines. Older versions (especially 86-88 for CVE-2021-21123 cluster) had API-level flaws exploitable by compromised or malicious web content.
- Review browser download history and compare displayed file types (if logged) against actual file types saved. Look for mismatches.
- Check for LNK files in Downloads directory with PowerShell or remote download commands in target paths.
- If File System Access API was used (check browser console or network logs for API calls), treat as higher priority—this API bypasses some traditional download protections.
- For campaigns targeting specific Chrome versions, pivot to user population analysis: how many users run vulnerable versions, and prioritize patching/alerting for those users.

## Pitfalls
- **Platform-specific impact:** LNK files as initial access vectors are Windows-specific, but the browser vulnerability that delivers them may work cross-platform. Check if a Windows-focused campaign has Mac/Linux variants using analogous file types (.app bundles, .desktop files, scripts). [ca1264fa62fe1a49-threat]
- **Patched vulnerabilities in malware campaigns:** Attackers may incorporate patched CVEs into delivery chains months or years after disclosure if user populations lag on updates. Don't dismiss old CVEs when analyzing recent campaigns—check victim Chrome versions.
- **Google VRP reports are public after embargo:** Track Chrome release blogs for 'Reported by' attributions that indicate interesting researcher-found bugs. These are valuable for understanding patched vulnerabilities that may be weaponized.
- **File System Access API bypasses standard .lnk download blocking:** When investigating browser-delivered .lnk files, prioritize checking if the API was used rather than standard downloads, because it skips built-in protections. [ca1264fa62fe1a49-threat]
- **Absence of AV/EDR alerts is not evidence of absence:** Browser-level exploitation (before file reaches disk) may evade endpoint detection. Forensic analysis must reconstruct attack timeline from browser telemetry and user reports.

## Open questions
- What is the actual JavaScript code structure and exact API parameters that caused extension spoofing in vulnerable Chrome versions?
- How prevalent was exploitation of CVE-2021-21123 cluster in the wild before patches? Were there telemetry or incident reports?
- What specific obfuscation techniques make a .lnk file fully undetectable (FUD) by endpoint security?
- Are similar vulnerabilities present in other Chromium-based browsers (Edge, Brave, Opera) or Firefox's file-handling APIs?
- What defensive signals exist in Chrome telemetry to detect File System Access API abuse patterns in real-time?

## Sources
- ca1264fa62fe1a49-threat: https://github.com/Puliczek/CVE-2021-21123-PoC-Google-Chrome
