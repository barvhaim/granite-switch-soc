---
agent: threat
version: 1
updated: '2026-12-15'
last_confirmed: '2026-12-15'
sources: 1
claims: 22
single_source_claims: 21
uncited_claims: 1
confidence: low
from_proposal: 20261206-030152.json
---

# Fake software download sites delivering malicious Microsoft Store / Electron apps (Vinci RAT pattern)

## When it applies
- A user searched for a common tool (snipping tool, Teams, Roblox), landed on a look-alike site and installed through a Microsoft-signed Store installer. [cbb2bc1f26eedd91]
- An Electron app with a generic name ("Setup Assistant") runs PowerShell or JavaScript sent by C2. [cbb2bc1f26eedd91]

## Triage signals
- A Store installer named after the tool redirects to a low-adoption Store app from an unfamiliar publisher. Store listing and Microsoft signature are not trust signals; Microsoft first declined to remove this app. [cbb2bc1f26eedd91]
- The app description reads like LLM output (repeated em dashes). [cbb2bc1f26eedd91]
- Electron or node.exe spawning `powershell -NoProfile -NonInteractive -Command -` (script fed on stdin) or `-EncodedCommand`. [cbb2bc1f26eedd91]
- A scheduled task running encoded PowerShell every 10 minutes. [cbb2bc1f26eedd91]
- AMSI bypass that swaps the AmsiUtils.ScanContent method pointer via Marshal.Copy. eSentire treats this as a top-tier malicious signal. [cbb2bc1f26eedd91]

## Investigation path
1. **Browser history and endpoint telemetry first.** Find the search term and the fake site that delivered the installer. [cbb2bc1f26eedd91]
2. **Microsoft Store installation logs.** Trace the redirect from the installer to the Store app and record the publisher. [cbb2bc1f26eedd91]
3. **Unpack the Electron app** and read the entry-point `main.js`. Obfuscator.io output (`_0x` arrays, encoded strings) comes off cleanly with ben-sb's Obfuscator.io Deobfuscator; run that before manual work. [cbb2bc1f26eedd91]
4. **Pull the backdoor logic from the deobfuscated JS.** Look for: the victim ID scheme (SHA256 of computer+user+salt), the config endpoint, heartbeat, Downloads-folder watch list (triggers on files like windows.iso), and `vm.runInNewContext` for C2-supplied JS. [cbb2bc1f26eedd91]
5. **Query the config endpoint (`/api/config`) yourself** to get the watch list, the stager command and intervals. The same path checks whether sibling hosts are C2. [cbb2bc1f26eedd91]
6. **Analyse the stager.** It bypasses AMSI, takes the victim ID from the last 16 hex characters of MachineGuid, and talks to an `api.php` stage endpoint using custom headers (Client-Id, Request-Id, Trace-Id). [cbb2bc1f26eedd91]
7. **Decrypt the payload from PCAP.** The response is hex, XOR'd with a 4-byte key: the Trace-Id integer converted to little-endian bytes. CyberChef or a short script recovers the ~800-line PowerShell RAT. [cbb2bc1f26eedd91]
8. **Map the RAT protocol.** The RAT posts to `index.php` (the stager uses `api.php`), checks for 18 security products, and offers shell/reverse shell, file staging to ProgramData, rundll32/WMI execution, and in-memory PE/DLL/shellcode loading. [cbb2bc1f26eedd91]
9. **Scope the campaign from the root domain.** List subdomains of the look-alike domain (here teams/roblox siblings). Compare domain registration with the Store release date to estimate dwell (5+ months). Check the publisher's other Store apps. [cbb2bc1f26eedd91]

## Detection ideas
- ScriptBlock logs containing AmsiUtils + ScanContent + Marshal + Copy. [cbb2bc1f26eedd91]
- A Store app install followed within 1 hour by an AMSI bypass, a scheduled task with encoded PowerShell, and PowerShell/Node egress to non-Microsoft domains. [cbb2bc1f26eedd91]
- Proxy or NDR hunts for the custom header names (Client-Id / Request-Id / Trace-Id / Trace-Session / Trace-Unique) across all domains. [cbb2bc1f26eedd91]
- In-memory PE loaders that read the entry point at an unusual DOS-header offset. [cbb2bc1f26eedd91]

## Pitfalls
- One incident and one vendor. How victims were sent to the fake site (SEO or ads) is unknown, and so is the monetisation. [cbb2bc1f26eedd91]

## Open questions
- How did the actor obtain the Store publisher identity (fraudulent or compromised)? How is Trace-Id generated? What does "vinci" mean?

## Sources
- cbb2bc1f26eedd91-threat: https://www.esentire.com/blog/vinci-rat-lives-in-the-microsoft-store
