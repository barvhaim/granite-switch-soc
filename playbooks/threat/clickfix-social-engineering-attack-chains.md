---
agent: threat
version: 1
updated: '2026-12-15'
last_confirmed: '2026-12-15'
sources: 1
claims: 53
single_source_claims: 32
uncited_claims: 21
confidence: low
from_proposal: 20261209-113929.json
---

# ClickFix social engineering: multi-stage chains with browser-cache staging, steganography, and lateral movement

## When it applies
- Fake CAPTCHA or verification prompts on websites asking users to press Windows+R or open terminal and paste commands.
- Malvertising campaigns for high-value professional services (legal research, LinkedIn, real estate) redirecting through typosquatted domains.
- Compromised legitimate websites injecting fake consent pop-ups or Cloudflare verification pages that trigger on any click.
- Post-exploitation lateral movement to domain controllers following initial ClickFix infection.
- PowerShell command execution spawned directly from browser processes.

## Triage signals
- Browser process (chrome.exe, msedge.exe, firefox.exe) spawning cmd.exe, powershell.exe, or wt.exe without intermediate known-good process. [456662bd5057a8ec]
- PowerShell execution with -EncodedCommand parameter or -ExecutionPolicy Bypass flags launched from user context. [456662bd5057a8ec]
- Registry Run keys created within 5 minutes of browser-spawned PowerShell activity. [456662bd5057a8ec]
- Files appearing in browser cache directories (Local\Microsoft\Windows\INetCache, AppData\Local\Google\Chrome\User Data\Default\Cache) followed by copy operations to %TEMP% and execution. [456662bd5057a8ec]
- SSH connections (port 22 outbound) from non-administrative workstations or reverse SSH tunnel establishment. [456662bd5057a8ec]
- WinRM activity (winrs.exe, wsmprovhost.exe) originating from non-administrative user workstations. [456662bd5057a8ec]
- Domain account creation followed by group modification attempts within 15 minutes. [456662bd5057a8ec]
- PowerShell commands downloading PNG files followed by scheduled task creation within minutes. [456662bd5057a8ec]

## Investigation path
1. **When you detect browser-spawned command execution, immediately check the page source and delivery vector.** For malvertising: trace paid advertisement clicks through redirect chains to identify typosquatted landing domains. For compromised sites: analyze injected consent pop-ups or fake CAPTCHA code. Delivery vectors include Bing/Google ads for high-value search terms (Westlaw, LinkedIn, real estate) and injected scripts on legitimate sites. [456662bd5057a8ec]

2. **Examine browser cache BEFORE command execution to find pre-staged payloads.** ClickFix campaigns pre-cache malicious files during page load, then commands search cache by exact file size (e.g., 17,635 bytes), copy to %TEMP% as batch files, and execute. Search browser cache directories for files matching exact sizes referenced in PowerShell commands. The payload is planted before user interaction occurs. [456662bd5057a8ec]

3. **Analyze the PowerShell command chain and fake verification UI.** Modern ClickFix commands create fake terminal output with colored text and progress bars to simulate legitimate verification processes. Extract the full command from Run dialog history, PowerShell logs (Event ID 4104), or EDR telemetry. Decode any base64-encoded segments and trace download URLs for second-stage payloads. [456662bd5057a8ec]

4. **Hunt for steganography-based payloads.** Look for PowerShell scripts downloading PNG files followed by executable reconstruction and scheduled task or Run key creation. The PNG images contain executables hidden in pixel data. When you see image downloads followed by script execution and persistence within minutes, extract and analyze the images for embedded PE files. [456662bd5057a8ec]

5. **Check for DuskDesk RAT installation via MSI packages.** ClickFix campaigns deliver MSI packages containing Node.js-based RAT mimicking legitimate RustDesk naming. Hunt for Run key persistence pointing to Node.js executables and outbound connections to non-corporate IPs from unexpected processes. DuskDesk uses Registry Run keys for persistence and connects to remote C2 IPs. [456662bd5057a8ec]

6. **Trace lateral movement paths from initial compromise to domain controller.** Check for: (a) Built-in Windows AD enumeration tools executed from compromised workstation; (b) Reverse SSH tunnels established to attacker infrastructure (port 22 outbound from non-admin hosts); (c) WinRM connections from workstation to domain controller (winrs.exe, wsmprovhost.exe); (d) Privileged account creation on DC via net user /add or New-ADUser. In documented cases, attackers pivoted from workstation to domain controller within hours using WinRM. [456662bd5057a8ec]

7. **Correlate multiple ClickFix attack patterns across your environment.** Four distinct patterns emerged: (1) lateral movement to DC via WinRM, (2) DuskDesk MSI installation, (3) steganography-PNG payloads, (4) browser cache pre-positioning. When you see one pattern, hunt for indicators of the other three in the same timeframe—same actor may be deploying multiple techniques simultaneously. [456662bd5057a8ec]

8. **Document the full kill chain from ad click or site compromise to final payload.** For malvertising: search term → paid ad click → redirect through typosquatted domain → fake site with ClickFix prompt. For compromised sites: legitimate site visit → injected consent pop-up → fake Cloudflare CAPTCHA triggered on any click. Reconstruct the full chain to identify infrastructure clusters and pivot points. [456662bd5057a8ec]

## Detection ideas
- Alert on browser process (chrome.exe, msedge.exe, firefox.exe) spawning cmd.exe, powershell.exe, or wt.exe (Windows Terminal) without intermediate known-good process. [456662bd5057a8ec]
- Flag PowerShell execution with -EncodedCommand parameter or -ExecutionPolicy Bypass flags launched from user context. [456662bd5057a8ec]
- Detect creation of new Registry Run keys (HKCU\Software\Microsoft\Windows\CurrentVersion\Run or HKLM equivalent) within 5 minutes of browser-spawned PowerShell activity. [456662bd5057a8ec]
- Alert on creation of scheduled tasks via schtasks.exe or COM interfaces within 10 minutes of browser-spawned command execution. [456662bd5057a8ec]
- Flag SSH connections (port 22 outbound) from non-administrative workstations or unexpected reverse SSH tunnel establishment. [456662bd5057a8ec]
- Alert on file access in browser cache directories followed by copy operations to %TEMP% and execution, especially when file size is explicitly searched (Get-ChildItem -Recurse with -Length filter). [456662bd5057a8ec]
- Detect WinRM activity (winrs.exe, wsmprovhost.exe) originating from non-administrative user workstations. [456662bd5057a8ec]
- Alert on domain account creation (net user /add /domain or PowerShell New-ADUser) followed by group modification attempts within 15 minutes. [456662bd5057a8ec]
- Flag PowerShell scripts downloading image files (PNG, JPG) followed by scheduled task creation or Run key modification within 10 minutes. [456662bd5057a8ec]

## Response checks
- Immediately isolate workstations showing ClickFix indicators and check for lateral movement artifacts beyond the initial host—recent campaigns pivoted to domain controllers via WinRM within hours.
- Rotate credentials for all accounts that authenticated from compromised workstations, especially domain admin or privileged service accounts.
- Remove persistence mechanisms: delete Registry Run keys created by ClickFix payloads, remove scheduled tasks, and uninstall MSI-deployed RATs (DuskDesk).
- Hunt for reverse SSH tunnels from workstations and block port 22 outbound from non-administrative hosts at the firewall.
- Review Active Directory audit logs for account creation, group modifications, and WinRM activity from compromised workstations.
- Extract and analyze any PNG files downloaded during ClickFix execution for embedded executables using steganography extraction tools.
- Check all browser cache directories on compromised hosts for pre-staged batch files or executables matching ClickFix file size patterns.
- Reset passwords for accounts used to create privileged accounts on domain controllers following ClickFix compromise.

## Pitfalls
- ClickFix commands now include fake terminal UI with colored output and progress bars to simulate legitimate verification—this social engineering enhancement increases victim compliance. Train users that ANY paste-into-terminal request is malicious regardless of visual sophistication. [456662bd5057a8ec]
- Browser cache forensics require specialized analysis before command execution. Standard post-compromise forensics may miss pre-staged payloads if cache is cleared or overwritten. Capture browser cache snapshots immediately upon detection. [456662bd5057a8ec]
- The 17,635-byte payload size is specific to one campaign variant. Hunt on the pattern (cache search by exact file size + copy to Temp + execution), not only on this specific size value. [456662bd5057a8ec]
- DuskDesk RAT mimics legitimate RustDesk naming and is Node.js-based. File name alone is insufficient for identification; check Run key persistence targets and outbound connection patterns. [456662bd5057a8ec]
- Steganography-based payloads evade network content inspection because downloaded files appear as legitimate images. Hunt for the behavioral chain (image download → script execution → persistence) rather than payload signatures. [456662bd5057a8ec]
- Historical ClickFix campaigns reached 11 hosts in May and multiple domain controllers in February (dates from card context). When attributing a current incident, check those timeframes for related infections to establish actor cadence and campaign lifespan. [456662bd5057a8ec]
- Detection alone is not containment. Documented cases show attackers successfully compromising domain controllers despite EDR presence. Isolation and credential revocation are required, not just alerting. [456662bd5057a8ec]

## Open questions
- What are the specific typosquatted domains used in the Westlaw and LinkedIn malvertising campaigns?
- What specific C2 IP addresses did DuskDesk connect to, and are there infrastructure overlaps with known threat actors?
- What payloads were launched by the browser-cache batch file in the dental site campaign—were they additional infostealers, RATs, or loaders?
- How many total hosts were compromised in the February and May incidents that spread to domain controllers and servers?
- Are there code or infrastructure overlaps between the different ClickFix campaigns (steganography, DuskDesk, domain controller compromise)?
- What ad networks were exploited for the Bing malvertising, and were the same networks used across campaigns?
- How is the 17,635-byte payload size selected—is this a consistent indicator across the browser-cache staging technique?
- What is the time delta between Quick Assist or RMM session approval and first ClickFix execution in social engineering chains that combine both techniques?

## Sources
- 456662bd5057a8ec-threat: https://www.bleepingcomputer.com/news/security/how-attackers-are-adapting-clickfix-into-longer-attack-chains/