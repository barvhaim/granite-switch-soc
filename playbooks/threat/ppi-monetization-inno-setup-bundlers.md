---
agent: threat
version: 2
updated: '2026-11-05'
last_confirmed: '2026-11-05'
sources: 1
claims: 45
single_source_claims: 25
uncited_claims: 20
confidence: low
from_proposal: 20261104-165858.json
---

# Pay-per-install (PPI) monetization schemes using Inno Setup bundlers with multi-offer callback orchestration

## When it applies
- User reports of fake cracked software or game installers (FabFilter, Navicat, Roblox executors, activators, plugins) that install unwanted software.
- EDR telemetry showing staged executables (eld*.exe, set_*.exe, FirstFast[1].exe, SecondRunner[1].exe) spawned from %TEMP%\is-*.tmp\ directories.
- HTTP callbacks with `d=inno` and `r=offer_execution` or `r=offer_execution_fail` query parameters.
- Scheduled tasks created under SYSTEM context for proxyware (WorldProxyPool) or distributed computing software (CharityEngine/BOINC).
- Investigations of PPI affiliate networks, pay-per-install malware distribution, or bundled-software monetization.

## Triage signals
- Process tree starting from %USERPROFILE%\Downloads or %TEMP%, spawning Inno Setup temporary runner under %TEMP%\is-*.tmp\ with `/SL5`, `/SPAWNWND`, `/FIRSTWND` arguments, followed by execution of eld*.exe or set_*.exe stages. [a455db3a91159d72]
- HTTP callbacks to rotating .cfd or .xyz domains with durable query structure: `d=inno` with `r=offer_execution` or `r=offer_execution_fail`, along with `o=` (offer ID), `dn=` (download-network ID), `a=` (affiliate ID), `sis=` (session ID), `spot=` (placement order) parameters. [a455db3a91159d72]
- Multiple offers can succeed or fail independently in the same session; failed offers include local error messages (e.g., "file contained virus"). [a455db3a91159d72]
- Scheduled task creation under SYSTEM context with names WorldProxyPoolAgent (startup), WorldProxyPoolWatchdog (every 5min, hidden PowerShell), WorldProxyPoolUpdater (hourly), executing from C:\Program Files\WorldProxyPool\. [a455db3a91159d72]
- Installation of distributed computing software under C:\Program Files\BOINC\ or C:\ProgramData\BOINC\: ce-installer*.exe, charityengine.exe, boinc.exe, boinctray.exe, VirtualBox MSI. [a455db3a91159d72]
- MSI installation of utility software (AdvancedWindowsManager.exe, Windows Updater.exe) under %APPDATA%\AW Manager\ or C:\Program Files (x86)\AW Manager\. [a455db3a91159d72]

## Investigation path
1. **Collect the initial installer sample** (fake crack, game installer, activator, plugin). Note the lure filename and download source (SEO poisoning, malvertising, torrent/warez site). [a455db3a91159d72]
2. **Analyze the process tree from EDR telemetry** (Microsoft Defender for Endpoint DeviceProcessEvents). Look for Inno Setup staging pattern: %TEMP%\is-*.tmp\ temporary runners with `/SL5`, `/SPAWNWND`, `/FIRSTWND` arguments, then numbered stages (eld0.exe through eld5.exe, set_*.exe, FirstFast[1].exe, SecondRunner[1].exe). Execution depth varies by session but follows consistent Inno wrapper pattern. [a455db3a91159d72]
3. **Extract network callbacks from DeviceNetworkEvents.** Focus on HTTP requests with `d=inno` parameter and `r=offer_execution` or `r=offer_execution_fail`. Parse query-string parameters: `o=` (offer ID), `dn=` (download-network ID), `a=` (affiliate ID), `spot=` (placement order), `sis=` (session ID). Multiple offers can succeed/fail independently in the same session. [a455db3a91159d72]
4. **Correlate offer IDs with downstream payload activity.** Map observed offer/download-network pairs to installation outcomes via process telemetry, file system events, and scheduled task creation:
   - o=1727/dn=564 → WorldProxyPool (scheduled tasks under SYSTEM: WorldProxyPoolAgent at startup, WorldProxyPoolWatchdog every 5min with hidden PowerShell watchdog.ps1, WorldProxyPoolUpdater hourly; components under C:\Program Files\WorldProxyPool\)
   - o=1720/dn=536 → CharityEngine/BOINC (ce-installer_7.14.2_vbox-7.2.8.exe, charityengine.exe, boinc.exe, boinctray.exe, wrapper executables, VirtualBox-7.2.8-r173730.msi under C:\Program Files\BOINC\ and C:\ProgramData\BOINC\)
   - Other offers → AW Manager/Windows Manager utility software (eld3.exe launches Windows Manager – Postback Johan.msi, installs AdvancedWindowsManager.exe and Windows Updater.exe under %APPDATA%\AW Manager\ or C:\Program Files (x86)\AW Manager\)
   [a455db3a91159d72]
5. **Enumerate persistence mechanisms.** For WorldProxyPool, hunt for three SYSTEM tasks with highest privileges: WorldProxyPoolAgent (startup, runs sdk-agent.exe), WorldProxyPoolWatchdog (every 5min, hidden PowerShell watchdog.ps1), WorldProxyPoolUpdater (hourly, sdk-agent.updater.exe). Installer immediately starts agent via schtasks.exe /Run. [a455db3a91159d72]
6. **Identify unattended install switches in child processes of Inno temp runners.** Look for `/qn`, `/S`, `/quiet`, `/norestart` flags; these signal silent payload installation. Correlate with software inventory changes and scheduled-task creation to identify monetization outcomes. [a455db3a91159d72]
7. **Track callback infrastructure rotation.** Campaign uses rotating .cfd and .xyz domains but preserves `d=inno` and `offer_execution` callback structure across lure categories and time windows. Individual domains are short-lived; durable signal is callback pattern + Inno temp execution + staged filenames + session correlation. Pull passive DNS for the observed callback domains (beliefdesk.xyz, companyharbor.xyz, signalpane.cfd, etc.) to identify additional infrastructure. [a455db3a91159d72]
8. **Group network, process, file, and scheduled-task events by session ID (sis=) or time window** to reconstruct the complete bundle outcome. Per-offer callbacks mean that one failed offer does not stop the bundle; show which branches succeeded even if early offers were blocked. [a455db3a91159d72]
9. **Assess resource hijacking impact.** For WorldProxyPool, the victim's network is monetized as a residential proxy node. For CharityEngine/BOINC, the victim's compute is monetized for distributed computing workloads (check for GPU usage, VirtualBox VMs). [a455db3a91159d72]

## Detection ideas
- Process chain starting from %USERPROFILE%\Downloads or %TEMP%, spawning Inno temporary runner under %TEMP%\is-*.tmp\ with `/SL5`, `/SPAWNWND`, `/FIRSTWND` arguments, followed by execution of eld*.exe or set_*.exe stages, followed by HTTP callbacks with `d=inno` parameter. [a455db3a91159d72]
- HTTP callbacks to any domain with query structure: `d=inno` and (`r=offer_execution` or `r=offer_execution_fail`), especially when correlated with Inno temp paths or staged filenames. [a455db3a91159d72]
- Scheduled task creation under SYSTEM context with names WorldProxyPoolAgent, WorldProxyPoolWatchdog, or WorldProxyPoolUpdater, executing from C:\Program Files\WorldProxyPool\ with highest privileges. Watchdog task uses hidden PowerShell execution every 5 minutes. [a455db3a91159d72]
- Installation of ce-installer*.exe, charityengine.exe, boinc.exe, boinctray.exe, or VirtualBox MSI under C:\Program Files\BOINC\ or C:\ProgramData\BOINC\. [a455db3a91159d72]
- Unattended install switches (`/qn`, `/S`, `/quiet`, `/norestart`) in child processes of Inno temp runners, correlated with software inventory changes. [a455db3a91159d72]
- Payload execution from Inno temporary directories with staged filename patterns: eld[0-9]+.exe, set_[0-9]+.exe, FirstFast[1].exe, SecondRunner[1].exe. [a455db3a91159d72]

## Response checks
- Remove installed payloads and persistence mechanisms. For WorldProxyPool, delete scheduled tasks (WorldProxyPoolAgent, WorldProxyPoolWatchdog, WorldProxyPoolUpdater) and files under C:\Program Files\WorldProxyPool\. For CharityEngine/BOINC, uninstall BOINC software and VirtualBox. For AW Manager, uninstall via Add/Remove Programs or delete directories under %APPDATA%\AW Manager\ or C:\Program Files (x86)\AW Manager\.
- Educate users about fake cracked-software risks and enforce policies against downloading software from untrusted sources (SEO-poisoned search results, torrent/warez sites).
- Monitor for rotating callback infrastructure; domain indicators are ephemeral, so pivot to callback pattern + Inno temp paths + staged filenames + session correlation.

## Pitfalls
- Callback infrastructure (beliefdesk.xyz, companyharbor.xyz, signalpane.cfd, etc.) rotates frequently but preserves query structure. Treat individual domain indicators as ephemeral; pivot to callback pattern + Inno temp paths + staged filenames + session correlation instead. [a455db3a91159d72]
- Multiple offers can succeed or fail independently in the same session. Group network, process, file, and scheduled-task events by session ID (sis=) or time window to see which branches succeeded, even if early offers were blocked. [a455db3a91159d72]
- Lure filenames (FabFilter Total Bundle, Navicat Premium crack, Echo Client, auto-clicker) are less durable than Inno Setup staging patterns. Pivot from initial sample to %TEMP%\is-*.tmp\ execution paths and numbered stages (eld*.exe, set_*.exe). [a455db3a91159d72]
- Unattended install switches (`/qn`, `/S`, `/quiet`) signal silent payload installation but are also used by legitimate software deployment. Correlate with Inno temp runner parent and scheduled-task creation to reduce false positives. [a455db3a91159d72]
- WorldProxyPool persistence uses three SYSTEM scheduled tasks with highest privileges. Simply uninstalling via Add/Remove Programs will not remove the scheduled tasks; delete them manually or via scripted removal. [a455db3a91159d72]

## Open questions
- What is the registration and hosting pattern for the rotating .cfd and .xyz callback domains? Are there shared nameservers, registrars, or certificate patterns?
- What affiliate network or pay-per-install (PPI) ecosystem is behind the affiliate ID (a=) and download-network ID (dn=) coordination?
- How are the fake installer lures distributed? What are the upstream SEO poisoning, malvertising, or torrent/warez site distribution channels?
- What is the monetization split between WorldProxyPool, CharityEngine/BOINC, and AW Manager branches, and how is revenue attribution calculated using the callback parameters?
- Are there additional offer IDs and download-network pairs beyond the documented combinations (o=1712/dn=507, o=1720/dn=536, o=1727/dn=564, o=1729/dn=566, etc.)?
- What determines which branch(es) a victim receives—geolocation, system capabilities, or A/B testing via the offer selection backend?
- How long do callback domains remain active before rotation, and is there a predictable rotation cadence?
- What server-side definitions correspond to ko, cr, paw, and t parameters in the callback structure?

## Sources
- a455db3a91159d72-threat: https://www.microsoft.com/en-us/security/blog/2026/11/03/fake-download-campaign-uses-trojanized-installers-deliver-monetization-payloads/
