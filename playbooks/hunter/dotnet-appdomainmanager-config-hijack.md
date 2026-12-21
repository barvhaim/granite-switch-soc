---
agent: hunter
version: 1
updated: '2026-12-15'
last_confirmed: '2026-12-15'
sources: 4
claims: 39
single_source_claims: 24
uncited_claims: 6
confidence: medium
from_proposal: 20261129-125015.json
---

# .NET AppDomainManager config hijack, MSBuild .csproj design-time execution and signed-binary DLL sideloading

## When it applies
- A legitimate signed .NET executable sits next to an attacker `<exe>.config` that sets `appDomainManagerAssembly`/`appDomainManagerType`, so the CLR loads the attacker DLL at startup.
  - CL-STA-1178 (ShelbyLoader V2): RuntimeBroker.exe.config forces a renamed vshost.exe to load the RAT and disables ETW [7669d3486c54769a].
  - NetamLoader: PatchMyPC-ScriptRunner.exe.config loads a non-vendor DLL from a CAB in `C:\Windows\SoftwareDistribution\Download\` [4432f1dbea0caa5b].
- A weaponised Visual Studio project whose .csproj overrides a standard target (GetFrameworkPaths). That target runs during design-time build when the project is opened, before the victim compiles anything [7669d3486c54769a].
- Classic sideloading next to signed binaries: DarkBlinders (HTTPService.dll/TeamsService.dll/HTTPApi.dll, packaged in Inno Setup) [a9d090b35948ec32]; Yoba (signed OpenAI/Anthropic Setup.exe + malicious DLL) [6ab3b5b1da6dbd85].

## Triage signals
- `.config` files beside executables in user-writable or unusual paths (`%LOCALAPPDATA%\Microsoft\RuntimeBrokers\`, SoftwareDistribution\Download) containing appDomainManager elements, where the assembly name doesn't match the vendor's files [7669d3486c54769a][4432f1dbea0caa5b].
- `<etwEnable enabled="false"/>` in a .NET config file, used to evade ETW-based telemetry [7669d3486c54769a].
- vshost.exe / vshost32.exe / RuntimeBroker.exe running from AppData. The real RuntimeBroker lives in System32 [7669d3486c54769a].
- Visual Studio/MSBuild writing executables into AppData and launching them during a project open [7669d3486c54769a].
- `.resx`/`fabric.config` files dropped alongside a CAB in SoftwareDistribution [4432f1dbea0caa5b].
- dllhost.exe making its first outbound connection 20–40 min after the loader starts, then polling every 5–6 min, or pausing 22–28 h after a failure [4432f1dbea0caa5b].
- Deletion of the dropped CAB, CLR usage logs and Prefetch entries by a non-system process [4432f1dbea0caa5b].
- System.Management.Automation run in a custom runspace inside a non-PowerShell process (PsProxy.dll), so PowerShell executes without powershell.exe [7669d3486c54769a].
- HKCU Run value pointing into the AppData drop folder, re-written every 120 s [7669d3486c54769a]. Run keys plus scheduled tasks as redundant persistence [a9d090b35948ec32].

## Investigation path (ordered)
1. **Find the starting point.** Unit 42 pivoted on VirusTotal submitter and submission order from one country: a careers-portal installer first, then the project archive. That sequence exposed a staged social-engineering chain against one person [7669d3486c54769a]. Kaspersky started from endpoint telemetry and a CAB in the Windows Update download folder [4432f1dbea0caa5b].
2. **Static review of project files**: .csproj and any imported targets for overridden standard targets that contain Exec/Copy tasks pointing to a Resources folder [7669d3486c54769a].
3. **Parse every .config next to the suspect exe**: AppDomainManager assembly/type, ETW switches, probing paths. Check the DLL against the vendor's shipped file list [7669d3486c54769a][4432f1dbea0caa5b].
4. **Unpack the payload chain**: NetamLoader went DLL → fabric.config → Resources.resx (nested Base64/compressed/encrypted XAML, .NET assemblies, and JSON with separate C2 and plugin blobs) → AMSI bypass → plugin inside dllhost.exe [4432f1dbea0caa5b]. Run dynamic analysis to watch the load order [4432f1dbea0caa5b].
5. **Reverse the .NET loader** (Obfuscar-protected in the Shelby case) to extract tokens, beacon intervals and fingerprint salts. Then pivot to its C2 resolver; see the living-off-trusted-sites C2 playbook [7669d3486c54769a].
6. **Look for follow-on tunnelling**: Blackwood used the same sideload technique to drop Chisel from a large embedded .NET resource with an encrypted config (reverse SOCKS) [7669d3486c54769a].
7. **Supply-chain question**: a signed management-tool binary dropped through the Windows Update folder points to a compromised update or management channel. Check WSUS, patch-management and third-party updater logs. The delivery vector is unresolved in the source [4432f1dbea0caa5b].
8. **Victim fingerprinting**: NetamLoader's single known victim ran a government-only Windows 10 build. Fingerprint custom builds in your estate and watch unsigned .NET loads on them [4432f1dbea0caa5b].

## Detection ideas
- **Config-file content hunt (YARA, generalised from cards)**. FP: a few enterprise apps legitimately use AppDomainManager, so baseline them [4432f1dbea0caa5b][7669d3486c54769a].
```yara
rule DotNet_Config_AppDomainManager_or_ETW_Disable {
  strings:
    $a1 = "appDomainManagerAssembly" ascii wide nocase
    $a2 = "appDomainManagerType" ascii wide nocase
    $etw = /etwEnable\s+enabled\s*=\s*"false"/ ascii wide nocase
  condition:
    filesize < 100KB and ((all of ($a*)) or $etw)
}
```
- **.config/.resx dropped in SoftwareDistribution\Download (Sigma, from card)** [4432f1dbea0caa5b]:
```sigma
title: .NET Config or Resx Dropped in Windows Update Download Folder
status: experimental
logsource:
  category: file_event
  product: windows
detection:
  selection:
    TargetFilename|contains: '\SoftwareDistribution\Download\'
    TargetFilename|endswith:
      - '.exe.config'
      - '.dll.config'
      - '.resx'
      - '\fabric.config'
  condition: selection
falsepositives:
  - Rare; legitimate Windows Update payloads do not ship .exe.config pairs here
level: high
```
- **Process execution from the update folder or AppData masquerade (KQL, reconstructed)** [4432f1dbea0caa5b][7669d3486c54769a]:
```kql
DeviceProcessEvents
| where FolderPath has @"\SoftwareDistribution\Download\"
   or (FileName in~ ("vshost.exe","vshost32.exe","RuntimeBroker.exe") and FolderPath has @"\AppData\")
| project Timestamp, DeviceName, FileName, FolderPath, ProcessCommandLine, InitiatingProcessFileName, InitiatingProcessParentFileName
```
- **Design-time build drop (KQL, reconstructed)**: Visual Studio or MSBuild creating executables in AppData. Baseline developer machines first [7669d3486c54769a].
```kql
DeviceFileEvents
| where InitiatingProcessFileName in~ ("MSBuild.exe","devenv.exe") or InitiatingProcessFileName startswith "ServiceHub"
| where FolderPath has @"\AppData\Local\" and FileName endswith_cs ".exe" or FileName endswith ".dll" or FileName endswith ".config"
| project Timestamp, DeviceName, InitiatingProcessFileName, FolderPath, FileName
```
- **Signed vendor binary outside its install path loading a same-folder DLL** (DarkBlinders DLL names; AI-vendor Setup.exe). Name lists rotate, so key the rule on path context [a9d090b35948ec32][6ab3b5b1da6dbd85].
- **In-process PowerShell (reconstructed)**: DeviceImageLoadEvents where System.Management.Automation*.dll is loaded by a process that isn't powershell/pwsh/known admin tooling, from a user-writable path. Baseline SCCM/Exchange/IDE hosts [7669d3486c54769a].
- **Anti-forensics**: deletions under Prefetch and CLR usage logs (by default `%LOCALAPPDATA%\Microsoft\CLR_v4.0*\UsageLogs`; my note) by non-system processes [4432f1dbea0caa5b].
- **Delayed first beacon**: dllhost.exe whose first external connection comes 15–45 min after its parent chain started, with no COM-server reason [4432f1dbea0caa5b].

## Pitfalls
- The abused binary is legitimately signed (PatchMyPC-ScriptRunner, vshost, AI-vendor installers). Signature allowlists won't catch this; path plus config plus DLL proximity will [4432f1dbea0caa5b][6ab3b5b1da6dbd85].
- The card's KQL looks for `GetFrameworkPaths` in MSBuild command lines. Design-time targets don't normally appear there, so key on the file drops and process tree instead [7669d3486c54769a].
- Disabling ETW through config blinds .NET ETW-based EDR. File-content scanning of .config files is the backstop [7669d3486c54769a].
- NetamLoader is one victim and one vendor report via news. Treat the specifics as leads [4432f1dbea0caa5b].

## Sources
- 7669d3486c54769a-hunter: https://unit42.paloaltonetworks.com/blinder-tunnel-targets-critical-infrastructure/
- 4432f1dbea0caa5b-hunter: https://thehackernews.com/2026/11/netamloader-malware-targets-government.html
- a9d090b35948ec32-hunter: https://www.group-ib.com/masked-actors/darkblinders/
- 6ab3b5b1da6dbd85-hunter: https://www.infosecurity-magazine.com/news/attackers-hide-malware-behind/
