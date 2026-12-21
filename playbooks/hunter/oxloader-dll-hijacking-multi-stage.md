---
agent: hunter
version: 1
updated: '2026-12-15'
last_confirmed: '2026-12-15'
sources: 1
claims: 65
single_source_claims: 40
uncited_claims: 25
confidence: low
from_proposal: 20261212-143216.json
---

# OXLoader multi-stage DLL hijacking loader distributing diverse RAT/stealer payloads

## When it applies
- Fake copyright complaints, DMCA takedown notices, or software activator lures delivering ZIP archives with legitimate executables paired with trojanized DLLs [1e45ebb07d353207].
- Unity, Microsoft, Steam, OBS Studio, or other vendor executables loading common library names (UnityPlayer.dll, Qt5Widgets.dll, Qt6Core.dll, SDL3.dll, msvcr100.dll, WindowsCodecs.dll, dbghelp.dll) from non-standard paths (ProgramData, Temp, user directories) [1e45ebb07d353207].
- Multi-stage loaders with encrypted shellcode in manifest.json or similar config files, heavy obfuscation (CFF, MBA, opaque predicates), and anti-analysis checks (VM detection, GeoID exclusions, UI language) [1e45ebb07d353207].
- Final payloads include Remcos, PureRAT, Lunex Stealer, LOLD downloader, Hermes, or other commodity RATs/stealers [1e45ebb07d353207].

## Triage signals
- Double-extension executables (.docx.exe, .pdf.exe, .xlsx.exe, .jpg.exe) with themes like 'evidence', 'violation', 'complaint', 'Photo_', 'Form_Video_', or very long random names to obscure true file type [1e45ebb07d353207].
- Legitimate vendor executables (fl studio pro.exe, WinWord.exe, obs64.exe, steam.exe) running from ProgramData, Downloads, Temp, or user directories loading DLLs from same directory rather than system paths [1e45ebb07d353207].
- Files dropped to C:\ProgramData\{7 random chars}\ including main executable, trojanized DLL, manifest.json or Dependencies.manifest, awindows.storage.dll or windows.storage.dll, and sometimes small .png files (<100KB) that are not images [1e45ebb07d353207].
- RunOnce registry key with obfuscated cmd command (set/call variable pattern) pointing to ProgramData with 7-character random folder name [1e45ebb07d353207].
- PowerShell command `Get-WmiObject Win32_VideoController | Select-Object -ExpandProperty CurrentRefreshRate` executed to check display refresh rate as anti-analysis measure [1e45ebb07d353207].
- Network connections to non-standard HTTP ports (8093, 8080, 8700) with URI patterns: /chunks/p_*, /ws/publisher?deviceId=, /api/client/report, /api/modules/pins (Hermes C2 indicators) [1e45ebb07d353207].
- Mutex 'LOLD_' in memory or processes with custom section names '.text0' and '.mscfg' [1e45ebb07d353207].
- References to GhostedHollowing, ElevatedGhostedHollowing, GhostedHollowingSelfDonor injection techniques in strings or memory [1e45ebb07d353207].

## Investigation path (ordered)
1. **Triage delivery vector**: examine how the ZIP archive was delivered—email with fake copyright/DMCA complaint, GitLab repository hosting fake activators, or Google Sites page. Check email headers, download referrer, and social engineering theme [1e45ebb07d353207].
2. **Static analysis of ZIP contents**: extract and inventory all files. Look for legitimate vendor executables paired with DLLs matching common library names but from non-vendor sources, encrypted payload files (manifest.json, Dependencies.manifest, .png files <100KB), and double-extension executables [1e45ebb07d353207].
3. **Reverse engineer trojanized DLL**: disassemble the DLL (e.g., UnityPlayer.dll, Qt5Widgets.dll) with IDA/Ghidra. Trace entry point (e.g., jmp at 0x18054485b to decryption routine at 0x1807a3372). Identify decryption functions—OXLoader uses XOR operations like input1 ^ (input2 + 0x33fda) and 8-byte chunk decryption [1e45ebb07d353207].
4. **Analyze anti-analysis checks in decrypted code**: look for VM detection via WNetGetResourceParentW/WNetAddConnection2W checking for specific error codes (ERROR_BAD_NET_NAME 67, ERROR_INVALID_ADDRESS 487), CPU count >=3, display refresh rate >=20Hz via PowerShell WMI query, GeoID checks excluding CIS countries, UI language checks for Russian (0x419). If checks fail, system shuts down or crashes [1e45ebb07d353207].
5. **Trace file system and registry persistence**: monitor for files copied to C:\ProgramData\{7 random chars}\ including executable, DLL, manifest.json, and additional DLLs (awindows.storage.dll, windows.storage.dll). Check for RunOnce registry key creation at HKCU\Software\Microsoft\Windows\CurrentVersion\RunOnce with obfuscated cmd command [1e45ebb07d353207].
6. **Memory analysis of awindows.storage.dll**: this DLL is legitimate on disk with valid digital signature but has an extra .text section. After LoadLibraryA, the extra section is replaced in memory with decrypted shellcode from manifest.json. The shellcode is executed via call r12. Dump memory post-load to capture shellcode [1e45ebb07d353207].
7. **Shellcode and Donut Loader analysis**: decrypted shellcode performs XOR self-decryption, then executes Donut Loader which decompresses APLib-compressed DLL and loads it. The loaded PE has a custom .text0 section with heavy obfuscation but cleartext next stage at 0x140001000 [1e45ebb07d353207].
8. **LOLD downloader extraction**: the final PE loads LOLD downloader with mutex 'LOLD_' and config in .mscfg section using SplitMix64 XOR decryption. Extract config to identify C2 servers, HTTP patterns (ports 8093, 8080, 8700), and URI patterns (/chunks/p_{RANDOM}/, /ws/publisher, /files?prefix=inbox/, /api/client/report, /api/modules/pins) [1e45ebb07d353207].
9. **Network telemetry and C2 infrastructure**: query proxy logs, DNS logs, and netflow for outbound connections to identified C2 IPs and ports. Even if C2s are offline, the infrastructure patterns (non-standard ports, specific URI paths) indicate actor behavior. Check for Hermes family indicators [1e45ebb07d353207].
10. **Final payload identification**: determine which payload (Remcos, PureRAT, Lunex Stealer, LOLD, Hermes) was delivered. This may require live C2 connection or memory dumps of running processes. Check for RAT capabilities (remote access, keylogging, screen capture) versus stealer capabilities (browser credentials, crypto wallets, document exfiltration) [1e45ebb07d353207].

## Detection ideas
- **Image load event (Sigma, reconstructed)**: detects legitimate vendor executables loading known library names from non-standard paths. Requires image_load telemetry (Sysmon Event ID 7, EDR). Trivially evaded by renaming the DLL or using a different legitimate executable. Tune by baselining legitimate installations of Unity, Steam, OBS, etc. and excluding their normal DLL load paths [1e45ebb07d353207].
```sigma
title: OXLoader DLL Hijacking via Legitimate Executables
status: experimental
logsource:
  product: windows
  category: image_load
detection:
  selection_process:
    Image|endswith:
      - '\\fl studio pro.exe'
      - '\\WinWord.exe'
      - '\\obs64.exe'
      - '\\steam.exe'
  selection_dll:
    ImageLoaded|endswith:
      - '\\UnityPlayer.dll'
      - '\\Qt5Widgets.dll'
      - '\\Qt6Core.dll'
      - '\\SDL3.dll'
      - '\\msvcr100.dll'
      - '\\dbghelp.dll'
      - '\\WindowsCodecs.dll'
      - '\\ANCUtility.dll'
  selection_path:
    ImageLoaded|contains:
      - '\\ProgramData\\'
      - '\\Users\\'
      - '\\Temp\\'
  condition: all of selection_*
falsepositives:
  - Legitimate software installations in ProgramData may trigger this, baseline known installations
level: high
```
- **Registry persistence (Sigma, reconstructed)**: detects RunOnce key creation with ProgramData target and randomized value name. Check for 7-10 character random value names pointing to ProgramData executables. Low FP rate if tuned to random folder names [1e45ebb07d353207].
```sigma
title: OXLoader Persistence via RunOnce Registry Key
status: experimental
logsource:
  product: windows
  category: registry_set
detection:
  selection:
    TargetObject|contains: '\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\RunOnce\\'
    Details|contains|all:
      - 'C:\\ProgramData\\'
      - '.exe'
  filter_length:
    TargetObject|re: '.*\\\\RunOnce\\\\[a-zA-Z0-9]{7,10}$'
  condition: selection and filter_length
falsepositives:
  - Legitimate installers may use RunOnce from ProgramData, verify executable signature and path randomness
level: medium
```
- **PowerShell anti-analysis check (Sigma, reconstructed)**: detects PowerShell WMI query for display refresh rate. Low confidence alone but high signal when combined with file drops to ProgramData or DLL loads from same process tree. Many legitimate diagnostics and inventory tools query video controller properties; baseline before alerting [1e45ebb07d353207].
```sigma
title: OXLoader Anti-Analysis PowerShell Refresh Rate Check
status: experimental
logsource:
  product: windows
  category: process_creation
detection:
  selection_powershell:
    - Image|endswith: '\\powershell.exe'
    - OriginalFileName: 'PowerShell.EXE'
  selection_command:
    CommandLine|contains|all:
      - 'Get-WmiObject'
      - 'Win32_VideoController'
      - 'CurrentRefreshRate'
  condition: all of selection_*
falsepositives:
  - System diagnostics scripts, IT inventory tools
level: low
```
- **File event (KQL, reconstructed)**: detects file drops to ProgramData with manifest.json, Dependencies.manifest, or awindows.storage.dll, filtered to 7-character random folder names. High confidence when multiple files from same folder are created within short time window [1e45ebb07d353207].
```kql
DeviceFileEvents
| where FolderPath startswith @"C:\ProgramData\\"
| where FileName in~ ("manifest.json", "Dependencies.manifest", "awindows.storage.dll", "windows.storage.dll")
   or (FileName endswith ".png" and FileSize < 100000)
| where FolderPath matches regex @"C:\\\\ProgramData\\\\[a-zA-Z0-9]{7}\\\\"
| project Timestamp, DeviceName, FileName, FolderPath, SHA256, InitiatingProcessFileName, InitiatingProcessCommandLine
| order by Timestamp desc
```
- **File event (KQL, reconstructed)**: detects double-extension executables with social engineering themes. Requires file creation telemetry. Easy to evade by changing extension or theme words, but useful for catching existing OXLoader variants [1e45ebb07d353207].
```kql
DeviceFileEvents
| where FileName matches regex @".*\\.(docx|pdf|xlsx|jpg|png)\\.exe$"
| where FileName contains "evidence" or FileName contains "violation" or FileName contains "complaint"
   or FileName contains "Photo_" or FileName contains "Form_Video"
| project Timestamp, DeviceName, FileName, FolderPath, SHA256, InitiatingProcessFileName
| order by Timestamp desc
```
- **Network connection (KQL, reconstructed)**: detects Hermes C2 patterns (non-standard ports 8093, 8080, 8700 with specific URI patterns). High confidence when combined with process context showing injection or file drops from ProgramData. C2 IPs may be offline but URI patterns are distinctive [1e45ebb07d353207].
```kql
DeviceNetworkEvents
| where RemotePort in (8093, 8080, 8700)
| where RemoteUrl contains "/chunks/p_" 
   or RemoteUrl contains "/ws/publisher?deviceId="
   or RemoteUrl contains "/files?prefix=inbox/"
   or RemoteUrl contains "/api/client/report"
   or RemoteUrl contains "/api/modules/pins"
   or RemoteUrl contains "/api/modules/client-recovery/"
| project Timestamp, DeviceName, RemoteIP, RemotePort, RemoteUrl, InitiatingProcessFileName, InitiatingProcessCommandLine
| order by Timestamp desc
```
- **YARA (reconstructed)**: detects LOLD mutex, custom section names, injection technique strings, and Hermes URI patterns. Useful for memory scanning and file triage. SplitMix64 XOR decryption routine could be signatured if bytecode patterns are stable [1e45ebb07d353207].
```yara
rule OXLoader_DLL_Hijack_Indicators {
    meta:
        description = "Detects OXLoader DLL hijacking components"
        author = "Hunter specialist"
        confidence = "medium"
    strings:
        $mutex = "LOLD_" ascii
        $section1 = ".text0" ascii
        $section2 = ".mscfg" ascii
        $injection1 = "GhostedHollowing" ascii wide
        $injection2 = "ElevatedGhostedHollowing" ascii wide
        $injection3 = "GhostedHollowingSelfDonor" ascii wide
        $uri1 = "/chunks/p_" ascii
        $uri2 = "/ws/publisher?deviceId=" ascii
        $uri3 = "/api/client/report" ascii
        $uri4 = "/api/modules/pins" ascii
    condition:
        uint16(0) == 0x5A4D and (
            $mutex or
            (1 of ($section*)) or
            (2 of ($injection*)) or
            (2 of ($uri*))
        )
}
```
- **YARA (reconstructed)**: detects legitimate DLLs with extra .text sections used by OXLoader. Checks for digital signature remnants and size mismatches between raw_data_size and virtual_size in .text section. Useful for catching awindows.storage.dll variants [1e45ebb07d353207].
```yara
rule OXLoader_Trojanized_Legitimate_DLLs {
    meta:
        description = "Detects legitimate DLLs with extra sections used by OXLoader"
    strings:
        $extra_text = ".text0" ascii
    condition:
        uint16(0) == 0x5A4D and
        for any i in (0..pe.number_of_sections - 1) : (
            pe.sections[i].name == ".text" and
            pe.sections[i].raw_data_size != pe.sections[i].virtual_size
        ) and $extra_text
}
```
- **Heuristic (reconstructed)**: hunt for executables in ProgramData with 7 random characters in folder name, accompanied by manifest.json or similar config files, where the executable loads DLLs matching names of common legitimate libraries (Unity, Qt, SDL, Microsoft runtime) but from local directory rather than system paths. Cross-reference with registry RunOnce entries pointing to same directory structure. Expected FP rate: low if filtering for 7-char random folders; legitimate software typically uses branded folder names [1e45ebb07d353207].

## Pitfalls
- DLL hijacking detection requires monitoring image_load events where legitimate vendor executables load common DLL names from non-standard paths like ProgramData or user Temp directories. Baseline legitimate installations first; focus on 7-character random folder names as high-confidence indicator. Without baseline, too many FPs from portable software and development environments [1e45ebb07d353207].
- Files with double extensions (.docx.exe, .pdf.exe) combined with social engineering themes ('evidence', 'violation', 'complaint', or long random names with 'Photo_', 'Form_Video_') are strong behavioral indicators. These require file creation events correlated with process execution; file-only detection misses execution. User-execution TTP means detection must catch the launch, not only the file drop [1e45ebb07d353207].
- PowerShell execution of `Get-WmiObject Win32_VideoController | Select-Object -ExpandProperty CurrentRefreshRate` is a specific anti-analysis check but low-confidence alone. Many legitimate diagnostics and inventory scripts query video controller. Combine with subsequent file drops to ProgramData or DLL loads to increase fidelity. Query for this within 2 minutes of image_load events from ProgramData folders [1e45ebb07d353207].
- The manifest.json / Dependencies.manifest / .png files in ProgramData folders are distinctive containers for encrypted shellcode. Hunt for small non-image files with .png extension (<100KB) or JSON/manifest files alongside executables in short random-named ProgramData subdirectories. Real images are rarely <100KB and never in ProgramData with executables [1e45ebb07d353207].
- Network detection requires monitoring non-standard HTTP ports (8093, 8080, 8700) for specific URI patterns: /chunks/p_*, /ws/publisher?deviceId=, /api/client/report, /api/modules/pins. These Hermes indicators are high-fidelity when combined with process context showing injection or file activity from ProgramData. C2 servers may be offline at analysis time, but URI patterns and port combinations are distinctive. Do not rely on IP reputation alone [1e45ebb07d353207].
- YARA rules targeting the LOLD mutex prefix 'LOLD_', custom section names '.text0' and '.mscfg', or GhostedHollowing string artifacts are effective for memory scanning and file triage. The SplitMix64 XOR decryption routine could be signatured if bytecode patterns are stable across samples, but expect obfuscation changes. Use these for retrospective hunts and sandbox triage, not as sole detection [1e45ebb07d353207].
- Registry RunOnce persistence from cmd with obfuscated variable names (set/call pattern) pointing to ProgramData with 7-char folders is high-signal. Standard RunOnce monitoring needs tuning to flag randomized value names (7-10 chars) and ProgramData targets together. Legitimate software installers use RunOnce but with branded folder names and predictable value names [1e45ebb07d353207].
- When analyzing OXLoader DLLs, check for legitimate digital signatures on disk that are replaced in memory after LoadLibraryA. The awindows.storage.dll technique uses an extra .text section to hide shellcode. Standard static analysis misses this—dump memory post-load or use a sandbox that captures memory modifications. The digital signature validates on disk but the in-memory code is malicious [1e45ebb07d353207].
- Multi-stage loaders like OXLoader use XOR decryption, Donut Loader, and APLib decompression in sequence. Reverse engineering requires tracing through multiple layers: initial DLL jmp → decryption routine → XOR shellcode → Donut Loader → APLib decompress → final PE. Use emulation tools (Sogen, Qiling) to speed up analysis. Static analysis alone is too slow for heavily obfuscated code [1e45ebb07d353207].

## Sources
- 1e45ebb07d353207-hunter: https://www.malwarebytes.com/blog/threat-intel/2026/11/oxloader-abuses-dll-hijacking-to-distribute-different-malware-families
