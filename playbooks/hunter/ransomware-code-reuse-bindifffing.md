---
agent: hunter
version: 1
updated: '2026-12-15'
last_confirmed: '2026-12-15'
sources: 1
claims: 57
single_source_claims: 36
uncited_claims: 21
confidence: low
from_proposal: 20261211-221833.json
---

# Ransomware family relationships via binary diffing and RaaS source code reuse (INC → Lynx, Conti derivatives)

## When it applies
- New ransomware samples appear with similar capabilities, file extensions, or ransom note formats to known families [907256f76c527885].
- Ransomware-as-a-Service (RaaS) source code is sold on criminal forums, leading to multiple rebrands and variants within 3-6 months [907256f76c527885].
- Security vendors report code overlap or shared functions between ransomware families [907256f76c527885].
- Example: INC ransomware source code sold for $300k in March 2024, followed by Lynx emergence in July 2024 with 70.8% function match [907256f76c527885].

## Triage signals
- Ransomware samples with file extensions matching known families but different ransom notes or infrastructure (.lynx, .inc, .conti, etc.) [907256f76c527885].
- PDB paths in ransomware binaries containing family/variant names (e.g., "Lynx", "INC") [907256f76c527885].
- Timeline correlation: activity decline in one family coinciding with emergence of new variant [907256f76c527885].
- Restart Manager API usage (RmStartSession, RmRegisterResources, RmGetList, RmShutdown) for process termination before encryption [907256f76c527885].
- Encryption algorithms documented in reverse engineering: AES-128 in CTR mode, Curve25519 key exchange [907256f76c527885].
- Shadow copy deletion via vssadmin, wbadmin, wmic, or bcdedit commands [907256f76c527885].
- OneNote.exe launched with command-line arguments pointing to newly created .txt files (ransom note printing) [907256f76c527885].

## Investigation path
1. **New ransomware sample acquired** → Static analysis of Windows PE executable *(via PE analyzer tools, debuggers, disassemblers)* → Extract file extension used (.lynx, .inc, etc.), ransom note contact email, PDB path if present, and embedded strings; identify encryption algorithms via algorithm constant recognition (AES S-boxes, Curve25519 field constants) [907256f76c527885].
2. **Ransomware sample characteristics documented** → Binary diffing using BinDiff against known family samples *(via BinDiff tool comparing call graphs and basic blocks)* → Calculate overall function match percentage and common function match percentage; 70%+ common function overlap indicates direct code reuse from same source; 40-60% indicates shared tooling or partial reuse [907256f76c527885].
3. **Code similarity identified** → Timeline correlation of sample discovery dates *(via Internal sample collection data, VirusTotal first seen, public reporting dates)* → Map emergence timeline of new variant against activity decline of suspected parent family; check for RaaS source code sale announcements on criminal forums 1-6 months before new variant emergence [907256f76c527885].
4. **Family relationship established** → Infrastructure and victimology analysis *(via Leak site OSINT, Tor infrastructure enumeration, victim reports)* → Enumerate leak sites, Tor mirrors, chat portals, and payment infrastructure; compare victim targeting patterns (industry verticals, geographies) between suspected related families; check for shared infrastructure patterns (URL naming conventions, ProtonMail addresses in notes) [907256f76c527885].
5. **Behavioral analysis** → Restart Manager API usage detection *(via API monitoring, ETW Provider Microsoft-Windows-RestartManager, Sysmon Event ID 10)* → Check for RstrtMgr.dll function call sequences; this pattern appears in Conti, Cactus, BiBi Wiper, INC, and Lynx—indicates shared TTP that survived code reuse [907256f76c527885].
6. **Encryption implementation analysis** → Cryptographic algorithm identification *(via Static analysis, algorithm constant recognition, entropy analysis)* → Identify specific encryption modes (AES-128 CTR vs CBC vs GCM) and key exchange algorithms (Curve25519, RSA, etc.); algorithm choices often persist across family rebrands even when other code changes [907256f76c527885].
7. **Capability enumeration** → Command-line argument and configuration extraction *(via Dynamic analysis, debugger breakpoints on argument parsing, config decryption)* → Document runtime arguments for targeting (specify directories, network drives, exclude paths), stealth (disable logs, skip certain file types), and speed (thread count, encryption chunk size) [907256f76c527885].

## Detection ideas
- **YARA (from 907256f76c527885): Detects Lynx via PDB path**. Trivial evasion: compile without debug symbols or strip PDB path [907256f76c527885].
```yara
rule Lynx_Ransomware_PDB {
  meta:
    description = "Detects Lynx ransomware via PDB path"
    author = "Reconstructed from Unit42 report"
  strings:
    $pdb = "Lynx" nocase
    $ext1 = ".lynx" ascii
    $readme = "README.txt" ascii
  condition:
    uint16(0) == 0x5A4D and $pdb and ($ext1 or $readme)
}
```
- **YARA (from 907256f76c527885): Targets Restart Manager API usage and shadow copy deletion common to INC and Lynx**. False positives: legitimate backup tools. Baseline system administration tools first [907256f76c527885].
```yara
rule Lynx_INC_Code_Overlap {
  meta:
    description = "Detects code patterns shared between INC and Lynx ransomware"
    author = "Reconstructed from Unit42 report"
  strings:
    $cmd1 = "vssadmin delete shadows" ascii nocase
    $cmd2 = "wbadmin delete catalog" ascii nocase
    $api1 = "RmStartSession" ascii
    $api2 = "RmRegisterResources" ascii
    $api3 = "RmGetList" ascii
    $curve = "curve25519" ascii nocase
  condition:
    uint16(0) == 0x5A4D and 2 of ($cmd*) and 2 of ($api*)
}
```
- **Sigma (from 907256f76c527885): Detects shadow copy deletion observed in Lynx/INC**. Common ransomware tactic with moderate FP rate from sysadmins. Correlate with file encryption activity [907256f76c527885].
```sigma
title: Lynx/INC Ransomware Shadow Copy Deletion
status: experimental
logsource:
  category: process_creation
  product: windows
detection:
  selection1:
    CommandLine|contains|all:
      - 'vssadmin'
      - 'delete'
      - 'shadows'
  selection2:
    CommandLine|contains|all:
      - 'wbadmin'
      - 'delete'
      - 'catalog'
  condition: selection1 or selection2
falsepositives:
  - Legitimate administrative backup management
level: high
```
- **KQL (from 907256f76c527885): Detects mass file renaming to .lynx extension**. Threshold of 10+ files reduces noise. Trivial evasion: change extension [907256f76c527885].
```kql
DeviceFileEvents
| where FileName endswith ".lynx"
| summarize EncryptedFileCount=count(), FirstSeen=min(Timestamp), LastSeen=max(Timestamp) by DeviceName, InitiatingProcessFileName, InitiatingProcessSHA256
| where EncryptedFileCount > 10
```
- **Heuristic (from 907256f76c527885): Behavioral heuristic combining multiple indicators**. Requires telemetry: API monitoring (ETW), file system events, process command lines. Baseline is critical [907256f76c527885].
```heuristic
Alert on processes that:
1. Use Restart Manager API (RmStartSession, RmRegisterResources, RmGetList)
2. Iterate through mounted drives/network shares
3. Perform high-volume file write operations with consistent extension changes
4. Drop a text file named README.txt in multiple directories
5. Delete VSS shadows or backup catalogs
Combine 3+ behaviors within 60-second window for high-confidence alert.
```
- **Sigma (reconstructed): OneNote launching with ransom note file**. Catches ransom note printing via OneNote.exe. FP from legitimate OneNote usage; filter by file path and content [907256f76c527885].
```sigma
title: OneNote Launched with Suspicious TXT File Argument
status: experimental
logsource:
  category: process_creation
  product: windows
detection:
  selection:
    Image|endswith: '\\OneNote.exe'
    CommandLine|contains: '.txt'
  filter_paths:
    CommandLine|contains:
      - 'README'
      - 'HELP'
      - 'DECRYPT'
      - 'RESTORE'
  timeframe: 5m
  condition: selection and filter_paths
falsepositives:
  - Legitimate OneNote usage for text file viewing
level: medium
```
- **Sigma (reconstructed): Additional shadow copy deletion methods**. Expands vssadmin/wbadmin detection to catch alternate execution methods [907256f76c527885].
```sigma
title: Extended Shadow Copy Deletion Methods
status: experimental
logsource:
  category: process_creation
  product: windows
detection:
  selection:
    CommandLine|contains:
      - 'wmic shadowcopy delete'
      - 'bcdedit /set {default} bootstatuspolicy ignoreallfailures'
      - 'bcdedit /set {default} recoveryenabled no'
  condition: selection
falsepositives:
  - System maintenance scripts
level: high
```

## Pitfalls
- When ransomware source code is sold on forums, expect multiple rebrands and variants within 3-6 months. Monitor criminal forum listings to predict upcoming families and prepare detections for shared artifacts before wild deployment [907256f76c527885].
- Use BinDiff or similar binary diffing tools to calculate function overlap metrics: 70%+ common function match indicates direct code reuse from same source; 40-60% indicates shared tooling. Query new samples against known family corpus systematically [907256f76c527885].
- For ransomware using Restart Manager API (RmStartSession, RmRegisterResources, RmGetList), hunt by API call sequence in ETW Provider Microsoft-Windows-RestartManager or via API monitoring tools. This pattern appears in Conti, Cactus, BiBi Wiper, INC, and Lynx—baseline legitimate backup tools first [907256f76c527885].
- File extension changes (.lynx, .inc, etc.) are high-signal but trivially evaded. Prefer behavioral detection: (shadow copy deletion + Restart Manager API + mass file writes + README drop) within a short time window. Query for 4+ behaviors together [907256f76c527885].
- PDB paths are useful in malware analysis but unreliable for detection at scale (easily stripped). Use them to confirm attribution during forensics, not as primary detection logic [907256f76c527885].
- RaaS rebrands often maintain infrastructure patterns. When tracking a new variant, pivot on Tor URL naming conventions (e.g., lynxchat*, lynxblog*, incchat*) and email providers (ProtonMail addresses in ransom notes) to identify related campaigns [907256f76c527885].
- For exposure hunting on file-encrypting ransomware, start by hunting for VSS deletion + backup catalog deletion as early indicators (T1490). These typically precede encryption by minutes and offer response opportunity [907256f76c527885].
- Double extortion campaigns require data exfiltration before encryption. Hunt for large outbound transfers to cloud storage, file-sharing sites, or Tor-based C2 in the hours/days before encryption. Correlate with subsequent ransom activity [907256f76c527885].
- Monitor for shadow copy deletion via additional command variants: wmic.exe shadowcopy delete, bcdedit /set {default} bootstatuspolicy ignoreallfailures, bcdedit /set {default} recoveryenabled no—these expand vssadmin/wbadmin detection to catch alternate execution methods [907256f76c527885].
- When tracking ransomware families, monitor for C2 protocol changes, encryption algorithm updates (AES-128 CTR vs CBC, Curve25519 vs RSA), and self-delete mechanism modifications—these indicate active development and require detection rule refreshes every 3-6 months [907256f76c527885].
- Hunt for OneNote.exe launched with command-line arguments pointing to newly created .txt files in user directories, especially when preceded by mass file modification—catches ransom note printing attempts [907256f76c527885].

## Sources
- 907256f76c527885-hunter: https://unit42.paloaltonetworks.com/inc-ransomware-rebrand-to-lynx/