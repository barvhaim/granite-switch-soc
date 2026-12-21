---
agent: hunter
version: 1
updated: '2026-12-15'
last_confirmed: '2026-12-15'
sources: 1
claims: 38
single_source_claims: 38
uncited_claims: 0
confidence: low
from_proposal: 20261212-053613.json
---

# Ransomware behavioral verification: cipher-agnostic file encryption detection

## When it applies
- Need to detect ransomware regardless of cipher choice (AES, ChaCha20, intermittent encryption, XOR) without relying on static signatures or entropy thresholds [ea18085c162fef1b].
- Hunting for low-detection or zero-detection ransomware samples that evade traditional AV/EDR through novel packers, custom languages (Rust, Go, Python), or targeted affiliate builds [ea18085c162fef1b].
- Building or validating behavioral detection systems that must distinguish real user-document encryption from benign software that writes temporary files or calls crypto APIs (installers, compilers, browsers) [ea18085c162fef1b].
- Investigating ransomware campaigns where samples require runtime parameters (passwords, command-line flags), use DLL exports beyond DllMain, or fetch encryption keys from offline C2 servers—any of which cause default sandbox detonation to skip encryption loops [ea18085c162fef1b].

## Triage signals
- Coordinated file extension changes across user directories (Desktop, Documents, Downloads) with uniform new extension appearing simultaneously (.k404, .lkd, .INC, .BLWZ, .heartbreaker, .aes, .WNCRY) [ea18085c162fef1b].
- README/ransom note files dropped in multiple directories during same process execution (k404t.txt, read_me_restore.txt, INC-README.txt) [ea18085c162fef1b].
- Process binding user-document paths to Windows I/O Completion Ports (IOCP) for multi-threaded encryption optimization [ea18085c162fef1b].
- Executable code running from dynamically allocated memory before staging temporary files and encrypting (BlackWizardLock pattern: execute from memory → stage .~BLWZ.tmp → encrypt to .BLWZ) [ea18085c162fef1b].
- Python interpreters (pythonw.exe) spawning from AppData\Roaming with self-delete behavior and Desktop file rewrites (system_update.pyw pattern) [ea18085c162fef1b].
- macOS LaunchAgent installation in ~/Library/LaunchAgents/ combined with file extension changes in user directories and Desktop README drop (Heartbreaker pattern) [ea18085c162fef1b].
- Full-screen lock screens with extortion messages, Telegram contact handles, or threats of MBR destruction [ea18085c162fef1b].

## Investigation path (ordered)
1. **Sandbox behavioral verification (if sample is available)**: Detonate in sandbox environments with realistic user documents in standard profile directories (CAPE Sandbox, Zenbox for Windows/Linux; macOS Mirage for Apple Silicon). Query for `vt.BehaviourTrait.ENCRYPTS_FILES` trait or equivalent verification that inspects on-disk file content destruction, coordinated extension renames, and benign file-churn exclusion [ea18085c162fef1b].
2. **Runtime parameter identification**: Check whether sample requires command-line arguments or passwords to execute encryption (e.g., LockBit 3.0 `-pass <key>`). If initial sandbox run shows no encryption, search process command-line telemetry for flags like `-pass`, `-key`, `-encrypt`, or password parameters. Re-detonate with discovered parameters [ea18085c162fef1b].
3. **DLL entry-point enumeration (for DLL-based ransomware)**: If sample is a DLL, identify custom exported functions beyond DllMain. Use `dumpbin /exports` or similar tools to list exports; test each export with rundll32 or loader scripts. Standard rundll32 DllMain detonation will miss ransomware using custom exports [ea18085c162fef1b].
4. **C2 key-fetch dependency analysis**: Determine whether ransomware requires network connectivity to fetch encryption keys from C2 server. If sandbox shows aborted encryption with network failures, capture C2 domains/IPs and check whether they were offline during analysis. For incident response, query endpoint telemetry for outbound connections to identified C2 infrastructure before encryption activity [ea18085c162fef1b].
5. **File content inspection (cipher-agnostic)**: On affected endpoints, examine modified files using format-aware verification: check for destroyed file structures (Office documents with corrupted headers, images with invalid magic bytes), elevated entropy without fixed thresholds, or non-text byte patterns in formerly text files. This catches AES, ChaCha20, intermittent encryption, and XOR uniformly without relying on specific cipher signatures [ea18085c162fef1b].
6. **Coordinated file operation correlation**: Query filesystem audit logs (auditd, Sysmon, EDR) for correlated reads, writes, moves, and unlinks across user directories within tight time windows (< 5 minutes). Look for original files disappearing and new files with uniform extension appearing in same directory tree, combined with ransom note creation [ea18085c162fef1b].
7. **I/O pattern analysis**: For high-speed multi-threaded ransomware, hunt for processes binding user-document file paths to Windows I/O Completion Ports (IOCP) or spawning worker threads per directory. Check for rapid sequential file writes (> 100 files/minute) with uniform extension changes. Single-threaded ransomware will show sequential pattern without IOCP; both are malicious but IOCP binding is higher-confidence signal [ea18085c162fef1b].
8. **Persistence mechanism identification**: Check for LaunchAgent installation (macOS: ~/Library/LaunchAgents/), scheduled tasks (Windows), cron jobs (Linux), or autostart registry keys created by encryption process. Many ransomware families skip persistence for one-time execution, but presence of persistence indicates potential for repeated encryption or remote access [ea18085c162fef1b].
9. **Non-PE format analysis**: For ransomware delivered as scripts, archives, or DLLs, query for `tag:encrypts-files NOT type:peexe` in VirusTotal Intelligence or equivalent. First 55 verified samples in VirusTotal rollout included 20 non-PE formats; static file-type filtering will miss these [ea18085c162fef1b].
10. **Low-detection threshold hunting**: Prioritize samples with verified encryption behavior but low static AV detection (< 10 engines). Query `tag:encrypts-files p:10-` in VirusTotal or equivalent behavioral verification + low-detection filter. These represent novel packers, custom languages, or targeted affiliate builds before broad signature coverage [ea18085c162fef1b].

## Detection ideas
- **yara (from VirusTotal)**: Core Livehunt rule for real-time detection of verified file-encrypting samples using `vt.BehaviourTrait.ENCRYPTS_FILES`. Requires VirusTotal Livehunt access and behavioral analysis coverage (CAPE, Zenbox, Mirage). Will not match samples that evade sandbox, require runtime parameters, or have offline C2 dependencies [ea18085c162fef1b].
```yara
import "vt"

rule HUNT_Ransomware_EncryptsFiles {
  meta:
    description = "Detects files verified to encrypt user documents in sandbox execution (ENCRYPTS_FILES trait)"
    author = "Google Threat Intelligence"
    date = "2026-11-17"
    reference = "https://docs.virustotal.com/docs/livehunt"
  condition:
    for any trait in vt.behaviour.traits : (
      trait == vt.BehaviourTrait.ENCRYPTS_FILES
    )
}
```
- **yara (from VirusTotal)**: Focused variant for catching evasive or newly emerged ransomware with low static AV detection. Caught 0/75 AV system_update.pyw and 3/75 AV lkd.exe samples. Use for SOC triage prioritization and EDR validation corpora [ea18085c162fef1b].
```yara
import "vt"

rule HUNT_Evasive_Ransomware_LowAV_EncryptsFiles {
  meta:
    description = "Alerts on low-detection files (< 10 AV engines) verified to encrypt user documents in sandboxes"
    author = "Google Threat Intelligence"
    date = "2026-11-17"
    reference = "https://docs.virustotal.com/docs/livehunt"
  condition:
    vt.metadata.analysis_stats.malicious < 10 and
    for any trait in vt.behaviour.traits : (
      trait == vt.BehaviourTrait.ENCRYPTS_FILES
    )
}
```
- **heuristic (from VirusTotal)**: Three-gate cipher-agnostic behavioral verification. Reduced CAPE T1486 false positives by 97.6% with zero benign false positives in 328K+ analyzed files. Requires telemetry showing file content changes (not just metadata), coordinated filesystem operations, and application/file-type context [ea18085c162fef1b].
```heuristic
Three-gate verification: (1) Content destruction and entropy verification using format-aware checks for destroyed file structures, elevated entropy, or non-text byte patterns without fixed threshold; (2) Coordinated ransomware extension renames by correlating reads, writes, moves, and unlinks across user directories; (3) Benign file-churn exclusion guards to filter self-extracting archives, installers, compilers, browser caches, and logs that only generate temporary or application files
```
- **heuristic (reconstructed)**: Behavioral pattern for Python-based ransomware like system_update.pyw (0/75 AV). Breaks if attacker switches interpreter, changes install path, or skips self-deletion. Tune by monitoring pythonw.exe spawning from any AppData subdirectory, not just specific paths [ea18085c162fef1b].
```heuristic
Monitor for: pythonw.exe spawning from AppData\Roaming\[suspicious path] + self-deletion + coordinated Desktop file rewrites to uniform new extension (e.g., .k404, .lkd) + ransom note drop (e.g., k404t.txt, read_me_restore.txt)
```
- **heuristic (reconstructed)**: High-speed multi-threaded ransomware pattern (INC Ransom, BlackWizardLock). Breaks if attacker uses single-threaded encryption or skips IOCP optimization. Baseline legitimate backup software and system processes that use IOCP before alerting; file-copy operations and backup jobs may trigger false positives [ea18085c162fef1b].
```heuristic
Alert on: Process binding user-document paths to Windows I/O Completion Ports (IOCP) + rapid sequential file writes with uniform extension change + README drop across multiple directories
```
- **heuristic (reconstructed)**: macOS ransomware persistence and encryption pattern (Heartbreaker). Breaks if attacker uses different persistence mechanism (e.g., cron, login item) or skips persistence. LaunchAgent installation by non-system processes is relatively rare; baseline legitimate LaunchAgent creators before deploying [ea18085c162fef1b].
```heuristic
macOS: Monitor for new LaunchAgent installation in ~/Library/LaunchAgents/ + file extension changes in ~/Downloads/ or ~/Documents/ + README.txt drop on Desktop within same process lineage
```
- **query (from VirusTotal)**: VirusTotal Intelligence query for all confirmed file-encrypting samples across all platforms. Use as corpus for detection validation and threat hunting [ea18085c162fef1b].
```query
entity:file tag:encrypts-files
```
- **query (from VirusTotal)**: Hunt for low-detection file encryptors with fewer than 10 AV detections. Prioritize for SOC triage, EDR validation, and novel TTP discovery [ea18085c162fef1b].
```query
entity:file tag:encrypts-files p:10-
```
- **query (from VirusTotal)**: Hunt for archive, script, and non-PE file encryptors. 20 of first 55 tagged files were non-PE formats. Static file-type filtering will miss these [ea18085c162fef1b].
```query
entity:file tag:encrypts-files NOT type:peexe
```

## Pitfalls
- To catch ransomware regardless of cipher choice, inspect on-disk file content destruction and coordinated extension renames rather than hooking crypto APIs. Format-aware verification catches AES, ChaCha20, intermittent encryption, and XOR without fixed entropy thresholds; API hooking misses statically-linked crypto in Rust, Go, C++, and .NET samples [ea18085c162fef1b].
- Behavioral tags like `encrypts-files` are high-precision confirmation signals, not exhaustive recall filters. Missing tags do not mean samples are benign: command-line arguments (LockBit 3.0 `-pass <key>`), sandbox evasion, offline C2 key servers, custom DLL exports beyond DllMain, and analysis timeouts all cause legitimate ransomware to skip encryption loops during sandbox execution [ea18085c162fef1b].
- When building Livehunt behavioral rules, query `vt.behaviour.traits` (immediate sandbox report matching) instead of `vt.metadata.tags` (requires downstream file-tag indexing delay). Never AND T1486 onto ENCRYPTS_FILES because it aggregates across every sandbox and adds no precision; VirusTotal's rollout reduced CAPE-only T1486 from 1,039/day (78.5% with 0 AV detections) to 0 benign hits by gating T1486 on verified encryption [ea18085c162fef1b].
- Low-detection thresholds combined with verified encryption behavior (e.g., `p:10- tag:encrypts-files`) catch novel packers, custom Go/Rust lockers, and targeted affiliate builds before broad signature coverage. Prioritize these for SOC triage and EDR validation corpora; they represent actively developed or low-distribution ransomware [ea18085c162fef1b].
- Benign software exclusions require explicit guards: self-extracting archives, installers, compilers, browser caches, and logs must be filtered based on whether they encrypt *user documents* versus generating routine temporary or application files. Dropping a README.txt or calling crypto APIs alone never confirms ransomware capability; VirusTotal's three-gate verification had zero benign false positives in 328K+ files by excluding installer/compiler file-churn patterns [ea18085c162fef1b].
- For endpoint protection and NAS/SAN rollback sensor testing, use `tag:encrypts-files NOT type:peexe` to find scripts, archives, and DLLs that static file-type filtering would miss. 20 of first 55 verified VirusTotal samples were non-PE formats (Python scripts, bash, PowerShell, macOS Mach-O, DLLs) [ea18085c162fef1b].
- Coordinated file operation correlation (reads, writes, moves, unlinks across user directories within tight time windows) is more resilient to evasion than single-file entropy checks. Hunt for original files disappearing and new files with uniform extension appearing in same directory tree; this pattern holds across all cipher choices and encryption speeds [ea18085c162fef1b].
- When triaging incident samples that cannot be uploaded publicly, use Private Scanning to run CAPE, Zenbox, and macOS Mirage checks in an isolated tenant with the same `encrypts-files` verification logic. Public VirusTotal submissions may violate data handling policies for ransomware notes containing victim identifiers [ea18085c162fef1b].

## Sources
- ea18085c162fef1b-hunter: https://blog.virustotal.com/2026/11/catching-ransomware-introducing.html
