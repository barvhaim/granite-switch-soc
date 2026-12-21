---
agent: vuln
version: 1
updated: '2026-12-15'
last_confirmed: '2026-12-15'
sources: 1
claims: 43
single_source_claims: 9
uncited_claims: 34
confidence: low
from_proposal: 20261204-082118.json
---

# Windows Recovery Environment (WinRE) OEM Script Persistence

## When it applies
- Investigating malware persistence that survives 'Reset this PC' or system reinstalls
- Analyzing pre-boot execution environments and recovery partition artifacts
- Auditing privilege escalation paths that bypass EDR and application allowlisting
- Reverse engineering RATs with anti-forensics or unkillable characteristics

## Root cause pattern
Malware writes payloads to `%TARGETOSDRIVE%\Recovery\OEM\` directory and modifies `ResetConfig.xml` to register custom OEM scripts. During Windows Recovery Environment (WinRE) operations like 'Reset this PC', the OEM scripts execute **before OS restore**, in a privileged pre-boot context where EDR/AV is not running. The persistence survives full system resets because WinRE preserves the OEM directory and executes registered scripts. [13f5a89a45441074-vuln]

## Investigation path
1. **Check OEM directory for suspicious executables**: Enumerate `%TARGETOSDRIVE%\Recovery\OEM\` (commonly `C:\Recovery\OEM\`) for unexpected files. Legitimate OEM scripts are typically batch files or PowerShell scripts signed by the OEM; unsigned executables with random names are high-suspicion. [13f5a89a45441074-vuln]
2. **Inspect ResetConfig.xml for registered OEM tasks**: Parse `%TARGETOSDRIVE%\Recovery\OEM\ResetConfig.xml` for `<Run>` elements pointing to executables. Cross-reference against known legitimate OEM scripts from the system manufacturer. [13f5a89a45441074-vuln]
3. **Trace malware file write operations**: If analyzing malware that writes to `\Recovery\OEM\`, check:
   - Filename generation (random names, hardcoded, derived from system ID)
   - File attributes (hidden, system, read-only to evade casual inspection)
   - Associated batch script or launcher (OEM scripts are often batch files that call the main payload)
4. **Check privilege escalation paths**: WinRE OEM scripts run with SYSTEM privileges in pre-boot environment. Verify whether malware requires admin/SYSTEM to write to `\Recovery\OEM\` or exploits a privilege escalation to reach it. [13f5a89a45441074-vuln]
5. **Test persistence across system reset**: In a VM, install suspected malware, trigger 'Reset this PC' (keep files or remove all), and check if malware re-appears post-reset. WinRE persistence will survive while most other persistence mechanisms are removed. [13f5a89a45441074-vuln]
6. **Enumerate other WinRE-related persistence**: Beyond OEM scripts, check:
   - `\Recovery\WindowsRE\Winre.wim` modifications (WinRE image tampering)
   - Custom recovery tools registered via `reagentc.exe`
   - Boot configuration changes (`bcdedit.exe` logs)

## Variant hypotheses
- **Other pre-boot persistence mechanisms**: UEFI bootkit implants, bootkits in MBR/VBR, Windows Boot Manager hooks, Secure Boot policy modifications
- **Recovery partition tampering**: Direct modification of WinRE image (`Winre.wim`) to include malicious tools or replace legitimate recovery binaries
- **OEM customization abuse**: Legitimate OEM customization frameworks (Dell SupportAssist, HP Support Assistant recovery tools) may have privileged execution paths in WinRE that malware can hijack

## Real-world example: Overlord RAT (UAT-12643)
Overlord RAT writes random-named payload (20 characters) to `%TARGETOSDRIVE%\Recovery\OEM\`, creates batch script launcher, modifies `ResetConfig.xml` to register the script. Executes in WinRE before OS restore during 'Reset this PC' operation, surviving full system resets. [13f5a89a45441074-vuln]

## Detection ideas
- **File creation monitoring**: Alert on writes to `%TARGETOSDRIVE%\Recovery\OEM\` by non-OEM processes (not signed by system manufacturer, not part of OS installation)
- **ResetConfig.xml modification**: Monitor for changes to `ResetConfig.xml`; baseline legitimate OEM tasks during system deployment and alert on new entries
- **WinRE boot event correlation**: Log WinRE boot events (Event ID 1001 in System log) and correlate with subsequent unexpected process execution post-reset
- **Privilege escalation detection**: Track SeDebugPrivilege or SeBackupPrivilege acquisition followed by writes to `\Recovery\OEM\` - indicates privilege escalation to reach protected directory

## Pitfalls
- **EDR/AV blind spot**: WinRE runs in a minimal Windows environment before the main OS boots. Standard EDR agents are not loaded, making this a blind spot in most security stacks. [13f5a89a45441074-vuln]
- **Secure Boot may not prevent**: Secure Boot validates bootloader and kernel signatures but doesn't prevent execution of unsigned scripts/executables launched from signed OEM tools in WinRE.
- **Legitimate OEM scripts exist**: Not all files in `\Recovery\OEM\` are malicious. OEMs use this directory for factory reset customization, driver injection, and bloatware reinstallation. Baseline expected files during initial system imaging.
- **User-initiated reset required**: This persistence only triggers during 'Reset this PC' operations. It doesn't execute on normal boot, so malware typically combines it with other persistence (registry Run keys, services) for immediate execution.

## Exploitation chains
WinRE persistence is typically the final stage in a multi-stage persistence strategy:
1. **Initial infection**: Exploit, phishing, or software bundling
2. **Standard persistence**: Registry Run keys, scheduled tasks, services for immediate execution
3. **Anti-removal persistence**: WinRE OEM scripts to survive system reset
4. **Process protection**: ProcessBreakOnTermination (see below) to prevent manual removal [13f5a89a45441074-vuln]

## Related: ProcessBreakOnTermination anti-removal
Overlord RAT combines WinRE persistence with ProcessBreakOnTermination:
- Acquires `SeDebugPrivilege`
- Calls `NtSetInformationProcess(ProcessBreakOnTermination, 1)`
- Kernel treats process as critical system component
- Termination attempts trigger BSoD with CRITICAL_PROCESS_DIED stop code

This makes the RAT unkillable without system crash, forcing users to trigger 'Reset this PC', which then re-infects via WinRE persistence. [13f5a89a45441074-vuln]

## Takeaways
- To validate suspected WinRE persistence in binaries, look for `ResetConfig.xml` modification alongside writes to `%TARGETOSDRIVE%\Recovery\OEM\` with random filenames; the XML modification is what makes it execute during 'Reset this PC' operations, not just presence in the OEM folder [13f5a89a45441074-vuln]
- WinRE persistence executes in a privileged pre-boot context where EDR/AV is not running, bypassing most endpoint security stacks; prioritize detection at the file creation stage (writes to `\Recovery\OEM\`) rather than relying on execution-time detection [13f5a89a45441074-vuln]
- When investigating malware with anti-removal features, check for combination of WinRE persistence (survives reset) + ProcessBreakOnTermination (prevents termination without BSoD) - this creates a 'catch-22' where manual removal triggers crash, and automated reset re-infects [13f5a89a45441074-vuln]
- Baseline legitimate OEM scripts in `\Recovery\OEM\` during system deployment; most organizations don't track this directory, making it difficult to distinguish malicious entries from OEM bloatware post-incident

## Open questions
- Does WinRE OEM persistence survive Secure Boot and BitLocker-enabled systems?
- Can WinRE image (`Winre.wim`) modifications be detected by integrity monitoring tools?
- What percentage of malware families use WinRE persistence vs. other pre-boot persistence mechanisms?
- Are there legitimate security products that use `\Recovery\OEM\` for recovery/remediation tools?

## Sources
- 13f5a89a45441074-vuln: https://blog.talosintelligence.com/uat-12643-suspected-north-korea-aligned-actor-blends-blockchain-resilience-with-targeted-infostealing/ (UAT-12643 Overlord RAT WinRE OEM persistence, ResetConfig.xml modification, survives 'Reset this PC')