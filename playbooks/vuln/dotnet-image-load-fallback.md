---
agent: vuln
version: 1
updated: '2026-12-15'
last_confirmed: '2026-12-15'
sources: 2
claims: 66
single_source_claims: 36
uncited_claims: 30
confidence: low
from_proposal: 20261204-084043.json
---

# .NET Framework Image Load Fallback and Process Hardening Bypass

## When it applies
- Auditing process hardening mechanisms (VirtualBox, sandboxes, code integrity enforcement)
- Reviewing Windows code integrity features: WDAC, User Mode Code Integrity (UMCI), Protected Process Light (PPL)
- Investigating .NET assembly loading behavior in security-sensitive contexts
- Hunting for trust boundary bypasses where error codes trigger unexpected fallback behavior

## Root cause in one sentence
.NET Framework v4 falls back to loading assemblies as data-only sections (FlatImageLayout) when image section creation fails with ERROR_BAD_EXE_FORMAT/STATUS_INVALID_IMAGE_FORMAT, bypassing signature verification that only applies to image sections (MappedImageLayout). [b52ab9745287bc27-vuln]

## How it was found
Revisiting 2017 VirtualBox research on process hardening bypass via .NET assembly loading. Analysis of CLR.DLL v4 implementation revealed PEImageLayout::Map fallback mechanism. Testing with AnyCPU assemblies (32-bit PE with executable sections on 64-bit host) triggered VirtualBox's NtCreateSection hook to return STATUS_INVALID_IMAGE_FORMAT, satisfying the fallback condition. [b52ab9745287bc27-vuln]

## Trust boundaries
- **Image signature verification → data-only sections**: Image section loads (SEC_IMAGE via CreateFileMapping) enforce signature checks; data-only sections do not. The fallback crosses this boundary.
- **.NET runtime architecture validation → assembly validity**: VirtualBox hook returns STATUS_INVALID_IMAGE_FORMAT for architecture-mismatched PE files, but .NET runtime ignores this and loads the assembly anyway in fallback mode.
- **WDAC/UMCI enforcement → .NET loading**: Windows code integrity should block untrusted code, but incorrect WLDP check allows fallback path to bypass enforcement.
- **Process hardening hooks → legitimate runtime behavior**: Security hooks that return specific error codes to signal "try something else" can be weaponized when legitimate components interpret those codes as fallback triggers. [b52ab9745287bc27-vuln]

## Investigation path

### .NET Framework fallback mechanism
1. **Trace .NET assembly loading in CLR.DLL.** Find PEImageLayout::Map and identify the two code paths: MappedImageLayout (image section with SEC_IMAGE) and FlatImageLayout (data-only section). Check what conditions trigger the fallback from Mapped to Flat. [b52ab9745287bc27-vuln]
2. **Identify fallback trigger conditions.** Grep for CreateFileMapping calls followed by error checks for ERROR_BAD_EXE_FORMAT. Trace backward to see what scenarios return this error. In .NET Framework v4, the fallback is triggered when CreateFileMapping with SEC_IMAGE fails. [b52ab9745287bc27-vuln]
3. **Verify signature enforcement gaps.** Check whether FlatImageLayout path includes image signature validation. The .NET implementation skips signature checks for data-only sections because they're not marked as executable images by the OS. [b52ab9745287bc27-vuln]
4. **Test with architecture-mismatched assemblies.** Compile .NET assemblies as AnyCPU (default setting). Examine PE headers with dumpbin: they will have Machine set to x86 (0x14C) and non-zero SizeOfCode, triggering architecture mismatch on 64-bit systems while remaining valid .NET assemblies. [b52ab9745287bc27-vuln]

### Process hardening hook behavior
5. **Audit security hooks that return STATUS_INVALID_IMAGE_FORMAT.** For VirtualBox, trace supR3HardenedMonitor_NtCreateSection → supR3HardenedScreenImage → supR3HardenedScreenImageCalcStatus. Check when VERR_LDR_ARCH_MISMATCH is set and how the hook translates this to STATUS_INVALID_IMAGE_FORMAT. [b52ab9745287bc27-vuln]
6. **Identify hook bypass via AnyCPU assemblies.** VirtualBox's hook validates PE architecture and returns STATUS_INVALID_IMAGE_FORMAT for mismatched executables. AnyCPU assemblies naturally create this condition (32-bit PE on 64-bit host), satisfying .NET's fallback trigger without actual file corruption. [b52ab9745287bc27-vuln]
7. **Test COM hijacking as delivery vector.** Register malicious .NET COM objects in HKCU\Software\Classes\CLSID (user-writable). Force VirtualBox hardened processes to load COM objects during VM startup, triggering .NET runtime load, which then loads untrusted assembly via FlatImageLayout path. [b52ab9745287bc27-vuln]

### Windows code integrity bypass (WDAC/PPL)
8. **Induce STATUS_INVALID_IMAGE_FORMAT without user-mode hooks.** Manually modify PE headers: clear the IMAGE_FILE_EXECUTABLE_IMAGE bit (bit 1, value 0x0002) in COFF File Header Characteristics field. This causes NtCreateSection to fail with STATUS_INVALID_IMAGE_FORMAT, but .NET runtime ignores the flag and loads the assembly. [b52ab9745287bc27-vuln]
9. **Test against UMCI/Windows 11 S Mode.** Use RegAsm.exe (legitimate .NET utility) with modified assembly on Windows 11 S Mode (UMCI enabled). Check whether assembly loads despite integrity enforcement. [b52ab9745287bc27-vuln]
10. **Analyze WLDP check logic.** In MappedImageLayout constructor, find the WldpGetLockdownPolicy call and check the conditional logic. The incorrect pattern is `!WLDP_LOCKDOWN_IS_CONFIG_CI(policy)` (checks if NOT config-based CI) instead of `WLDP_LOCKDOWN_IS_ENFORCE(policy)` (checks if enforcement is active). This fails to detect UMCI-only configuration. [b52ab9745287bc27-vuln]
11. **Test PPL bypass.** Hijack COM objects loaded by protected processes like WerSecureFault.exe. Use modified .NET DLL with cleared IMAGE_FILE_EXECUTABLE_IMAGE bit. Confirm that the assembly loads at PPL/TCB level because .NET doesn't check for protected process status and WLDP logic is still incorrect. [b52ab9745287bc27-vuln]

### Variant hunting and confirmation
12. **Enumerate other .NET loading paths.** Check whether fallback exists in: .NET Core/5+, managed C++/CLI assemblies, COM interop loading, PowerShell assembly loading, ASP.NET assembly probing. Test if each path has the same MappedImageLayout → FlatImageLayout fallback. [b52ab9745287bc27-vuln]
13. **Audit other WLDP check sites.** Grep .NET Framework source for WldpGetLockdownPolicy calls. Check if other code paths use the incorrect `!WLDP_LOCKDOWN_IS_CONFIG_CI` pattern instead of `WLDP_LOCKDOWN_IS_ENFORCE`. [b52ab9745287bc27-vuln]
14. **Check for similar fallback patterns in other runtimes.** Test whether other managed runtimes (JVM, Python C extensions, Ruby C extensions) have similar "try image load, fall back to data load" patterns that might bypass signature enforcement. [b52ab9745287bc27-vuln]

## Variant hypotheses
- **Other process hardening implementations**: Any security hook that returns STATUS_INVALID_IMAGE_FORMAT under attacker-controllable conditions may trigger the .NET fallback. Check EDR/antivirus hooks, kernel driver image validation, and hypervisor introspection. [b52ab9745287bc27-vuln]
- **Other error codes triggering fallback**: Beyond ERROR_BAD_EXE_FORMAT, check if other CreateFileMapping error codes (ERROR_INVALID_IMAGE_HASH, STATUS_IMAGE_CERT_REVOKED) trigger similar fallback behavior. [b52ab9745287bc27-vuln]
- **Other PE header modifications**: Beyond clearing IMAGE_FILE_EXECUTABLE_IMAGE, test other COFF Characteristics and Optional Header flags (DLL flag, subsystem type, resource-only flag) to see which bypass image section creation without breaking .NET loading. [b52ab9745287bc27-vuln]
- **WLDP check errors in other Microsoft components**: Search Windows SDK for WldpGetLockdownPolicy usage in other trust boundaries (AppLocker, SmartScreen, Windows Store). Check if any use the incorrect `!WLDP_LOCKDOWN_IS_CONFIG_CI` pattern. [b52ab9745287bc27-vuln]

## Exploitation

### VirtualBox process hardening bypass
1. Create AnyCPU .NET assembly with malicious COM registration
2. Register COM object in HKCU\Software\Classes\CLSID
3. Start VirtualBox VM → triggers COM load
4. VirtualBox's supR3HardenedScreenImage sees architecture mismatch (32-bit PE on 64-bit host) → returns STATUS_INVALID_IMAGE_FORMAT
5. .NET runtime receives error → falls back to FlatImageLayout (data-only section)
6. Malicious assembly loads without signature verification in hardened process [b52ab9745287bc27-vuln]

### Windows UMCI/PPL bypass (Windows 11 S Mode)
1. Compile .NET assembly with malicious code
2. Clear IMAGE_FILE_EXECUTABLE_IMAGE bit in PE header (offset 0x16 in COFF header, clear bit 1)
3. On Windows 11 S Mode (UMCI enabled), use RegAsm.exe: `RegAsm.exe /unregister malicious.dll`
4. NtCreateSection fails with STATUS_INVALID_IMAGE_FORMAT due to cleared flag
5. .NET runtime falls back to FlatImageLayout
6. WLDP check in MappedImageLayout constructor uses wrong logic: `!WLDP_LOCKDOWN_IS_CONFIG_CI(policy)` evaluates true (because UMCI is config-based, not full CI), fails to block
7. Assembly loads despite UMCI enforcement [b52ab9745287bc27-vuln]

### PPL elevation
1. Identify COM object loaded by protected process (e.g., WerSecureFault.exe)
2. Place modified .NET DLL with cleared IMAGE_FILE_EXECUTABLE_IMAGE bit in hijack location
3. Trigger protected process to load COM object
4. .NET runtime in protected process hits fallback path
5. Achieves arbitrary code execution at PPL/TCB level [b52ab9745287bc27-vuln]

## Detection ideas
- **Monitor IMAGE_FILE_EXECUTABLE_IMAGE flag clearing**: Track PE files where this bit is cleared but file is otherwise valid. Alert on .NET assemblies with this modification.
- **Detect FlatImageLayout code path execution**: Instrument CLR.DLL to log when PEImageLayout::Map takes the FlatImageLayout path. Correlate with process context (hardened/protected processes).
- **Hunt for AnyCPU assemblies in COM registrations**: Query HKCU\Software\Classes\CLSID for entries pointing to .NET DLLs outside standard Framework paths. Check if assemblies are AnyCPU (32-bit PE headers on 64-bit systems).
- **Audit RegAsm usage on locked-down systems**: Monitor RegAsm.exe invocations with /unregister or /codebase flags pointing to non-Framework paths on systems with WDAC/UMCI enabled.
- **Alert on CreateFileMapping failures followed by successful loads**: Track SEC_IMAGE CreateFileMapping calls that fail with ERROR_BAD_EXE_FORMAT but where the same file loads successfully via data-only section. [b52ab9745287bc27-vuln]

## Pitfalls
- **Don't assume error codes signal actual failures.** Hooks that return STATUS_INVALID_IMAGE_FORMAT to mean "try something else" can be weaponized when legitimate components interpret those codes as fallback triggers. [b52ab9745287bc27-vuln]
- **Signature enforcement must cover ALL load paths.** Validating image sections but not data sections creates a bypass when fallback mechanisms exist. [b52ab9745287bc27-vuln]
- **WLDP check logic is subtle.** The pattern `!WLDP_LOCKDOWN_IS_CONFIG_CI(policy)` checks if lockdown is NOT config-based (wrong), not whether enforcement is active. Always use `WLDP_LOCKDOWN_IS_ENFORCE(policy)` to check for active enforcement. [b52ab9745287bc27-vuln]
- **AnyCPU is a default compiler setting.** Legitimate assemblies compiled with default settings naturally trigger architecture mismatch on 64-bit systems, making this technique blend with normal behavior. [b52ab9745287bc27-vuln]
- **COM object registration in HKCU is user-writable.** VirtualBox added an undocumented COM global option to disable HKCU lookups after this disclosure. Check if other hardened applications allow user-writable COM registrations. [b52ab9725287bc27-vuln]

## Takeaways
- To find trust-boundary bypasses in process hardening: trace all code paths that can return STATUS_INVALID_IMAGE_FORMAT or ERROR_BAD_EXE_FORMAT from hooks or checks—these may trigger unexpected fallback behaviors in legitimate components that interpret specific error codes as "try alternative load method". [b52ab9745287bc27-vuln]
- When auditing image verification hooks: verify that ALL loading paths are covered, including data-only section mappings and fallback code paths. The .NET MappedImageLayout → FlatImageLayout fallback is a template for similar bugs: any fallback from verified-load to unverified-load is a trust boundary violation. [b52ab9745287bc27-vuln]
- To find variants of WLDP check errors: grep for WldpGetLockdownPolicy calls in Windows SDK components and verify the policy flag comparisons match intended semantics. The pattern `!WLDP_LOCKDOWN_IS_CONFIG_CI(policy)` is wrong (checks if NOT config-based); correct check is `WLDP_LOCKDOWN_IS_ENFORCE(policy)` (checks if enforcement is active). [b52ab9745287bc27-vuln]
- Single-bit modifications to PE headers can bypass integrity checks while maintaining functional validity. When fuzzing or manually testing process hardening: focus on COFF Characteristics and Optional Header flags that validation code checks but parsers/loaders may ignore. Test: clear IMAGE_FILE_EXECUTABLE_IMAGE, flip DLL flag, change subsystem, modify resource flags. [b52ab9745287bc27-vuln]
- AnyCPU .NET assemblies naturally create architecture mismatches on 64-bit systems (32-bit PE with executable sections). To find similar bugs: look for architecture validation in image loaders that can be weaponized with legitimate compiler output. Check Java class files with native code, Python wheels with platform tags, Rust cross-compilation artifacts. [b52ab9745287bc27-vuln]
- Process hardening that returns specific error codes to signal "try something else" is dangerous. When reviewing image verification: ensure failure modes either fully block execution or are indistinguishable from random I/O errors (access denied, file not found). Never return semantically meaningful error codes that might trigger alternative load paths. [b52ab9745287bc27-vuln]
- COM hijacking remains viable for reaching .NET in hardened processes when HKCU lookups are permitted. VirtualBox added an undocumented COM global option to disable HKCU; check if similar bypass-prevention options exist for other runtimes (search for environment variables, registry keys, config files that disable user-controlled class registration). [b52ab9745287bc27-vuln]

## Open questions
- Does this technique work against modern .NET runtimes (v5+), or only .NET Framework v4? Check if .NET Core/5+ has the same PEImageLayout::Map fallback or if it was removed during the rewrite.
- Are there other legitimate Windows utilities besides RegAsm that accept assembly paths and could be abused on locked-down systems? Check: gacutil.exe, MSBuild.exe, InstallUtil.exe, PowerShell Add-Type.
- Can the single-bit PE modification be detected through file integrity monitoring or anomaly detection? What is the prevalence of legitimate files with IMAGE_FILE_EXECUTABLE_IMAGE cleared?
- What other trust-boundary hooks might return STATUS_INVALID_IMAGE_FORMAT under attacker-controllable conditions? Check EDR/AV products, hypervisor introspection, kernel driver signing enforcement.
- Does the October 2026 fix fully address PPL bypass, or only the WDAC/UMCI case? Request patch diff to see if fix is in .NET Framework, Windows kernel, or both. [b52ab9745287bc27-vuln]

## Sources
- b52ab9745287bc27-vuln: https://projectzero.google/2026/11/virtualbox-process-hardening.html (Project Zero: VirtualBox process hardening bypass via .NET Framework FlatImageLayout fallback, Windows WDAC/PPL bypass via IMAGE_FILE_EXECUTABLE_IMAGE bit clearing)
