---
agent: threat
version: 1
updated: '2026-12-15'
last_confirmed: '2026-12-15'
sources: 1
claims: 52
single_source_claims: 29
uncited_claims: 23
confidence: low
from_proposal: 20261202-232336.json
---

# VirtualBox and Windows .NET Framework process hardening bypasses via FlatImageLayout fallback

## When it applies
- Security boundary bypass investigations involving VirtualBox protected processes, Windows Defender Application Control (WDAC), Windows 11 S Mode, or Protected Process Light (PPL).
- Incidents where arbitrary code execution occurred despite process hardening, UMCI policies, or protected process enforcement.
- Vulnerability research into .NET Framework loading behavior, NtCreateSection hooks, or PE image validation logic.
- COM hijacking attacks that bypass image validation through managed code loaders.

## Triage signals
- .NET assembly DLL files with IMAGE_FILE_EXECUTABLE_IMAGE flag cleared in PE COFF header Characteristics field (unusual PE modification that remains loadable by .NET but triggers NtCreateSection failures). [b52ab9745287bc27]
- COM object registrations in HKCU hive (HKEY_CURRENT_USER\Software\Classes\CLSID) that reference .NET assembly DLLs in non-standard locations, especially when targeting processes that load COM during startup (VirtualBox VM startup, WerSecureFault.exe crash reporting). [b52ab9745287bc27]
- RegAsm.exe execution with /unregister flag pointing to DLLs outside standard .NET Framework directories on systems with WDAC/UMCI policies enabled. [b52ab9745287bc27]
- AnyCPU .NET assemblies (32-bit PE headers on 64-bit hosts) loaded into processes with custom NtCreateSection hooks or PE validation logic. [b52ab9745287bc27]
- Process creation chains: VirtualBox.exe → COM load → managed code execution from unexpected paths; WerSecureFault.exe → COM load → managed code from HKCU registration. [b52ab9745287bc27]

## Investigation path
1. **When you discover arbitrary code execution in a hardened process (VirtualBox, PPL, WDAC-protected), immediately check for .NET Framework involvement.** Pull process creation telemetry, DLL load events, and CLR ETW traces. Look for PEImageLayout events showing FlatImageLayout code path execution when MappedImageLayout fails. The .NET Framework v4 CLR falls back to data-only section mappings (FlatImageLayout) when CreateFileMapping returns ERROR_BAD_EXE_FORMAT, completely bypassing image validation hooks that only check SEC_IMAGE mappings. [b52ab9745287bc27]

2. **Reverse engineer the hardening mechanism to identify what it validates.** For VirtualBox, the supR3HardenedMonitor_NtCreateSection hook only validates executable sections (SEC_IMAGE flag, SECTION_MAP_EXECUTE flag, executable protection bits). Data-only mappings created with PAGE_READONLY or PAGE_WRITECOPY pass unchecked. For other custom hardening, map which NtCreateSection or CreateFileMapping parameters trigger validation. Document what the hook *doesn't* validate—that's your attack surface. [b52ab9745287bc27]

3. **Analyze PEImageLayout::Map fallback behavior in CLR.DLL v4.** The MappedImageLayout constructor (which uses SEC_IMAGE) catches exceptions and falls back to FlatImageLayout on ERROR_BAD_EXE_FORMAT. FlatImageLayout creates a data-only file mapping and manually parses PE sections into memory. This fallback is by design to handle assemblies that cannot be mapped as images (e.g., architecture mismatches). Trace supR3HardenedScreenImage return paths via supR3HardenedScreenImageCalcStatus to see which error codes map to STATUS_INVALID_IMAGE_FORMAT / ERROR_BAD_EXE_FORMAT. [b52ab9745287bc27]

4. **Test the specific trigger conditions that induce FlatImageLayout fallback:**
   - **AnyCPU .NET assemblies on 64-bit hosts:** These are 32-bit PE files with executable sections. VirtualBox's rtldrPEOpen parser returns VERR_LDR_ARCH_MISMATCH (architecture mismatch) which maps to STATUS_INVALID_IMAGE_FORMAT, causing CreateFileMapping to fail and triggering FlatImageLayout. This requires zero file modification.
   - **IMAGE_FILE_EXECUTABLE_IMAGE flag cleared:** Modify the PE COFF header Characteristics field to clear this single bit (offset 0x96 in PE header). This causes NtCreateSection to fail with STATUS_INVALID_IMAGE_FORMAT while .NET still accepts the assembly as valid, triggering FlatImageLayout. This works on unmodified Windows (no VirtualBox needed).
   [b52ab9745287bc27]

5. **For COM hijacking delivery, enumerate COM objects loaded during target process startup.** For VirtualBox, COM is loaded during VM initialization. For PPL processes, check WerSecureFault.exe crash reporting. Register a malicious .NET assembly DLL via HKCU\Software\Classes\CLSID (current user hive, no admin required) pointing to your AnyCPU or modified assembly. The process will load the assembly via COM, triggering FlatImageLayout, bypassing all image validation. [b52ab9745287bc27]

6. **For WDAC/UMCI bypass (CVE-2026-108398), identify the specific WLDP check flaw.** The MappedImageLayout constructor checks WLDP policy before creating SEC_IMAGE mappings. The check used `!WLDP_LOCKDOWN_IS_CONFIG_CI()` which incorrectly matched the exact flags returned by Windows 11 S Mode (UMCI enabled, Dynamic Code Security disabled). This allowed FlatImageLayout fallback to proceed even when UMCI should have blocked it. Grep for WLDP_LOCKDOWN_IS_CONFIG_CI usage in code that validates policy; correct checks should use WLDP_LOCKDOWN_IS_ENFORCE(policy). [b52ab9745287bc27]

7. **For Windows 11 S Mode / UMCI bypass, test with RegAsm.exe as the execution proxy.** RegAsm.exe is a legitimate .NET Assembly Registration Tool signed by Microsoft. Execute `RegAsm.exe /unregister <path_to_modified_assembly>` where the assembly has IMAGE_FILE_EXECUTABLE_IMAGE cleared. RegAsm loads the assembly, triggering FlatImageLayout, and executes arbitrary code despite UMCI restrictions. This is a signed-binary proxy execution technique (LOLBAS). [b52ab9745287bc27]

8. **For Protected Process Light (PPL) compromise, hijack COM objects loaded by PPL-enabled processes.** WerSecureFault.exe runs at PPL-TCB (Trusted Computing Base) level and loads COM during crash reporting. Register a modified .NET assembly via HKCU COM hijacking. When WerSecureFault launches, it loads the assembly via FlatImageLayout, achieving arbitrary code execution at PPL-TCB without admin privileges. Note: Protected Process (PP, not PPL) blocks this because .NET runtime lacks page hashes in its authenticode signature; PP requires page hashes, PPL does not. [b52ab9745287bc27]

9. **Hunt for file system artifacts of PE header modification.** Search for .NET assembly DLLs where the IMAGE_FILE_EXECUTABLE_IMAGE flag is cleared but the file still loads successfully in .NET processes. Use dumpbin or PE parsing tools to extract COFF header Characteristics field (offset 0x96) and check if bit 0x0002 (IMAGE_FILE_EXECUTABLE_IMAGE) is unset. Cross-reference with process telemetry showing those DLLs loaded. [b52ab9745287bc27]

10. **Check HKCU COM registrations for suspicious .NET assembly references.** Query HKEY_CURRENT_USER\Software\Classes\CLSID for InprocServer32 entries pointing to .NET DLLs outside standard Framework directories (not C:\Windows\Microsoft.NET\). Correlate registration timestamps with process startup times for VirtualBox, WerSecureFault, or other COM-loading processes. [b52ab9745287bc27]

11. **For retrospective hunting, enable CLR ETW tracing to detect FlatImageLayout usage.** Look for PEImageLayout::Map events where MappedImageLayout construction fails and FlatImageLayout succeeds. This indicates the bypass occurred at runtime. Correlate with file paths, process names, and COM activity. [b52ab9745287bc27]

## Detection ideas
- Alert on .NET assembly DLL files with IMAGE_FILE_EXECUTABLE_IMAGE flag cleared in COFF header Characteristics field. This is a rare PE modification that remains loadable by .NET but triggers FlatImageLayout fallback. Scan file system and quarantine for analysis. [b52ab9745287bc27]
- Flag COM object registrations in HKCU hive (HKEY_CURRENT_USER\Software\Classes\CLSID) that reference .NET assembly DLLs in non-standard locations (not under C:\Windows\Microsoft.NET\), especially InprocServer32 entries pointing to user-writable directories (AppData, Temp, Public). [b52ab9745287bc27]
- Detect RegAsm.exe execution with /unregister flag where the target DLL path is outside standard .NET Framework directories, especially on systems with WDAC/UMCI policies enabled. [b52ab9745287bc27]
- Monitor for FlatImageLayout code path execution in CLR.DLL when loading assemblies from files (requires CLR ETW tracing or hooking). Alert when MappedImageLayout fails with STATUS_INVALID_IMAGE_FORMAT and FlatImageLayout succeeds, especially for assemblies loaded by hardened processes (VirtualBox, PPL processes) or from HKCU COM registrations. [b52ab9745287bc27]
- Flag AnyCPU .NET assemblies loaded into 64-bit processes with custom NtCreateSection hooks or PE validation logic (e.g., VirtualBox VirtualBoxVM.exe, security software). These naturally trigger architecture mismatches that induce STATUS_INVALID_IMAGE_FORMAT. [b52ab9745287bc27]
- Detect WerSecureFault.exe loading .NET assemblies from paths registered in HKCU COM, especially when WerSecureFault is running at PPL-TCB level (check process protection level). [b52ab9745287bc27]

## Response checks
- Immediately revoke or remediate COM registrations in HKCU that reference .NET assemblies in non-standard locations. Query all user accounts on affected systems for suspicious CLSID registrations.
- Quarantine and analyze any .NET assembly DLLs with IMAGE_FILE_EXECUTABLE_IMAGE flag cleared. These files may be weaponized for privilege escalation or security boundary bypass.
- On systems with WDAC/UMCI policies, audit for execution of RegAsm.exe or other .NET tools with assemblies outside standard Framework directories. Check for policy bypass attempts.
- For VirtualBox installations, apply vendor patches for CVE-2026-87268. Update to versions that validate data-only mappings or restrict .NET Framework loading paths.
- For Windows environments, apply Microsoft patches for CVE-2026-108398 (WDAC/WLDP bypass). Ensure Dynamic Code Security and UMCI policies are correctly enforced post-patch.
- Review and harden COM registration permissions. Consider Group Policy to restrict HKCU COM registrations or enforce AllowList of approved COM server paths.
- For PPL-protected processes, audit which COM objects are loaded during startup. Minimize COM attack surface by disabling unnecessary COM interfaces or enforcing stricter validation.
- Deploy AppLocker or Windows Defender Application Control policies to block .NET assembly execution from user-writable directories (AppData, Temp, Public).
- Enable CLR ETW tracing on critical systems to detect FlatImageLayout usage in real-time. Alert on anomalies.

## Pitfalls
- The IMAGE_FILE_EXECUTABLE_IMAGE flag modification is a single-bit change that bypasses Windows image loading while preserving .NET assembly validity. Standard AV file reputation checks will not detect this because the assembly hash changes minimally and may still appear benign. Use PE parsing tools to validate COFF header flags, not just hash reputation. [b52ab9745287bc27]
- AnyCPU .NET assemblies naturally create architecture mismatches (32-bit PE on 64-bit host) that trigger VERR_LDR_ARCH_MISMATCH-style errors in custom PE parsers. This is a "free" way to induce STATUS_INVALID_IMAGE_FORMAT without file modification. If your environment uses custom PE validation (security software, sandboxes, custom loaders), test with AnyCPU assemblies to see if the same bypass applies. [b52ab9745287bc27]
- FlatImageLayout fallback is by design in .NET Framework v4 to handle assemblies that cannot be mapped as images. This is not a "bug" in .NET itself; it's the interaction between .NET's fallback logic and incomplete validation in custom security hooks (VirtualBox, WDAC WLDP checks). Do not expect Microsoft to remove FlatImageLayout; instead, hardening mechanisms must validate both image and data-only mappings. [b52ab9745287bc27]
- WLDP policy checks using equality comparisons (==) or simple negations (!=) against specific flag combinations are fragile. The CVE-2026-108398 flaw used `!WLDP_LOCKDOWN_IS_CONFIG_CI()` which failed for S Mode. Always verify WLDP check logic against all WDAC configurations: UMCI-only, Dynamic Code Security-only, S Mode, and enterprise custom policies. [b52ab9745287bc27]
- Protected Process (PP) vs Protected Process Light (PPL) have different requirements for .NET runtime loading. .NET Framework lacks page hashes in its authenticode signature, so PP blocks .NET loading but PPL allows it. PPL is the realistic target for .NET-based privilege escalation; do not conflate the two protection levels. [b52ab9745287bc27]
- COM hijacking via HKCU registry requires no admin privileges and triggers before image validation. Even if you harden NtCreateSection or CreateFileMapping, the COM load path may still invoke .NET runtime with FlatImageLayout before your hooks are active. Audit COM registration attack surface separately from file execution policies. [b52ab9745287bc27]
- The researcher initially held back reporting the WDAC bypass assuming Dynamic Code Security was an intentional mitigation. When evaluating security boundary bypasses, engage product teams directly if boundary behavior seems ambiguous. Delayed reporting can leave vulnerabilities unpatched. The issue was disclosed at 44Con 2026, then reported as zero-day CVE-2026-108398 after learning the WLDP check was a bug, and patched October 2026. [b52ab9745287bc27]
- This technique works with .NET Framework v4; it is unclear if .NET 5+ (Core/modern runtimes) are affected. .NET Core has different PE loading logic (AssemblyLoadContext, different fallback behavior). Test separately for modern .NET environments. [b52ab9745287bc27]

## Open questions
- Does this technique work with .NET 5+ (Core/modern) runtimes, or only .NET Framework v4?
- What is the actual prevalence of Dynamic Code Security policy deployment in enterprise WDAC configurations?
- Can the three additional VirtualBox bypasses mentioned (found in 2026 research) be used in combination with this technique?
- Are there other Windows system binaries beyond RegAsm.exe and WerSecureFault.exe that can be abused for similar COM hijacking attacks?
- What is the full scope of Protected Process vs Protected Process Light differences regarding .NET runtime loading and page hash requirements?
- Can the VERR_LDR_ARCH_MISMATCH condition be reliably triggered on ARM64 systems with different PE architecture combinations?
- Were the 2017 and 2020 VirtualBox bypasses still present in 2026, or had VirtualBox actually fixed those earlier issues?

## Sources
- b52ab9745287bc27-threat: https://projectzero.google/2026/11/virtualbox-process-hardening.html
