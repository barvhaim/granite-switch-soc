---
agent: vuln
version: 1
updated: '2026-12-15'
last_confirmed: '2026-12-15'
sources: 1
claims: 33
single_source_claims: 26
uncited_claims: 7
confidence: low
from_proposal: 20261129-074930.json
---

# .NET Unmanaged Entry Points and Native Image Cache Hijacking

## When it applies
- Auditing .NET malware with seemingly inert entry points that don't match observed behavior
- Investigating DLL side-loading or component hijacking on systems running .NET applications
- Analyzing modular malware that uses .NET for payload delivery but exhibits pre-CLR execution
- Reviewing managed services (Exchange, IIS, SQL Server) for unexpected .NET assembly behavior

## Root cause pattern
.NET assemblies can specify native code entry points that execute **before** the Common Language Runtime (CLR) starts, using the VTable Fixups feature. This allows a .NET DLL to masquerade as having a benign managed entry point while executing arbitrary native code when loaded. The technique is rarely used in legitimate software, making it a strong indicator of malicious intent. [fd8e71e9ac5398de-vuln]

Two primary abuse patterns:

### 1. VTable Fixups for unmanaged execution
The PE header contains a VTable Fixups table (rarely populated) that maps slots to native code addresses. When the .NET loader processes these fixups, it executes the native code **before** transferring control to the managed entry point. Decompilers show only the managed code, which may appear inert or benign. [fd8e71e9ac5398de-vuln]

### 2. Native image cache hijacking
.NET assemblies can be pre-compiled to native code and stored in C:\Windows\assembly\NativeImages_*. Malicious DLLs placed in this cache with names matching legitimate assemblies (e.g., Microsoft.Exchange.Search.Mdb.ni.dll) are loaded first. After executing malicious payload, they can fall back to loading the genuine assembly, making detection difficult. [fd8e71e9ac5398de-vuln]

## Investigation path

### Detecting VTable Fixups abuse
1. **Identify .NET assemblies with inert entry points**: Decompile suspicious .NET DLLs. If the entry point appears to do nothing or breakpoints never trigger, suspect pre-CLR execution. [fd8e71e9ac5398de-vuln]
2. **Check PE header for VTable Fixups**: Use dumpbin /headers or CFF Explorer to examine the PE optional header. Look for a VTable Fixups entry in the data directory (rarely present in legitimate .NET code). [fd8e71e9ac5398de-vuln]
3. **Disassemble native code sections**: If VTable Fixups are present, disassemble the referenced sections with IDA or Ghidra. The code executes in the loader context before managed code runs. [fd8e71e9ac5398de-vuln]
4. **Debug with native debugger**: Attach a native debugger (WinDbg, x64dbg) to the loading process. Set breakpoints on DllMain and VTable Fixup entry points to observe pre-CLR execution. [fd8e71e9ac5398de-vuln]
5. **Look for MODULE_UNMANAGED_ENTRYPOINT attributes**: Some implementations use this .NET attribute to signal unmanaged entry points. Grep decompiled source or examine IL metadata. [fd8e71e9ac5398de-vuln]

### Detecting native image cache hijacking
1. **Enumerate native image cache**: List contents of C:\Windows\assembly\NativeImages_v*. Check for unexpected .ni.dll files, especially those matching system or high-privilege process assemblies (Exchange, SQL Server, IIS). [fd8e71e9ac5398de-vuln]
2. **Compare against expected hashes**: Maintain baseline hashes for legitimate native images. Alert on hash mismatches or unexpected files. [fd8e71e9ac5398de-vuln]
3. **Monitor native image regeneration**: After removing suspicious .ni.dll files, regenerate the cache with ngen.exe and compare results. If the malicious file reappears, check install hooks or scheduled tasks. [fd8e71e9ac5398de-vuln]
4. **Check for fallback behavior**: Load the suspicious .ni.dll in a test environment and monitor whether it loads a legitimate assembly after executing payload. This is a strong indicator of hijacking. [fd8e71e9ac5398de-vuln]
5. **Examine loading order**: Use Process Monitor to trace assembly loads. Native images (.ni.dll) are checked before managed assemblies (.dll), so placement in the cache guarantees execution priority. [fd8e71e9ac5398de-vuln]

## Variant hypotheses
- **Other .NET-based managed services**: When VTable Fixups or native cache hijacking is found targeting Exchange (CerealLoader as Microsoft.Exchange.Search.Mdb.ni.dll), check SQL Server, IIS, SharePoint, and other high-privilege .NET services for similar abuse. [fd8e71e9ac5398de-vuln]
- **DLL side-loading with VTable Fixups**: Any DLL side-loading technique can be enhanced with VTable Fixups to execute pre-CLR code. Check known side-loaded DLL names (ncobjapi.dll, wbemcomn.dll, common .NET interop libraries) for this pattern. [fd8e71e9ac5398de-vuln]
- **Signed malicious .NET assemblies**: VTable Fixups are part of the PE format and don't invalidate Authenticode signatures. Check whether signed assemblies use this technique to bypass trust checks. [fd8e71e9ac5398de-vuln]

## Detection ideas
- **Alert on VTable Fixups in .NET assemblies**: Parse PE headers of loaded .NET DLLs and flag any with VTable Fixups data directory entries. This is extremely rare in legitimate code. [fd8e71e9ac5398de-vuln]
- **Monitor native image cache modifications**: Track file creation/modification in C:\Windows\assembly\NativeImages_*. Alert on new .ni.dll files, especially for system assemblies. [fd8e71e9ac5398de-vuln]
- **Detect pre-CLR code execution**: Use ETW (Event Tracing for Windows) or kernel callbacks to monitor when native code executes in .NET loader context before CLR initialization completes. [fd8e71e9ac5398de-vuln]
- **Hash baseline critical assemblies**: Maintain cryptographic hashes for high-value .NET assemblies (Exchange, SQL, IIS) and their native images. Alert on mismatches during integrity checks. [fd8e71e9ac5398de-vuln]

## Pitfalls
- **.NET decompilers miss native code**: Tools like ILSpy, dnSpy, and dotPeek show only managed IL. They will not reveal VTable Fixups or native entry points. Always examine PE structure independently. [fd8e71e9ac5398de-vuln]
- **Debugger breakpoints in managed code fail**: Setting breakpoints on managed entry points won't trigger if VTable Fixups execute first. Use native debuggers to catch pre-CLR execution. [fd8e71e9ac5398de-vuln]
- **Native image regeneration doesn't remove hijacked files**: Running ngen.exe to regenerate the cache does not automatically remove malicious .ni.dll files if they're named differently or placed alongside legitimate ones. Manual cleanup is required. [fd8e71e9ac5398de-vuln]
- **Signed assemblies can still abuse VTable Fixups**: Code signing validates PE structure integrity but doesn't prevent use of obscure features like VTable Fixups. Don't assume signed = safe. [fd8e71e9ac5398de-vuln]

## Real-world context: Turla CerealLoader
Turla's CerealLoader component used both techniques simultaneously:
- **VTable Fixups**: Entry point code appeared inert in .NET decompilers, but VTable Fixups executed native decryption and loader code before CLR started.
- **Native cache hijacking**: Placed as Microsoft.Exchange.Search.Mdb.ni.dll in the native image cache to be loaded by Exchange processes, executed payload, then fell back to legitimate assembly.
- **DLL side-loading**: Also deployed as ncobjapi.dll and wbemcomn.dll in C:\Windows\System32\wbem\ for WMI service loading.

Combination of techniques ensured execution in high-privilege Exchange and WMI contexts without triggering managed-code-focused detection. [fd8e71e9ac5398de-vuln]

## Takeaways
- When analyzing .NET malware with seemingly inert entry points: check for VTable Fixups in PE headers (rarely used feature allowing native code execution before CLR starts); use native debugger alongside .NET decompiler to catch pre-CLR execution; examine MODULE_UNMANAGED_ENTRYPOINT attributes. [fd8e71e9ac5398de-vuln]
- To detect .NET native image cache abuse: compare files in C:\Windows\assembly\NativeImages_* against expected hashes; look for .ni.dll files that fall back to legitimate libraries after executing unexpected code; monitor for mismatches between cached and actual assembly behavior. [fd8e71e9ac5398de-vuln]
- For DLL side-loading detection in system folders: audit C:\Windows\System32\wbem\ for unexpected DLLs with names similar to legitimate WMI components (ncobjapi.dll, wbemcomn.dll); check export forwarding combined with suspicious additional exports or sections. [fd8e71e9ac5398de-vuln]
- VTable Fixups are a strong malware indicator in .NET assemblies—legitimate .NET code almost never uses this feature. Alert on any .NET DLL with VTable Fixups data directory entry in PE header. [fd8e71e9ac5398de-vuln]
- Native image cache hijacking requires exact name matching but doesn't require signature validation. High-privilege .NET services (Exchange, SQL, IIS) loading assemblies from the cache are prime targets. [fd8e71e9ac5398de-vuln]

## Sources
- fd8e71e9ac5398de-vuln: https://www.welivesecurity.com/en/eset-research/exchange-for-breakfast-turlas-cereal-tricks-are-not-for-kids/ (Turla CerealLoader: VTable Fixups abuse for pre-CLR native execution, native image cache hijacking with Microsoft.Exchange.Search.Mdb.ni.dll, DLL side-loading as ncobjapi.dll/wbemcomn.dll in WMI service)
