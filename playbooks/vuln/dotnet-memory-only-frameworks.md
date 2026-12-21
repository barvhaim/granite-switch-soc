---
agent: vuln
version: 1
updated: '2026-12-15'
last_confirmed: '2026-12-15'
sources: 1
claims: 46
single_source_claims: 42
uncited_claims: 4
confidence: low
from_proposal: 20261211-084915.json
---

# .NET Memory-Only Post-Exploitation Frameworks

## When it applies
- Investigating compromised IIS web servers or ASP.NET applications where no malicious files are found on disk
- Analyzing memory dumps from w3wp.exe, wsmprovhost.exe, or other .NET hosting processes
- Hunting for post-exploitation frameworks that survive process lifetime but not reboots
- Responding to incidents where cleaning the filesystem doesn't remove attacker access

## Root cause pattern
Memory-only .NET frameworks persist purely in process memory, never writing executable code to disk. They exploit legitimate .NET runtime features:
1. **HttpRuntime.Cache as service bus**: Malicious assemblies are stored in `System.Web.HttpRuntime.Cache`, a legitimate in-memory cache for ASP.NET applications. The framework uses this as a persistent service bus to hold payloads across HTTP requests. [8e9c53b469faa463-vuln]
2. **IIS pipeline hijacking**: Custom HTTP handlers are injected at the front of the ASP.NET request pipeline (`IHttpModule` or similar). These handlers intercept all HTTP requests before application code runs, watching for encrypted cookies or headers that trigger payload execution. [8e9c53b469faa463-vuln]
3. **Reflection-based module loading**: Payloads are disguised as legitimate .NET types (e.g., `System.Xml.Xsl.CompiledQuery`, `EntityFrameworkDynamicProxies`) and loaded via reflection. This bypasses file-based detection and makes static analysis harder. [8e9c53b469faa463-vuln]
4. **Multi-stage payload delivery**: Initial stage (Stage 0) is small and watches for trigger conditions. Subsequent stages are delivered via HTTP cookies encrypted with keys derived from the cookie name, allowing modular functionality without increasing footprint. [8e9c53b469faa463-vuln]

**Trust boundary violated**: Legitimate .NET runtime features (HttpRuntime.Cache, reflection, pipeline extensibility) are designed for application use, not for hosting attacker infrastructure. The framework exploits the assumption that in-memory code is trusted.

## Investigation path

### Detecting memory-resident frameworks
1. **Dump HttpRuntime.Cache contents**: Use memory forensic tools (WinDbg, Process Hacker, custom PowerShell scripts) to enumerate `System.Web.HttpRuntime.Cache` entries in w3wp.exe processes. Look for cached objects with suspicious names (random strings, GUIDs, or names mimicking system types). [8e9c53b469faa463-vuln]
2. **Search for IHttpModule registrations without web.config entries**: Enumerate registered HTTP modules in running IIS processes. Cross-reference against `web.config` files. Any module registered at runtime that doesn't appear in configuration is suspicious. [8e9c53b469faa463-vuln]
3. **Check for assemblies with mismatched compilation timestamps**: Extract loaded .NET assemblies from process memory and inspect their metadata. Look for assemblies claiming to be `System.Xml`, `System.Web`, or `EntityFramework` with compilation timestamps that don't match the .NET Framework version on the system. [8e9c53b469faa463-vuln]
4. **Monitor for encrypted cookie patterns**: Watch HTTP requests to IIS servers for cookies with names matching Windows DLLs (e.g., `kernel32.dll`, `ntdll.dll`) or other system-like names. COLDSTART used cookie names as AES key derivation material (MD5 hash of cookie name). [8e9c53b469faa463-vuln]
5. **Analyze Temporary ASP.NET Files**: Check `C:\Windows\Microsoft.NET\Framework*\v*\Temporary ASP.NET Files\` for unexpected DLL assemblies. While the framework is memory-only, initial loaders or related artifacts may compile and cache here. [8e9c53b469faa463-vuln]

### Analyzing captured frameworks
1. **Extract and decompile assemblies from memory**: Dump the full process memory and extract .NET assemblies using tools like `MEGAdumper` or manual extraction of PE images. Decompile with dnSpy, ILSpy, or dotPeek to analyze functionality. [8e9c53b469faa463-vuln]
2. **Reconstruct the module dispatch logic**: Memory-only frameworks often use reflection to load and invoke plugins. Trace how modules are stored (HttpRuntime.Cache entries), how they're dispatched (reflection on cached types), and what encryption or obfuscation is used. [8e9c53b469faa463-vuln]
3. **Identify trigger mechanisms**: Find the Stage 0 or initial loader code that watches for attacker-controlled input. COLDSTART watched for specific encrypted HTTP cookies. Check for custom HTTP headers, POST parameters, or URL patterns. [8e9c53b469faa463-vuln]
4. **Map module capabilities**: Document what each module does. COLDSTART had 9 core infrastructure modules and 30 plugins for AD reconnaissance, WinRM lateral movement, SMB file access, LSASS memory reading, and AMSI/ETW patching. [8e9c53b469faa463-vuln]
5. **Decrypt payloads if possible**: If you capture encrypted HTTP traffic or cached payloads, reverse-engineer the encryption scheme. COLDSTART used AES with keys derived from MD5 hashes of cookie names. [8e9c53b469faa463-vuln]

### Investigating WinRM-based variants
1. **Check wsmprovhost.exe for injected assemblies**: WinRM hosting processes (`wsmprovhost.exe`) can be hijacked similarly to IIS. Dump their memory and search for unexpected .NET assemblies. [8e9c53b469faa463-vuln]
2. **Monitor for HTTP.sys queue manipulation**: Some frameworks deploy standalone HttpListeners on HTTP.sys queues for multi-hop WinRM sessions. Use `netsh http show servicestate` to list registered HTTP.sys URLs and check for unexpected listeners. [8e9c53b469faa463-vuln]
3. **Trace WinRM session chains**: COLDSTART chained multi-hop WinRM sessions across jump hosts, SCCM servers, Exchange servers, and domain controllers using stolen service accounts. Reconstruct the lateral movement path from WinRM logs and authentication events. [8e9c53b469faa463-vuln]

### Post-compromise cleanup verification
1. **Process restart vs. system reboot**: Memory-only frameworks survive process restarts (IIS recycles, app pool restarts) if the initial injection vector remains. They do NOT survive system reboots. After suspected compromise, verify that IIS processes have been fully restarted or the system rebooted. [8e9c53b469faa463-vuln]
2. **Check for reinfection vectors**: Even if the framework is purged from memory, the attacker may have other access (webshells, stolen credentials, backdoor accounts). Search for initial access mechanisms that allowed framework deployment. [8e9c53b469faa463-vuln]
3. **Validate AMSI/ETW state**: Some modules patch AMSI and ETW in memory to evade detection. After cleanup, verify that AMSI and ETW are functioning by running test scripts that should trigger alerts. [8e9c53b469faa463-vuln]

## Variant hypotheses
- **Other .NET hosting processes**: Any process hosting the CLR can be targeted. Check ASP.NET Core processes (dotnet.exe), PowerShell (powershell.exe with CLR loaded), SQL Server (sqlservr.exe with SQLCLR), and custom .NET applications. [8e9c53b469faa463-vuln]
- **Java equivalents**: Similar techniques apply to Java applications using in-memory classloaders, servlet filters, or JSP precompilation. Check Tomcat, JBoss, WebLogic for injected classes in memory. [8e9c53b469faa463-vuln]
- **Python/Ruby web frameworks**: Frameworks like Django, Flask, Rails can be similarly targeted with in-memory Python/Ruby modules loaded via import hooks or middleware injection. [8e9c53b469faa463-vuln]
- **Other ASP.NET cache abuse**: Beyond HttpRuntime.Cache, check for abuse of `MemoryCache`, `ObjectCache`, or custom in-memory data structures for payload storage. [8e9c53b469faa463-vuln]

## Detection ideas
- **Monitor HttpRuntime.Cache for unusual entries**: Periodically dump and inspect `System.Web.HttpRuntime.Cache` on IIS servers. Alert on entries with random names, large binary blobs, or types not matching application code. [8e9c53b469faa463-vuln]
- **IHttpModule registration anomaly detection**: Compare registered HTTP modules against `web.config` and known-good baselines. Flag runtime-registered modules. [8e9c53b469faa463-vuln]
- **Encrypted cookie detection**: Alert on HTTP cookies with names matching system DLL names (kernel32.dll, ntdll.dll, etc.) or containing large Base64-encoded payloads. [8e9c53b469faa463-vuln]
- **Process memory entropy scanning**: Scan w3wp.exe and wsmprovhost.exe memory for high-entropy regions that may contain encrypted payloads or obfuscated assemblies. [8e9c53b469faa463-vuln]
- **Reflection usage monitoring**: Hook or log reflection API calls (Assembly.Load, Type.GetType, MethodInfo.Invoke) from web server processes. High volumes of reflection on unusual types may indicate modular framework activity. [8e9c53b469faa463-vuln]

## Pitfalls
- **Filesystem scans miss memory-only malware**: Traditional EDR file scanning and antivirus won't detect these frameworks because they never write executables to disk. Focus on memory forensics and behavioral detection. [8e9c53b469faa463-vuln]
- **Process restart doesn't remove the framework**: IIS app pool recycles or service restarts will clear the memory, but if the initial injection vector (webshell, vulnerability, stolen credentials) remains, the attacker can redeploy immediately. [8e9c53b469faa463-vuln]
- **AMSI/ETW patching blinds monitoring**: If the framework patches AMSI or ETW in memory, security tools may not see subsequent malicious activity. Verify AMSI/ETW functionality after suspected compromise. [8e9c53b469faa463-vuln]
- **Legitimate .NET features used maliciously**: HttpRuntime.Cache, reflection, and pipeline extensibility are normal .NET features. High false-positive rates require tuning detections to behavioral anomalies, not just API usage. [8e9c53b469faa463-vuln]

## Takeaways
- When analyzing .NET memory-only frameworks, dump HttpRuntime.Cache and search for assemblies masquerading as System.Xml, System.Web, or EntityFramework namespaces with mismatched compilation timestamps; check for custom IHttpModule or pipeline handlers registered without corresponding disk artifacts in web.config or GAC. [8e9c53b469faa463-vuln]
- To detect in-memory .NET frameworks in IIS, enumerate `System.Web.HttpRuntime.Cache` contents and registered `IHttpModule` instances, then cross-reference against `web.config` and known application code. Any runtime-registered modules or cached assemblies not matching application code are suspicious. [8e9c53b469faa463-vuln]
- Memory-only frameworks survive IIS app pool recycles and service restarts if the injection vector remains, but do NOT survive system reboots. After suspected compromise, verify full system reboot or complete IIS process termination. [8e9c53b469faa463-vuln]
- When investigating compromised IIS servers where no malicious files are found, extract and decompile .NET assemblies from w3wp.exe memory. Look for assemblies with system-like names (System.*, EntityFramework*, custom modules) that don't match the .NET Framework version or application dependencies. [8e9c53b469faa463-vuln]
- Encrypted HTTP cookies with system DLL names (kernel32.dll, ntdll.dll) or large Base64 payloads are strong indicators of memory-only framework communication. COLDSTART derived AES keys from MD5 hashes of cookie names. [8e9c53b469faa463-vuln]
- AMSI/ETW in-memory patching leaves process memory regions with PAGE_EXECUTE_READWRITE protection and modified opcodes near amsi.dll!AmsiScanBuffer and ntdll.dll!EtwEventWrite; scan for 0xC3 (ret) or 0x90 (nop) overwrites at function prologues in security-critical processes. [8e9c53b469faa463-vuln]

## Open questions
- What is the architectural relationship between COLDSTART's IIS pipeline orchestrator and the WinRM HttpListener variant? The post shows two distinct Stage 0 hosting architectures sharing identical HttpRuntime.Cache service bus. [8e9c53b469faa463-vuln]
- How many total COLDSTART modules exist beyond the 9 core + 30 plugins documented? The post states 'at least' and shows incomplete module naming. [8e9c53b469faa463-vuln]
- What specific initial access vulnerability allowed COLDSTART deployment on IIS servers? The post focuses on post-exploitation but doesn't detail the initial compromise vector. [8e9c53b469faa463-vuln]

## Sources
- 8e9c53b469faa463-vuln: https://cloud.google.com/blog/topics/threat-intelligence/from-edge-appliances-to-fileless-windows-residency-plume-castle-deploys-flashhill-bootkit-and-coldstart-memory-only-framework/ (PLUME CASTLE COLDSTART .NET memory-only framework, HttpRuntime.Cache service bus, IIS pipeline hijacking, WinRM lateral movement)