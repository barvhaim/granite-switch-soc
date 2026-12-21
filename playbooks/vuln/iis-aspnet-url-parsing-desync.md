---
agent: vuln
version: 1
updated: '2026-12-15'
last_confirmed: '2026-12-15'
sources: 1
claims: 34
single_source_claims: 28
uncited_claims: 6
confidence: low
from_proposal: 20261210-081902.json
---

# IIS/ASP.NET URL Parsing Desynchronization and Path Traversal

## When it applies
- Auditing IIS and ASP.NET request processing, especially legacy path handling and URL parsing
- Investigating RCE vulnerabilities in IIS that bypass path-safety checks
- Reviewing code that handles URLs with special characters, long paths, or unusual tokens
- Analyzing framework-level bugs that cause component disagreement on request structure

## Root cause pattern
IIS and ASP.NET can disagree on how to parse the same URL when:
1. **Legacy path-safety fallback:** URLs exceeding MAX_PATH (259 characters) trigger legacy fallback code with weaker validation that fails on multi-dot path segments like `/\.{3,}/`, allowing traversal to system directories like `C:\Windows\WinSxS`.
2. **Cookieless session token desynchronization:** Cookieless session tokens `/(X(...))/` combined with sequences like `..?` cause pointer mismatch in `aspnet_filter.dll`, making IIS and ASP.NET disagree on where the URL path ends and query string begins.
3. **Unicode smuggling into compilation:** When desynchronized, Unicode-encoded delimiters (\u001c, \u001d, \u0002) in the query portion are treated as code syntax by the VB.NET compiler invoked during ASP.NET dynamic compilation, injecting arbitrary code into `vbc.exe` that executes in the `w3wp.exe` worker process. [2e140b33a2178cb5-vuln]

The three-stage chain bypasses path restrictions, creates a smuggling window via parsing disagreement, and injects code into a trusted compilation pipeline—all exploitable pre-authentication with default configurations. [2e140b33a2178cb5-vuln]

## Investigation path
1. **Identify legacy path-handling code paths.** Search for MAX_PATH or 259-character thresholds in IIS/ASP.NET source. Check what validation logic is used for paths exceeding this length versus normal paths. Look for fallback handlers that may have weaker checks. [2e140b33a2178cb5-vuln]
2. **Trace multi-dot path segment handling.** Grep for path traversal checks that use regex or character counting to detect `../` or `..\\`. Test whether `/\.{3,}/` (three or more dots) bypasses these checks—legacy code may only look for two-dot sequences. [2e140b33a2178cb5-vuln]
3. **Map URL parsing through ISAPI filters.** Trace how `aspnet_filter.dll` parses URLs containing cookieless session tokens. Check if pointer arithmetic or offset calculation changes when tokens are present. Test whether sequences like `..?` after the token cause IIS and ASP.NET to compute different boundaries for path vs query string. [2e140b33a2178cb5-vuln]
4. **Check Unicode handling before compilation.** When ASP.NET dynamically compiles code (via `vbc.exe` or `csc.exe`), trace where the input comes from and whether Unicode normalization or escaping happens. Test if Unicode delimiters (\u001c, \u001d, \u0002) are stripped before the compiler sees them. [2e140b33a2178cb5-vuln]
5. **Test WinSxS traversal.** Craft a URL >259 characters with multi-dot segments targeting `.aspx` files in `C:\Windows\WinSxS`. Confirm whether ASP.NET processes the file even though it's outside the webroot. [2e140b33a2178cb5-vuln]
6. **Test cookieless token desync.** Build a URL with `/(X(...))/` followed by `..?` and observe where IIS and ASP.NET log the path/query boundary. If they disagree, smuggling is possible. [2e140b33a2178cb5-vuln]
7. **Test Unicode smuggling into compiler.** Inject Unicode-encoded quotes and VB.NET syntax into the desynchronized portion and check if `vbc.exe` is invoked with attacker-controlled code. Monitor `w3wp.exe` for child processes or file writes. [2e140b33a2178cb5-vuln]
8. **Reproduce against live target.** Send the full exploit chain (long URL + multi-dot + cookieless token + `..?` + Unicode payload) to a vulnerable IIS/ASP.NET server. Confirm RCE via DNS callback, HTTP request, or file write. [2e140b33a2178cb5-vuln]

## Variant hypotheses
- **Other ISAPI filters with URL parsing.** If `aspnet_filter.dll` has a pointer mismatch, check other IIS ISAPI filters that parse URLs or modify request structure for similar disagreements with IIS core. [2e140b33a2178cb5-vuln]
- **Other dynamic compilation entry points.** If VB.NET compiler is vulnerable to Unicode smuggling, check C# compiler (`csc.exe`), Razor parser, and any other ASP.NET code-generation pipeline that accepts input derived from URLs or request data. [2e140b33a2178cb5-vuln]
- **Other path-length triggers.** If 259 characters trigger legacy fallback, test other length boundaries (127, 256, 260, 32767) to see if they invoke different validation logic. [2e140b33a2178cb5-vuln]
- **Other Unicode delimiters.** If \u001c, \u001d, \u0002 smuggle quotes, test other Unicode control characters and format characters that might inject syntax into compilers or parsers. [2e140b33a2178cb5-vuln]

## Exploitability
Pre-authentication RCE on default IIS/ASP.NET configurations. The vulnerability affects Exchange, SharePoint, RD Web Access, and custom ASP.NET applications. Exploitation succeeded within hours of disclosure on December 8, 2026, with post-exploitation delivering TDGate RAT and FinalNimAgent. [2e140b33a2178cb5-vuln]

The attack does not require any vulnerable application code—the bug is in framework-level request processing. HTTP 500 errors may be returned while RCE succeeds, so error responses do not indicate failed exploitation. [2e140b33a2178cb5-vuln]

## Detection ideas
- **Alert on URLs >259 characters with multi-dot segments.** Flag HTTP requests where URL length exceeds 259 characters and contains `/\.{3,}/` patterns. [2e140b33a2178cb5-vuln]
- **Detect cookieless session tokens with unusual sequences.** Monitor for `/(X(...))/` patterns followed by `..?` in URLs. This combination is rare in legitimate traffic. [2e140b33a2178cb5-vuln]
- **Check for Unicode delimiters in URLs.** Scan for \u001c, \u001d, \u0002, or other Unicode control characters in URL-decoded request data, especially in query strings. [2e140b33a2178cb5-vuln]
- **Monitor vbc.exe invocations from w3wp.exe.** Alert on `w3wp.exe` spawning `vbc.exe` (VB.NET compiler) followed within 60 seconds by `cmd.exe`, `powershell.exe`, or `certutil.exe`. [2e140b33a2178cb5-vuln]
- **Correlate .NET telemetry with WinSxS paths.** Use .NET event telemetry to flag when `PhysicalPath` fields reference `C:\Windows\WinSxS` or contain triple-dot traversal sequences. [2e140b33a2178cb5-vuln]
- **Detect machineKey searches post-exploitation.** Track file reads of `web.config` and `machine.config` after suspected compromise, as attackers search for ASP.NET machineKeys to forge ViewState for persistence. [2e140b33a2178cb5-vuln]

## Pitfalls
- **HTTP 500 errors do not indicate failed exploitation.** The vulnerability can succeed even when IIS returns an error response. Monitor process behavior, not just HTTP status codes. [2e140b33a2178cb5-vuln]
- **Path-length checks may only validate final resolved paths.** Traversal bugs often occur in intermediate processing before path resolution. Check where validation happens in the request pipeline. [2e140b33a2178cb5-vuln]
- **Unicode normalization order matters.** If normalization happens after validation, attackers can bypass checks with encoded characters. Trace the order of decode → validate → use. [2e140b33a2178cb5-vuln]
- **Cookieless session tokens are rarely used but enabled by default.** Many deployments don't use this feature, but it remains an attack surface because it's compiled into the framework. [2e140b33a2178cb5-vuln]

## Takeaways
- When auditing web frameworks, check for path-length thresholds that trigger legacy code paths—fallback handlers often have weaker validation because they were written before modern security best practices. [2e140b33a2178cb5-vuln]
- Desynchronization bugs occur when two components (web server vs framework, frontend vs backend) parse the same input differently. Look for state passed between components via offsets, pointers, or indexes that can be manipulated by special tokens or sequences. [2e140b33a2178cb5-vuln]
- Dynamic compilation pipelines are high-value RCE targets. Trace where input to compilers originates and whether Unicode escaping or sanitization happens before the compiler sees it. [2e140b33a2178cb5-vuln]
- Multi-stage exploitation chains are more reliable than single-bug exploits because each stage narrows the attack surface. The first stage (path traversal) gives access to built-in files, the second (desync) creates a smuggling window, the third (Unicode injection) achieves code execution. [2e140b33a2178cb5-vuln]
- To find variants: search IIS ISAPI filter code for pointer arithmetic on URL strings, especially where session tokens or query delimiters modify offsets; check if other .NET compilation entry points (C# compiler, Razor parser) accept attacker-controlled separators; test other path-length triggers and Unicode delimiters. [2e140b33a2178cb5-vuln]

## Sources
- 2e140b33a2178cb5-vuln: https://unit42.paloaltonetworks.com/nemesiis-cve-2026-142748/ (CVE-2026-142748: IIS/ASP.NET pre-auth RCE via path traversal, URL parsing desync, and VB.NET compiler Unicode injection)
