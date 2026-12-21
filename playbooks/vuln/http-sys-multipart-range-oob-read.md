---
agent: vuln
version: 1
updated: '2026-12-15'
last_confirmed: '2026-12-15'
sources: 2
claims: 38
single_source_claims: 24
uncited_claims: 9
confidence: medium
from_proposal: 20261210-081902.json
---

# HTTP.sys Multi-Range Request Out-of-Bounds Read and Memory Disclosure

## When it applies
- Auditing Windows HTTP.sys kernel driver, especially HTTP/2 and HTTP/3 implementations
- Investigating memory disclosure vulnerabilities in IIS or other HTTP.sys-based services
- Reviewing multi-part or multi-range response handling in protocol implementations
- Assessing impact of info-disclosure bugs that can leak cryptographic keys or configuration data

## Root cause in one sentence
HTTP.sys drops a range that cannot be served but retains the original part count in multi-range HTTP/2 or HTTP/3 requests, causing the response to include memory past the file end because the count-mismatch makes the driver write more parts than it has valid data for. [3afb3ea310795702-vuln, c9e11de9164cd187-vuln]

## How it was found
Researchers analyzed HTTP.sys multi-range handling logic, likely through patch diffing or code audit after Microsoft rated CVE-2026-145705 as 7.5 information disclosure. They discovered that the leaked memory could contain ASP.NET machineKey values from cached `web.config` files in the IIS worker process heap, enabling full RCE chains. [3afb3ea310795702-vuln, c9e11de9164cd187-vuln]

## Trust boundaries
- **Unauthenticated HTTP request → kernel driver memory:** Any client can send multi-range requests to trigger memory disclosure without authentication.
- **Leaked worker process memory → cryptographic keys:** IIS worker processes cache `web.config` files containing ASP.NET machineKeys, ViewState keys, database passwords, and session secrets in heap memory. [3afb3ea310795702-vuln, c9e11de9164cd187-vuln]
- **Stolen machineKey → ASP.NET deserialization RCE:** With a valid machineKey, attackers can forge ViewState or other protected data to achieve deserialization-based code execution as the application pool account. [3afb3ea310795702-vuln, c9e11de9164cd187-vuln]

## Investigation path
1. **Identify multi-range response handling code.** Grep HTTP.sys source (or disassemble patched vs unpatched binaries) for functions that build multi-part responses, especially where range count is tracked separately from actual data written. [3afb3ea310795702-vuln, c9e11de9164cd187-vuln]
2. **Trace count vs. array synchronization.** For each multi-range handler, check if the count is set before validation and whether failed ranges are removed from the array without decrementing the count. [3afb3ea310795702-vuln]
3. **Test HTTP/1.1 vs HTTP/2 vs HTTP/3 behavior.** The bug affects HTTP/2 and HTTP/3 but not HTTP/1.1, indicating protocol-specific code paths. Test whether HTTP/1.1 processes range adjustments in a different order. [c9e11de9164cd187-vuln]
4. **Fuzz unsatisfiable range handling.** Send multi-range requests where one range is out-of-bounds or malformed. Observe whether the response `Content-Range` headers show mismatched start/end values or whether response length exceeds expected size. [3afb3ea310795702-vuln, c9e11de9164cd187-vuln]
5. **Analyze leaked memory contents.** Capture responses from vulnerable servers and inspect bytes beyond expected file data. Look for structured data (XML, JSON), configuration syntax, or recognizable strings like `<machineKey`. [3afb3ea310795702-vuln]
6. **Map IIS caching behavior.** Understand what files IIS caches in worker process memory. `web.config` is cached by default for performance. Test whether file placement in cache can be manipulated by prior requests. [c9e11de9164cd187-vuln]
7. **Test 8.3 short name access.** When `runAllManagedModulesForAllRequests` is disabled (default), ASP.NET does not handle requests for files without extensions. Test accessing `WEB~1.CON` (8.3 short name for `web.config`) to trigger HTTP.sys handling and potential leak. [3afb3ea310795702-vuln]
8. **Build RCE chain from leaked machineKey.** Extract machineKey from leaked memory, use it to sign malicious ViewState payloads (ysoserial.net or similar tools), and test deserialization RCE against a DNN or standard ASP.NET application. [3afb3ea310795702-vuln, c9e11de9164cd187-vuln]
9. **Test DoS via same bug.** Single malformed multi-range request can crash HTTP.sys or cause Blue Screen. Test whether repeated requests trigger system instability. [3afb3ea310795702-vuln]

## Variant hypotheses
- **Other multi-part response types in HTTP.sys.** Check chunked encoding, WebSocket frame handling, compression (gzip/deflate multi-part), and any other feature where HTTP.sys builds responses with multiple segments and tracks count separately. [3afb3ea310795702-vuln]
- **HTTP/3-specific bugs.** If HTTP/2 and HTTP/3 share vulnerable code but HTTP/1.1 does not, check other HTTP/3-specific features in HTTP.sys for similar count-mismatch patterns. [c9e11de9164cd187-vuln]
- **Other services using HTTP.sys.** Beyond IIS, check Exchange OWA, SharePoint, Windows Admin Center, and custom applications that host on HTTP.sys for the same vulnerability. [3afb3ea310795702-vuln]
- **Other count/size mismatches in network drivers.** Search kernel-mode network stacks (tcpip.sys, http.sys, afd.sys) for arrays where count is set before validation and elements can be removed without updating count. [3afb3ea310795702-vuln]

## Exploitability
Pre-authentication memory disclosure affects all IIS servers with HTTP/2 or HTTP/3 enabled (default on modern Windows Server). RCE chain requires:
- HTTP/2 or HTTP/3 enabled
- 8.3 short names enabled (default)
- `runAllManagedModulesForAllRequests` disabled (default)
- machineKey in `web.config` (default for many deployments)

All preconditions are default settings, making real-world impact high. Researchers demonstrated full RCE against DNN 10.4.1 in 39 requests over 1 second. [3afb3ea310795702-vuln]

Microsoft rated the base bug as 7.5 (info disclosure), but researchers rate the full chain as 9.8 critical. [3afb3ea310795702-vuln]

## Detection ideas
- **Alert on 404 followed by 206 to same client.** Monitor for HTTP 404 responses to 8.3 short names (e.g., `WEB~1.CON`) followed by HTTP 206 Partial Content responses to the same source IP within a short time window. [3afb3ea310795702-vuln]
- **Detect malformed Content-Range headers.** Flag HTTP 206 responses where `Content-Range` end byte is less than start byte, indicating count mismatch. [3afb3ea310795702-vuln]
- **Monitor for repeated HTTP.sys crashes.** Track Blue Screen events or HTTP.sys service crashes on Windows servers with IIS, especially if correlated with multi-range requests. [3afb3ea310795702-vuln]
- **Correlate ViewState anomalies with prior info disclosure.** If ViewState deserialization attacks are detected, check if the same client previously accessed 8.3 short names or triggered multi-range responses. [3afb3ea310795702-vuln]

## Pitfalls
- **Don't dismiss info disclosure as low severity without tracing what can be leaked.** The leaked memory region determines impact. Worker process heap containing machineKeys turns 7.5 info disclosure into 9.8 RCE. [3afb3ea310795702-vuln]
- **8.3 short names are obscure but enabled by default.** Many defenders are unaware that `WEB~1.CON` resolves to `web.config`, making this a blind spot in monitoring. [3afb3ea310795702-vuln]
- **Exploitation can succeed even when IIS returns errors.** HTTP 500 or other error codes don't indicate failed exploitation if memory was already leaked in the response body. [3afb3ea310795702-vuln]
- **HTTP/1.1 is not vulnerable but disabling HTTP/2 may break applications.** Mitigation by protocol downgrade has operational cost; patching is the correct fix. [c9e11de9164cd187-vuln]

## Real-world context
Microsoft patched CVE-2026-145705 in December 2026 Patch Tuesday. The vulnerability was independently reported by at least seven researchers, suggesting multiple discovery paths. No in-the-wild exploitation has been publicly reported, but the attack surface is massive (all IIS servers with default settings) and exploitation is straightforward once the technique is known. [3afb3ea310795702-vuln, c9e11de9164cd187-vuln]

The name "IIS2Bleed" intentionally evokes Heartbleed for similar memory disclosure impact and ease of exploitation. [c9e11de9164cd187-vuln]

## Takeaways
- When auditing multi-part or multi-range response handlers, check that count matches actual elements written at every stage. Look for validation that removes elements after count is set but before writing. [3afb3ea310795702-vuln]
- Stale counts after element removal are a critical bug pattern: search for reject/discard operations that don't update associated size/count/length fields, especially before loops that iterate using those counts. [3afb3ea310795702-vuln]
- Memory disclosure in network stacks becomes critical when you map what secrets reside in the leaked region. Trace what the vulnerable process caches or stores in heap memory—configuration files, cryptographic keys, session data. [3afb3ea310795702-vuln]
- To prove exploitability of info disclosure, build a full chain: memory leak → extract secret → use secret for privilege escalation or authentication bypass. For ASP.NET, the chain is: leak → machineKey → forged ViewState → deserialization RCE. [3afb3ea310795702-vuln]
- When evaluating preconditions for RCE chains, test against default configurations first. This bug's RCE conditions (HTTP/2 enabled, 8.3 names, `runAllManagedModulesForAllRequests` off, machineKey in config) are all defaults, raising real-world impact. [3afb3ea310795702-vuln]
- To hunt variants: fuzz multi-part responses with error injection (make one part fail), check if response length matches actual data, and grep for count variables that are set before validation and used after element removal. [3afb3ea310795702-vuln]

## Sources
- 3afb3ea310795702-vuln: https://thehackernews.com/2026/12/iis2bleed-researchers-turn-75-rated.html (CVE-2026-145705: HTTP.sys multi-range OOB read, machineKey leak, RCE chain)
- c9e11de9164cd187-vuln: https://www.bleepingcomputer.com/news/security/windows-iis2bleed-flaw-lets-hackers-steal-aspnet-keys-gain-rce/ (CVE-2026-145705: HTTP.sys range request stale count, memory disclosure)
