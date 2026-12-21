---
agent: threat
version: 1
updated: '2026-11-06'
last_confirmed: '2026-11-06'
sources: 1
claims: 61
single_source_claims: 11
uncited_claims: 50
confidence: low
from_proposal: 20261105-204000.json
---

# libcurl SOCKS5 heap buffer overflow via state machine race (CVE-2023-38545)

## When it applies
- Vulnerability research on libcurl or applications embedding libcurl.
- Security audits of SOCKS5 proxy implementations.
- Post-exploitation analysis where heap corruption is suspected in curl-based applications.
- Code review of network protocol state machines where local variables control security decisions.

## Triage signals
- Crash reports from curl or libcurl-based applications showing heap corruption ("modified at X past requested size of Y") with addresses in curl's data->state.buffer region.
- Applications using CURLOPT_FOLLOWLOCATION + socks5h:// proxy + CURLOPT_BUFFERSIZE <65535 (or curl tool with --limit-rate ≤16384).
- HTTP 301/302 redirects with Location headers containing hostnames >255 characters served through SOCKS5 proxies.
- SOCKS5 proxy servers with delayed hello responses (>1 second) combined with subsequent connection requests containing overlong hostnames.

## Investigation path
1. **Understand the four exploitation prerequisites.** CVE-2023-38545 requires all four conditions to align:
   - Use of `CURLPROXY_SOCKS5_HOSTNAME` (socks5h remote resolution)
   - Negotiation buffer size <65535 (CURLOPT_BUFFERSIZE default 16384+1, or curl tool with --limit-rate ≤16384)
   - Attacker-controlled hostname exceeding 255 characters (typically via HTTP redirect Location header)
   - Delayed SOCKS5 server hello response forcing state machine re-entry
   [1264e75d75dd692c]

2. **Trace the state machine bug in socks.c do_SOCKS function.** The vulnerability stems from local variable `socks5_resolve_local` being initialized to FALSE for CURLPROXY_SOCKS5_HOSTNAME in CONNECT_SOCKS_INIT state. When hostname >255 chars, code sets `socks5_resolve_local = TRUE` to trigger local resolution. However, if SOCKS5 server delays hello response, libcurl re-enters do_SOCKS in CONNECT_SOCKS_READ state on the next invocation. The >255 check only occurs in CONNECT_SOCKS_INIT state; in CONNECT_SOCKS_READ state the check is skipped and `socks5_resolve_local` remains FALSE despite the overlong hostname. [1264e75d75dd692c]

3. **Analyze the buffer overflow primitive at CONNECT_RESOLVE_REMOTE label.** When execution reaches CONNECT_RESOLVE_REMOTE label (socks.c lines 781-911) with `socks5_resolve_local=FALSE` and hostname >255 chars, code assumes hostname ≤255 and performs `memcpy(socksreq + len, hostname, hostname_len)` where:
   - `socksreq` points to `data->state.buffer` (default 16384+1 bytes)
   - `hostname_len` can be up to 65535 bytes (max URL length)
   - Overflow writes up to 65535 bytes into 16k buffer, corrupting adjacent heap structures
   [1264e75d75dd692c]

4. **Determine buffer size for exploitability assessment.** Check CURLOPT_BUFFERSIZE configuration:
   - **libcurl default:** 16384+1 bytes (vulnerable, <65535)
   - **curl tool default:** 102400+1 bytes (NOT vulnerable, >65535)
   - **curl tool with --limit-rate:** Buffer size lowered to match rate limit; `--limit-rate 16384` makes tool vulnerable
   Source: url.c lines 1808-1811 (MAX_URL_LEN check), multi.c lines 1858-1861 (buffer allocation). [1264e75d75dd692c]

5. **Build proof-of-concept for validation.** The practical attack scenario is:
   - Attacker serves HTTP 301/302 redirect with `Location: http://<65535-char-hostname>/`
   - Victim uses curl with CURLOPT_FOLLOWLOCATION enabled + socks5h:// proxy + CURLOPT_BUFFERSIZE <65535
   - Attacker-controlled SOCKS5 proxy delays hello response by 1+ seconds
   - Second do_SOCKS invocation triggers overflow; crash at address 0x41414141 if hostname is AAAA...AAAA
   Test harness: `nc` for SOCKS5 server + perl one-liner or modified dante/privoxy for delayed hello. [1264e75d75dd692c]

6. **Audit sibling protocols and state machines for similar patterns.** Search for:
   - Local bool/flag variables controlling security decisions in state machines
   - Validation logic that assumes synchronous execution but allows asynchronous re-entry
   - Checks performed in initialization states but not in subsequent states
   Grep pattern: state machines with local variables re-initialized on each invocation but dependent logic assumes persistence across states. [1264e75d75dd692c]

7. **Assess real-world exploitability factors.** Consider:
   - **Caller configuration:** How common are CURLOPT_BUFFERSIZE overrides <65535 in production? Outside of --limit-rate, this is rare but check app-specific libcurl wrappers.
   - **IDN processing:** libidn/libidn2 may reject non-ASCII bytes, limiting attacker control over overflow data. However, most ASCII passes through, and UTF-8 multibyte sequences can be crafted.
   - **Heap layout:** Adjacent heap allocations determine impact (RCE vs. crash). Application-specific; requires dynamic analysis per target.
   - **Network requirements:** Delayed SOCKS5 response requires attacker-controlled proxy or high-latency network; difficult over low-latency networks.
   [1264e75d75dd692c]

8. **Check for in-the-wild exploitation evidence.** CVE-2023-38545 disclosed October 2023. Query:
   - SIEM logs for CURLOPT_FOLLOWLOCATION + socks5h:// traffic with redirect Location headers >255 chars
   - SOCKS5 proxy logs for delayed hello responses (>1 second) followed by overlong hostname ATYP=0x03 packets
   - Crash dumps from curl or libcurl-based applications with heap guard byte corruption messages
   [1264e75d75dd692c]

## Detection ideas
- **Pre-exploitation network detection:** Alert on HTTP redirect Location headers containing hostnames >255 characters when SOCKS5 proxy traffic is observed in the same session (requires HTTP + SOCKS5 correlation). [1264e75d75dd692c]
- **SOCKS5 traffic inspection (deep packet inspection):** Flag SOCKS5 server hello responses delayed >1 second combined with subsequent connection requests containing hostnames >255 bytes in ATYP=0x03 (domain name) packets. [1264e75d75dd692c]
- **Application crash telemetry:** Monitor for heap corruption crashes in libcurl-based applications with error messages like "modified at X past requested size of Y" and stack traces containing `Curl_dyn_addn`, `socks5_resolve_local`, or CONNECT_RESOLVE_REMOTE code paths. [1264e75d75dd692c]
- **Configuration audit:** Identify applications setting CURLOPT_BUFFERSIZE <65535 or using curl tool with --limit-rate ≤16384, prioritizing those with CURLOPT_FOLLOWLOCATION + CURLPROXY_SOCKS5_HOSTNAME. [1264e75d75dd692c]

## Response checks
- Patch to libcurl versions including fix for CVE-2023-38545 (released October 2023).
- Review all applications embedding libcurl for CURLOPT_BUFFERSIZE configuration and disable or increase buffer size if <65535.
- Audit use of CURLOPT_FOLLOWLOCATION + SOCKS5 proxies; consider disabling automatic redirects in security-sensitive contexts.
- For applications using --limit-rate with curl tool, document risk and consider alternative rate-limiting mechanisms that don't lower buffer size.
- Review SOCKS5 proxy infrastructure for anomalies: delayed responses, requests with overlong hostnames, connections from unexpected sources.

## Pitfalls
- **High CVSS does not equal high real-world risk.** CVE-2023-38545 is rated critical but requires four simultaneous conditions; real-world exploitation is constrained by caller configuration (CURLOPT_BUFFERSIZE <65535 rare outside --limit-rate) and need for attacker-controlled SOCKS5 proxy. [1264e75d75dd692c]
- **curl tool vs. libcurl library exploitability differs.** Default curl tool has 102400-byte buffer (not vulnerable); libcurl library default is 16384 (vulnerable). Assess each separately. [1264e75d75dd692c]
- **IDN processing limits but does not eliminate exploitability.** While libidn/libidn2 may reject some non-ASCII bytes, enough ASCII and UTF-8 sequences pass through to enable exploitation; do not assume IDN makes this non-exploitable. [1264e75d75dd692c]
- **Heap overflow impact is application-specific.** The 16384-byte overflow may cause crashes, limited memory corruption, or RCE depending on adjacent heap allocations in each application. Do not assume universal RCE exploitability without per-app analysis. [1264e75d75dd692c]
- **Delayed network response is weaponizable OPSEC.** When auditing protocol implementations, do not assume synchronous execution; attackers can weaponize network latency, server delays, or async event handling to manipulate state machines. [1264e75d75dd692c]
- **Heap guard bytes reveal exact overflow length.** Error messages like "modified at 16421 past requested size of 16384" indicate 16384+1 base buffer + guards; use this to reverse-engineer buffer sizes during incident response. [1264e75d75dd692c]

## Open questions
- What specific heap allocations typically follow data->state.buffer in real-world libcurl applications (e.g., PHP, Python requests, Git), and which are most useful for achieving RCE vs. crashes?
- Does IDN support meaningfully reduce exploitability in practice—can enough non-ASCII or UTF-8 multibyte sequences pass through libidn/libidn2 to craft useful ROP chains?
- How common are real deployments where CURLOPT_BUFFERSIZE is set low enough (<65535) to be exploitable, outside of --limit-rate usage? Survey of open-source projects?
- Can the state machine delay be reliably triggered over low-latency networks (<10ms RTT), or does exploitation require attacker-controlled SOCKS5 server?
- Were there any in-the-wild exploitation attempts before October 2023 disclosure, or forensic evidence suggesting pre-disclosure knowledge?
- What other protocol state machines in libcurl share this local-variable re-init pattern (FTP, HTTP/2, WebSocket, MQTT)?

## Sources
- 1264e75d75dd692c-threat: https://hackerone.com/reports/2187833