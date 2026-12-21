---
agent: hunter
version: 1
updated: '2026-12-15'
last_confirmed: '2026-12-15'
sources: 1
claims: 35
single_source_claims: 35
uncited_claims: 0
confidence: low
from_proposal: 20261212-022351.json
---

# Unauthenticated Remote Code Execution in NGINX HTTP/2: Use-After-Free and Integer Underflow

## When it applies
- NGINX deployments with HTTP/2 enabled (listen directive with 'http2' parameter) [0c457241d113ed5a-hunter].
- CVE-2026-123633: reverse-proxy configurations (proxy_pass directive) under connection slot pressure [0c457241d113ed5a-hunter].
- CVE-2026-123007: static file serving over HTTPS on 64-bit systems, broader applicability [0c457241d113ed5a-hunter].
- Both vulnerabilities allow unauthenticated remote code execution without backend application or third-party modules [0c457241d113ed5a-hunter].
- Affected versions: CVE-2026-123633 since NGINX 1.19.7 (~6 years), CVE-2026-123007 since NGINX 1.9.5 (2015, 11+ years) [0c457241d113ed5a-hunter].

## Triage signals
- NGINX worker process crashes (signal 11/SIGSEGV) when handling HTTP/2 connections, especially in reverse-proxy or static file serving configurations [0c457241d113ed5a-hunter].
- HTTP/2 connections remaining open for extended periods (>5 minutes) while sending large volumes of WINDOW_UPDATE frames (>1000 frames per connection) [0c457241d113ed5a-hunter].
- Unexpected child processes spawned by NGINX worker processes: shells (sh, bash, dash), interpreters (python, perl, php), or network utilities (nc, curl, wget) [0c457241d113ed5a-hunter].
- Memory corruption indicators in NGINX error logs: segmentation faults, assertion failures, or heap corruption messages during HTTP/2 request processing [0c457241d113ed5a-hunter].
- ASLR bypass artifacts: memory read operations or information disclosure via HTTP/2 error responses before code execution attempts [0c457241d113ed5a-hunter].

## Investigation path
1. **Exposure hunting: inventory vulnerable NGINX instances** → Query asset inventory for NGINX versions and HTTP/2 configuration *(via nginx -V output, configuration file parsing, container image manifests)* → Identify NGINX instances running versions prior to patched releases. Check for 'listen ... http2' directives in nginx.conf. Prioritize internet-facing instances. CVE-2026-123633 requires reverse-proxy config (proxy_pass); CVE-2026-123007 affects even static file serving [0c457241d113ed5a-hunter].
2. **Configuration analysis for CVE-2026-123633** → Determine reverse-proxy deployment *(via nginx.conf inspection)* → Search for 'proxy_pass' directives. Use-after-free only triggers in reverse-proxy configurations when upstream connection establishment exhausts available connection slots. Static-only deployments are not vulnerable to CVE-2026-123633 but remain vulnerable to CVE-2026-123007 [0c457241d113ed5a-hunter].
3. **Network telemetry for exploitation attempts (CVE-2026-123007)** → Hunt for excessive WINDOW_UPDATE frames *(via Packet capture, Suricata with http2 support, HTTP/2-aware proxy logs)* → Integer underflow exploitation requires inflating h2c->send_window counter by sending large number of WINDOW_UPDATE frames after canceling streams with queued data. Detect HTTP/2 connections with >1000 WINDOW_UPDATE frames in 5-minute window. Requires HTTP/2 frame-level visibility; baseline legitimate streaming applications first [0c457241d113ed5a-hunter].
4. **Process ancestry monitoring for post-exploitation** → Track unexpected child processes from NGINX workers *(via EDR, auditd with execve syscall auditing, DeviceProcessEvents)* → Alert on nginx worker processes spawning shells (sh, bash, dash, zsh), interpreters (python, perl, php), or network tools (nc, curl, wget). Legitimate CGI/FastCGI may spawn interpreters—baseline authorized activity and add exceptions [0c457241d113ed5a-hunter].
5. **Memory corruption forensics (if worker crashes observed)** → Analyze core dumps and NGINX error logs *(via Core dump analysis, error log review)* → Look for segmentation faults (SIGSEGV), heap corruption messages, or assertion failures during HTTP/2 request processing. Correlate crash timestamps with HTTP/2 connection activity. Crashes may indicate failed exploitation attempts [0c457241d113ed5a-hunter].
6. **HTTP/2 frame sequence analysis (CVE-2026-123633)** → Reconstruct attack traffic *(via Packet capture, HTTP/2 frame parser)* → Use-after-free triggered by partial HEADERS frame followed by upstream connection establishment when slots are low. Attacker sends incomplete HEADERS frame, waits for server to attempt upstream forwarding, then server closes HTTP/2 connection due to low slot availability. If GOAWAY frame creation fails, connection is freed while request processing still holds pointers [0c457241d113ed5a-hunter].
7. **HTTP/2 flow control state tracking (CVE-2026-123007)** → Monitor h2c->send_window counter behavior *(via Custom NGINX instrumentation or eBPF tracing, if available)* → Underflow occurs when stream cancellation refunds unused allowance without checking if h2c->send_window + window exceeds NGX_HTTP_V2_MAX_WINDOW. Subsequent WINDOW_UPDATE frames increase already-overflowed counter. This is difficult to observe without code instrumentation but explains the attack mechanics [0c457241d113ed5a-hunter].
8. **Proof-of-concept and exploit code monitoring** → Track internal execution of public exploits *(via GitHub clone events, build logs, network connections to known PoC repositories)* → Multiple research teams (Wiz, Ikotas Labs, Metnir, Rapid7, Xint) published details. Monitor for downloads of exploit code followed by compilation or execution against internal NGINX instances. PoCs may be used by both red teams and attackers [0c457241d113ed5a-hunter].
9. **Coordinated disclosure timeline** → Review vendor advisory and patch releases *(via F5/NGINX security advisories, CVE database)* → F5 confirmed multiple independent reports of CVE-2026-123633. Check for official patches and workaround guidance. Correlate internal exploitation indicators with public disclosure dates to assess whether attacks occurred pre- or post-disclosure [0c457241d113ed5a-hunter].

## Detection ideas
- **heuristic (medium confidence)**: Generic indicator; crashes can occur for many reasons. Useful for initial triage but requires correlation with other indicators. Check NGINX error logs for 'signal 11' or 'worker process ... exited on signal' entries [0c457241d113ed5a-hunter].
```heuristic
Monitor for unusual NGINX worker process crashes, especially when handling HTTP/2 connections. Look for core dumps or segmentation faults in NGINX error logs (signal 11/SIGSEGV) that may indicate exploitation attempts.
```
- **heuristic (medium-high confidence)**: Requires HTTP/2 frame-level visibility (packet capture, HTTP/2-aware proxy/WAF, or Suricata with http2 support). May have false positives from legitimate long-lived connections with active flow control, but high WINDOW_UPDATE volume (>1000 frames) is suspicious. Baseline normal behavior first [0c457241d113ed5a-hunter].
```heuristic
Detect HTTP/2 connections that remain open for extended periods (>5 minutes) while sending large volumes of WINDOW_UPDATE frames (>1000 frames per connection). This pattern is characteristic of CVE-2026-123007 exploitation attempts to inflate the flow control window.
```
- **heuristic (high confidence)**: Process ancestry: nginx master -> nginx worker -> unexpected executable. Effective for post-exploitation detection but misses in-process shellcode. Requires EDR or auditd with process tracking. Add exceptions for legitimate CGI/FastCGI scripts if used [0c457241d113ed5a-hunter].
```heuristic
Alert on unexpected child processes spawned by NGINX worker processes (nginx: worker process), especially shells (sh, bash, dash) or interpreters (python, perl, php) that are not part of normal CGI/FastCGI operations.
```
- **query (EQL-style, reconstructed)**: Adjust process.parent.name field based on your data source. Add exceptions for legitimate CGI scripts if used. Works in SIEM/EDR with EQL support [0c457241d113ed5a-hunter].
```query
event.category:process AND process.parent.name:nginx AND process.name:(sh OR bash OR dash OR zsh OR python* OR perl OR php OR nc OR ncat OR socat OR curl OR wget)
```
- **suricata (medium confidence)**: Requires Suricata with HTTP/2 support. Threshold tuned for 1000+ WINDOW_UPDATE frames in 5 minutes from same source. Adjust threshold based on environment; may need lower threshold for sensitive assets or higher for environments with legitimate HTTP/2-heavy applications [0c457241d113ed5a-hunter].
```suricata
alert http2 any any -> any any (msg:"Possible NGINX CVE-2026-123007 Exploit - Excessive WINDOW_UPDATE Frames"; flow:established,to_server; http2.window; threshold:type threshold, track by_src, count 1000, seconds 300; priority:1; reference:cve,2026-123007; classtype:attempted-admin; sid:9000001; rev:1;)
```
- **kql (high confidence)**: Microsoft Defender for Endpoint query. Baseline expected child processes first; some NGINX configurations legitimately spawn interpreters for FastCGI/CGI [0c457241d113ed5a-hunter].
```kql
DeviceProcessEvents
| where InitiatingProcessFileName =~ "nginx"
| where FileName in~ ("sh", "bash", "dash", "zsh", "python", "python3", "perl", "php", "nc", "ncat", "netcat", "socat", "curl", "wget")
| where InitiatingProcessCommandLine contains "worker process"
| project Timestamp, DeviceName, InitiatingProcessCommandLine, FileName, ProcessCommandLine, AccountName
```
- **spl (high confidence)**: Splunk query using Linux audit logs. Requires auditd with execve syscall auditing enabled. Filter known-good CGI activity [0c457241d113ed5a-hunter].
```spl
index=linux sourcetype=linux:audit (type=EXECVE OR type=SYSCALL) AND parent_process_name=nginx AND (process_name IN (sh, bash, dash, zsh, python*, perl, php, nc, ncat, netcat, socat, curl, wget))
| stats count by host, process_name, process_cmdline, parent_process_cmdline, user
| where count > 0
```

## Pitfalls
- To catch memory corruption exploitation in NGINX, monitor for worker process crashes (SIGSEGV) and unexpected child processes spawned by nginx workers; these are generic but high-confidence indicators when NGINX should not spawn shells or interpreters. Baseline legitimate CGI/FastCGI activity first [0c457241d113ed5a-hunter].
- CVE-2026-123007 requires sending large volumes of WINDOW_UPDATE frames; hunt for HTTP/2 connections with >1000 WINDOW_UPDATE frames in <5 minutes. This requires HTTP/2 frame visibility (packet capture, HTTP/2-aware proxy logs, or Suricata with http2 support). Baseline normal streaming application behavior before alerting [0c457241d113ed5a-hunter].
- For exposure hunting on memory corruption RCEs in web servers: start with vendor advisory to identify affected versions and required configuration (here: NGINX with HTTP/2 enabled), query asset inventory for those versions, check nginx.conf or 'nginx -V' output for 'http2' directive, prioritize internet-facing instances, then hunt for exploitation indicators only on confirmed-vulnerable hosts [0c457241d113ed5a-hunter].
- AI-assisted vulnerability discovery is compressing time-to-discovery: multiple independent teams (Wiz with Gemini 4 Carbon and ChatGPT 5.6 Sol, plus Ikotas Labs, Metnir, Rapid7, Xint) found these decades-old bugs simultaneously. When memory-corruption CVEs drop for widely deployed software, assume exploit development timeline is shorter than historical norms and prioritize rapid patch deployment [0c457241d113ed5a-hunter].
- Use-after-free exploitation often requires specific resource exhaustion conditions (here: low connection slots during reverse-proxy operation). Check if attacker can influence resource consumption to trigger the vulnerable code path—not all installations with the vulnerable version are equally exploitable. CVE-2026-123633 needs reverse-proxy config and low connection slots; CVE-2026-123007 works on static file serving with HTTPS [0c457241d113ed5a-hunter].
- Integer underflow in unsigned arithmetic is a classic bounds-check bypass: 'if (x > MAX - current)' fails when current > MAX because subtraction wraps to large positive value. When reconstructing exploits from prose, look for flow control counters, refunds/rollbacks without bounds checks, and unsigned-to-signed conversions that turn large values negative [0c457241d113ed5a-hunter].
- For NGINX specifically: CVE-2026-123633 needs reverse-proxy config and low connection slots; CVE-2026-123007 works on static file serving with HTTPS. Triage exposure based on configuration, not just version. Query 'nginx -V' output or config files for 'proxy_pass' (reverse-proxy) vs serving static content, and 'listen ... http2' directives [0c457241d113ed5a-hunter].
- CDNs and WAFs that terminate HTTP/2 before it reaches origin NGINX may partially mitigate by not reflecting exact frame-level payloads to the backend. Document this deployment-specific blind spot when testing rules [0c457241d113ed5a-hunter].
- For use-after-free hunt logic: look for state transitions (like starting a new request via ngx_http_v2_create_stream) that increment processing counters but forget to remove the object from an idle/reusable list (ngx_reusable_connection). The bug pattern is 'missing list removal' rather than 'invalid free' [0c457241d113ed5a-hunter].

## Sources
- 0c457241d113ed5a-hunter: https://www.wiz.io/blog/nginx-http2-rce-vulnerabilities