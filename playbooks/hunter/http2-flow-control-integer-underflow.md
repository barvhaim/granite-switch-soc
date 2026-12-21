---
agent: hunter
version: 1
updated: '2026-12-15'
last_confirmed: '2026-12-15'
sources: 1
claims: 35
single_source_claims: 31
uncited_claims: 4
confidence: low
from_proposal: 20261212-035503.json
---

# CVE-2026-123007: HTTP/2 flow-control integer underflow in nginx leading to memory corruption and RCE

## When it applies
- nginx servers with HTTP/2 enabled, running versions 1.31.0-1.31.8, 1.9.5-1.30.6, or NGINX Plus R34-R36 and 37.x [7ad3ffcc76c72dde-hunter].
- Linux/amd64 systems with avx512f and avx512vl CPU features (required for glibc EVEX memcpy exploitation path) [7ad3ffcc76c72dde-hunter].
- Exploitation requires ~128GB of HTTP/2 traffic within connection lifetime (default 1 hour), limiting practical exploitation to networks >300Mbit/s [7ad3ffcc76c72dde-hunter].

## Triage signals
- HTTP/2 connections transmitting >100GB plaintext data within connection lifetime (1 hour default). Calculate plaintext volume from TLS session, not wire bytes [7ad3ffcc76c72dde-hunter].
- HTTP/2 WINDOW_UPDATE frames on stream 0 (connection-level) with increment 0x7FFFFFFF (2147483647) repeated >1000 times in single connection. Requires HTTP/2 frame inspection before TLS [7ad3ffcc76c72dde-hunter].
- nginx worker process crashes with segmentation fault (signal 11). Unsuccessful exploitation or wrong glibc implementation will crash worker. Successful exploitation may not crash [7ad3ffcc76c72dde-hunter].
- Unexpected child processes spawned by nginx workers (system() invocation indicates successful RCE) [7ad3ffcc76c72dde-hunter].

## Investigation path
1. **nginx 1.31.8 Docker image with HTTP/2 and TLS enabled** → Static code analysis of HTTP/2 flow-control implementation *(via nginx source code (src/http/v2/))* → Connection send_window stored as unsigned size_t but must never exceed 2^31-1 per HTTP/2 spec; stream counters are signed ssize_t to allow temporary negative values from SETTINGS changes [7ad3ffcc76c72dde-hunter].
2. **ngx_http_v2_filter_cleanup() request cleanup handler** → Trace credit restoration logic for cancelled queued DATA frames *(via Source code analysis of frame queue cleanup)* → When unstarted DATA frames are removed during request cleanup, their reserved credit is restored to h2c->send_window without checking if result exceeds MAX (0x7FFFFFFF), allowing connection window to reach invalid states like 0x80000570 [7ad3ffcc76c72dde-hunter].
3. **SETTINGS frame with increased INITIAL_WINDOW_SIZE** → Test stream window adjustment with streams already at MAX-1 *(via ngx_http_v2_adjust_windows() implementation)* → nginx terminates individual streams with RST_STREAM when adjustment would exceed MAX but continues using the connection (RFC violation; should close entire connection). This allows maintaining excessive connection credit while still able to send frames [7ad3ffcc76c72dde-hunter].
4. **Connection with h2c->send_window > MAX** → Send connection WINDOW_UPDATE and examine validation logic *(via ngx_http_v2_state_window_update() at unsigned subtraction check)* → Check 'window > NGX_HTTP_V2_MAX_WINDOW - h2c->send_window' underflows when send_window already exceeds MAX. For R excess bytes, subtraction wraps to 2^64-R instead of negative value, allowing further increments to pass validation [7ad3ffcc76c72dde-hunter].
5. **Excessive connection credit raised to 2^63 or higher via repeated WINDOW_UPDATE** → Create response on stream with available credit and trace buffer creation *(via ngx_http_v2_send_chain() conversion to signed off_t)* → Connection credit cast to signed off_t limit becomes negative (2^64-d → -d on 64-bit), propagates through frame_size calculation, causes ngx_http_v2_filter_get_shadow() to create buffer with last pointer before pos pointer (chunk->last = chunk->pos + size where size is negative) [7ad3ffcc76c72dde-hunter].
6. **Invalid buffer with last < pos in TLS output chain** → Trace buffer gathering in ngx_ssl_send_chain() *(via TLS buffering code calculating size = in->buf->last - in->buf->pos)* → Negative signed size passes both reduction checks, gets cast to size_t for memcpy becoming 2^64-d. This triggers out-of-bounds read/write in glibc EVEX/YMM memcpy implementation [7ad3ffcc76c72dde-hunter].
7. **glibc 2.41 EVEX memcpy implementation with length 2^64-d** → Reverse-engineer assembly at memmove-vec-unaligned-erms.S backward-copy branch *(via x86-64 assembly analysis and CPU register tracing)* → Cursor calculation 'leaq (VEC_SIZE*-4 + -1)(%rdi, %rdx), %rcx' wraps at 64-bit boundary: align_down_32((D+n-129) mod 2^64) = align_down_32(D-d-129). Cursor starts below destination, loop exits after limited iterations instead of faulting, enabling constrained out-of-bounds read/write [7ad3ffcc76c72dde-hunter].
8. **Constrained read primitive from memory preceding response buffer** → Trigger oversized copy, observe backward offset update, request subsequent DATA frames *(via HTTP/2 DATA frame contents after 'offset += rest' with rest=(2^64-d))* → Offset moves backward by d bytes, subsequent shadow buffer at new offset leaks d bytes before original response including heap pointers and library addresses, defeating ASLR [7ad3ffcc76c72dde-hunter].
9. **Disclosed heap and glibc addresses** → Craft heap layout to position attacker-controlled request data near vulnerable object; use write primitive to overwrite function pointer callback *(via Heap grooming and request-pool cleanup callback overwrite)* → Forge nginx request/response objects to leak glibc ELF metadata, resolve system() address, overwrite request-pool cleanup callback to invoke attacker command as nginx worker [7ad3ffcc76c72dde-hunter].

## Detection ideas
- **Heuristic (reconstructed)**: Exploitation requires ~119GB plaintext (128GB wire). Network <300Mbit/s cannot succeed within 1-hour timeout. FP risk: legitimate large file downloads over HTTP/2; baseline CDN and media streaming traffic first [7ad3ffcc76c72dde-hunter].
```heuristic
Alert on HTTP/2 connections transmitting >100GB plaintext data within connection lifetime (1 hour default). Calculate plaintext volume from TLS session, not wire bytes. Requires deep packet inspection or TLS interception.
```
- **Heuristic (reconstructed)**: Attacker needs ~2^32 maximum-increment WINDOW_UPDATE frames to amplify underflow to exploitable range. Legitimate clients rarely send connection updates; stream-level updates are more common. High-confidence indicator but requires pre-TLS visibility or endpoint agent [7ad3ffcc76c72dde-hunter].
```heuristic
Detect HTTP/2 WINDOW_UPDATE frames on stream 0 (connection-level) with increment 0x7FFFFFFF (2147483647) repeated >1000 times in single connection. Requires HTTP/2 frame inspection before TLS.
```
- **KQL (reconstructed)**: Hunt for unexpected child processes spawned by nginx workers. Exploitation invokes system() with attacker command. Baseline legitimate nginx worker children first (rare but possible in modules). Better paired with EDR process tree telemetry [7ad3ffcc76c72dde-hunter].
```kql
SecurityEvent
| where EventID == 1 // Process creation
| where ProcessCommandLine contains "nginx" and ProcessCommandLine contains "worker process"
| join kind=inner (SecurityEvent | where EventID == 4688) on Computer
| where ParentProcessName endswith "nginx.exe" or ParentProcessName endswith "nginx"
| where ProcessCommandLine !contains "nginx"
| project TimeGenerated, Computer, ProcessCommandLine, ParentProcessName
```
- **Sigma (reconstructed)**: Unsuccessful exploitation or wrong glibc implementation will crash worker. Successful exploitation may not crash. Correlate with network volume or HTTP/2 WINDOW_UPDATE anomalies for higher confidence [7ad3ffcc76c72dde-hunter].
```sigma
title: NGINX Worker Process Crash - Potential CVE-2026-123007
description: Detects nginx worker crashes that may indicate memory corruption from HTTP/2 integer underflow exploitation attempts
status: experimental
logsource:
  product: linux
  service: syslog
detection:
  selection:
    message|contains:
      - 'nginx: worker process'
      - 'segmentation fault'
      - 'signal 11'
  condition: selection
falsepositives:
  - Legitimate crashes from other bugs or misconfigurations
level: medium
```
- **Suricata (reconstructed)**: Requires Suricata with HTTP/2 frame inspection. Threshold tuned for 500 connection updates per minute; adjust based on environment. Will not trigger if attacker spreads updates over longer period within 1-hour connection lifetime [7ad3ffcc76c72dde-hunter].
```suricata
alert http2 any any -> any any (msg:"HTTP/2 Excessive Connection WINDOW_UPDATE - Possible CVE-2026-123007"; http2.window_update; threshold: type both, track by_src, count 500, seconds 60; sid:1000001; rev:1;)
```

## Pitfalls
- Integer underflows in protocol credit/window accounting are exploitable even when wrapped value remains in-range for storage type; track invariant violations (MAX exceeded) not just type overflow [7ad3ffcc76c72dde-hunter].
- When hunting CVE-2026-123007, prioritize network flow anomalies (>100GB single HTTP/2 connection) over log-based crashes; successful exploitation may not crash, and volume is more reliable pre-TLS [7ad3ffcc76c72dde-hunter].
- Exploitation requiring extreme traffic (128GB) is still viable on fast internal networks (>300Mbit/s within 1-hour window); do not dismiss high-bandwidth attacks as impractical for LAN/datacenter threats [7ad3ffcc76c72dde-hunter].
- For exposure hunting: enumerate nginx with http2 on directive in configs, check version against 1.9.5-1.30.6 or 1.31.0-1.31.8, verify TLS enabled, prioritize Internet-facing over internal (bandwidth constraint) [7ad3ffcc76c72dde-hunter].
- When reconstructing HTTP/2 protocol attacks, examine both per-stream and connection-level flow control; this vulnerability chains stream closure (RST_STREAM) with connection credit corruption [7ad3ffcc76c72dde-hunter].
- Unsigned-to-signed type conversions in length calculations are critical checkpoints; cast of excessive unsigned to signed off_t is where invalid credit becomes negative length, hunt similar patterns [7ad3ffcc76c72dde-hunter].
- Baseline legitimate nginx worker child processes and large HTTP/2 downloads before deploying hunts; media streaming, software updates, and backup traffic can mimic attack volume without context [7ad3ffcc76c72dde-hunter].
- Check glibc source path 'sysdeps/x86_64/multiarch/memmove-vec-unaligned-erms.S' for EVEX memcpy - specific file to audit if reconstructing exploit in lab or building YARA on disk artifacts [7ad3ffcc76c72dde-hunter].
- 'Transport backpressure (slow reading)' is the mechanism to keep DATA frames queued during cleanup - actionable network behavior: detect HTTP/2 clients with large WINDOW_UPDATE but minimal ACKs at TCP layer [7ad3ffcc76c72dde-hunter].
- Exploitation window timing: 2-17 minutes depending on bandwidth for 128GB transfer - sets threshold for connection-duration alerting (connections >2min with high throughput) [7ad3ffcc76c72dde-hunter].

## Sources
- 7ad3ffcc76c72dde-hunter: https://www.rapid7.com/blog/post/ve-cve-2026-123007-critical-nginx-http-2-integer-underflow-leads-to-rce-fixed/
