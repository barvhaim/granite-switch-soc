---
agent: vuln
version: 1
updated: '2026-12-15'
last_confirmed: '2026-12-15'
sources: 2
claims: 51
single_source_claims: 35
uncited_claims: 15
confidence: medium
from_proposal: 20261130-042904.json
---

# HTTP/2 Flow-Control Integer Accounting Bugs Leading to Memory Corruption

## When it applies
- HTTP/2 server implementations with flow-control window management (nginx, Apache, IIS, H2O, Envoy, Caddy, Traefik)
- Any protocol stack with credit-based flow control using integer counters (QUIC, SCTP, TCP window management)
- Code that tracks quotas, limits, or reservations where restoration/cleanup can exceed protocol maximums
- Systems with signed/unsigned conversions in size calculations passed to memory operations

## Root cause pattern
HTTP/2 flow control uses integer counters (connection and stream send/receive windows) to enforce the protocol's 2^31-1 byte maximum. Vulnerabilities arise when:

1. **Credit restoration without upper-bound checks:** When streams are canceled or reset, cleanup code restores reserved credit to the connection window without checking if the addition would exceed the protocol maximum. If restoration happens after the stream is already above normal limits (via SETTINGS manipulation), the connection window can be inflated beyond 2^31-1. [7ad3ffcc76c72dde-vuln]

2. **Unsigned subtraction wraparound in validation:** Validation checks of the form `window > MAX - send_window` perform unsigned subtraction. If `send_window` already exceeds MAX (from improper restoration), the subtraction wraps to a large positive value (~2^64 - offset), allowing further WINDOW_UPDATE increments to pass validation and amplify the counter into the 2^63+ range. [7ad3ffcc76c72dde-vuln]

3. **Signed/unsigned cast confusion:** The excessive unsigned counter (e.g., 2^64 - d) is later cast to a signed type (`off_t`, `ssize_t`) for size calculations, becoming a large negative value. This negative value bypasses checks written to cap large *positive* sizes, then re-expands when cast back to unsigned in lower-layer APIs (memcpy, memmove, TLS send), causing out-of-bounds memory access. [7ad3ffcc76c72dde-vuln]

Key indicators:
- Flow-control counters are updated in cleanup/error paths (stream reset, session teardown, settings changes)
- Protocol maximum enforcement uses unsigned arithmetic for validation
- Size calculations derive from counter values and are passed through signed/unsigned type conversions
- Memory operations (copy, send, allocate) receive sizes computed from these counters

## Investigation path

### Finding flow-control accounting bugs
1. **Map all paths that modify flow-control counters.** Identify every place that increments or decrements connection/stream send/receive windows: WINDOW_UPDATE handler, DATA frame send/receive, SETTINGS changes, stream reset, session cleanup. [7ad3ffcc76c72dde-vuln]
2. **Audit credit restoration in cleanup.** Trace what happens to reserved window space when a stream is canceled, reset, or never starts sending. Check if restoration logic can push the connection window above the protocol maximum (2^31-1 for HTTP/2). Look for restoration that happens after error conditions or abnormal state transitions. [7ad3ffcc76c72dde-vuln]
3. **Check validation arithmetic type.** For each check that enforces the protocol maximum, verify the types involved. If the counter is unsigned and validation uses subtraction (`MAX - counter`), check whether the subtraction can wrap when `counter > MAX`. [7ad3ffcc76c72dde-vuln]
4. **Trace signed/unsigned conversions in size paths.** Follow the data flow from flow-control counters to memory operations. Look for casts between unsigned (size_t, uint64_t) and signed (off_t, ssize_t, int) types. Check whether negative values from signed types can bypass size checks, then re-expand to large unsigned values in downstream code. [7ad3ffcc76c72dde-vuln]
5. **Identify state transitions that keep sessions alive.** Look for cases where a stream-level error (SETTINGS overflow, invalid state) triggers stream termination (RST_STREAM) but allows the connection to continue. If cleanup runs on a live connection, it can corrupt shared state. [7ad3ffcc76c72dde-vuln]
6. **Build test cases with manipulation sequences.** Craft HTTP/2 frame sequences that:
   - Send SETTINGS_INITIAL_WINDOW_SIZE increase that would overflow stream MAX, triggering RST_STREAM but keeping connection open
   - Send multiple WINDOW_UPDATE frames after `send_window > MAX` to amplify via wraparound validation
   - Queue DATA frames, then cancel them to trigger restoration during cleanup
   - Observe whether connection window exceeds 2^31-1 and whether subsequent sends corrupt memory [7ad3ffcc76c72dde-vuln]
7. **Test with sanitizers and controlled heap layout.** Compile the server with AddressSanitizer and send crafted frame sequences. Monitor for out-of-bounds reads/writes in send chain or buffer management. For exploitation assessment, examine which memory regions are reachable with the corrupted size. [7ad3ffcc76c72dde-vuln]

### Variant hunting in HTTP/2 stacks
8. **Enumerate sibling implementations.** If nginx has this bug, audit Apache httpd (mod_h2), H2O, Envoy, Caddy, IIS, and other HTTP/2 servers for similar patterns in flow-control accounting. [04e49dcbdb745733-vuln]
9. **Check HTTP/3 and QUIC.** HTTP/3 uses QUIC streams with similar flow-control mechanisms. If HTTP/2 has credit restoration bugs, check whether QUIC stream cancellation or connection migration has analogous issues. [04e49dcbdb745733-vuln]
10. **Audit protocol parsers with similar accounting.** SCTP, AMQP, MQTT, and other protocols with credit-based flow control may have similar integer accounting bugs. Look for quota restoration in error paths and unsigned arithmetic in limit checks. [04e49dcbdb745733-vuln]

## Exploitability and impact

### CVE-2026-123007 (nginx HTTP/2)
An integer underflow in nginx's HTTP/2 flow-control accounting allows unauthenticated RCE. By canceling queued DATA frames and sending WINDOW_UPDATE to a connection with `send_window > MAX`, attackers inflate the counter beyond 2^31-1. The excessive unsigned value is cast to signed `off_t`, becoming negative, which bypasses size checks. When passed to memcpy via TLS send, the negative size re-expands to ~2^64, triggering glibc EVEX memcpy backward-copy address wraparound. This provides a constrained out-of-bounds read/write primitive (~128 bytes) usable for heap layout manipulation, pointer disclosure, and callback redirection. [7ad3ffcc76c72dde-vuln]

**Attack requirements:**
- HTTP/2 enabled on server (default in modern nginx with TLS)
- Sustained high-bandwidth connection (~128GB over 2-17 minutes depending on link speed) [04e49dcbdb745733-vuln]
- x86-64 with avx512f/avx512vl CPU features (determines glibc memcpy IFUNC resolution to vulnerable EVEX/YMM path) [04e49dcbdb745733-vuln]
- ASLR bypass (provided by the memory disclosure primitive) [04e49dcbdb745733-vuln]

**Exploitation demonstrated:**
- Wiz Research: RCE on nginx 1.31.7/1.31.8 64-bit with TLS
- Xint: RCE over public internet, chained with Linux SCTP kernel bug for container escape and root
- Rapid7: PoC requires ~300 Mbit/s sustained bandwidth, specific glibc and CPU features [04e49dcbdb745733-vuln]

**Affected versions:** nginx 1.9.5 (September 2015) through 1.31.8; NGINX Plus R34-R37.x [04e49dcbdb745733-vuln]

## Variant hypotheses
- **Other nginx protocol handlers:** Four additional CVEs were found during variant analysis: CVE-2026-123633 (HTTP/2 + low worker_connections), CVE-2026-123634 (resolver with variables), CVE-2026-121810 (HTTP/3), CVE-2026-113425 (mail proxy). When a flow-control bug is found, audit sibling protocol implementations in the same codebase. [04e49dcbdb745733-vuln]
- **Other HTTP/2 servers:** Check Apache httpd mod_h2, H2O, Envoy, Caddy, IIS, and other HTTP/2 implementations for similar credit restoration and validation patterns. [04e49dcbdb745733-vuln]
- **QUIC and HTTP/3:** QUIC has stream-level and connection-level flow control with similar accounting. Check whether stream cancellation or connection migration can inflate windows beyond protocol limits. [04e49dcbdb745733-vuln]
- **Other glibc memcpy/memmove callsites:** The glibc EVEX memcpy backward-copy wraparound is a general issue. Find other places where size calculations can underflow to large unsigned values and reach memcpy/memmove. [7ad3ffcc76c72dde-vuln]

## Detection ideas
- **Monitor HTTP/2 connection bandwidth and duration.** Alert on sustained high-throughput HTTP/2 connections (>300 Mbit/s) lasting close to connection timeout limits (default 1 hour in nginx). Normal web traffic rarely sustains this bandwidth on a single connection. [04e49dcbdb745733-vuln]
- **Track HTTP/2 control frame ratios.** Exploitation requires many WINDOW_UPDATE and SETTINGS frames relative to DATA frames. Baseline normal frame-type distributions, then alert on connections with high control-frame-to-data-frame ratios. [7ad3ffcc76c72dde-vuln]
- **Correlate with process behavior.** HTTP/2 control frames don't appear in access logs, so clean logs don't rule out exploitation. Monitor worker processes for abnormal exits, core dumps, or unexpected child process spawns. [04e49dcbdb745733-vuln]
- **Fingerprint TLS ALPN.** Check TLS handshakes for `ALPN protocol: h2` to identify HTTP/2 listeners. Correlate with connection metrics to find high-bandwidth h2 connections. [04e49dcbdb745733-vuln]

## Pitfalls
- **Don't assume protocol maximums are enforced everywhere.** A check in the increment path doesn't protect against restoration paths that add to the counter. Audit *all* code that modifies flow-control state, not just the obvious handlers. [7ad3ffcc76c72dde-vuln]
- **Unsigned subtraction is not safe for bounds checking.** The pattern `if (value > MAX - current)` wraps when `current > MAX`, allowing values to pass that should be rejected. Use signed arithmetic or explicit pre-checks (`current > MAX || value > MAX - current`). [7ad3ffcc76c72dde-vuln]
- **Signed/unsigned casts hide size bugs.** A negative signed value bypasses checks written for large positive sizes, then re-expands in unsigned APIs. Trace the full data flow across type boundaries. [7ad3ffcc76c72dde-vuln]
- **Exploitation may require specific environments.** The nginx bug requires avx512 CPU features and high bandwidth, limiting real-world reach. But the bug is real, and attackers can target specific cloud environments (AWS c7i, GCP C3, Azure Fv2) where these conditions are met. [04e49dcbdb745733-vuln]
- **HTTP/2 control frames are invisible in access logs.** Normal log analysis won't detect exploitation attempts. Use protocol-aware monitoring (frame-type telemetry, TLS session inspection) or process behavior (crashes, abnormal exits). [04e49dcbdb745733-vuln]

## Takeaways
- When auditing flow-control implementations, trace every path that modifies window counters, especially cleanup and error paths. Check if restoration can exceed protocol maximums, and whether validation arithmetic can wrap when counters are already above limits. [7ad3ffcc76c72dde-vuln]
- If a protocol enforces a maximum smaller than the counter's type range (e.g., 2^31-1 in a size_t), validate *both* increment and restoration against that maximum. The invariant must hold across all state transitions, not just normal increments. [7ad3ffcc76c72dde-vuln]
- To find variants of HTTP/2 flow-control bugs, grep for `send_window`, `recv_window`, `WINDOW_UPDATE`, `SETTINGS_INITIAL_WINDOW_SIZE`, and stream reset/cleanup functions. Check whether credit restoration happens without re-checking protocol limits. [7ad3ffcc76c72dde-vuln]
- When a size calculation involves signed/unsigned conversions, trace the full path: check if negative signed values can bypass size checks, then verify what happens when those values are cast back to unsigned in lower-layer APIs (memcpy, allocate, send). [7ad3ffcc76c72dde-vuln]
- For exploitation assessment, don't just count the memcpy size—check which memcpy implementation the system resolves to (glibc IFUNC, CPU features) and whether that implementation has unexpected behavior with extreme sizes. Test with sanitizers and examine assembly. [7ad3ffcc76c72dde-vuln, 04e49dcbdb745733-vuln]
- In variant analysis, sibling protocol handlers in the same codebase often share the same bug patterns. When nginx HTTP/2 had flow-control bugs, four additional CVEs emerged in HTTP/3, resolver, and mail proxy code. [04e49dcbdb745733-vuln]

## Sources
- 7ad3ffcc76c72dde-vuln: https://www.rapid7.com/blog/post/ve-cve-2026-123007-critical-nginx-http-2-integer-underflow-leads-to-rce-fixed/ (CVE-2026-123007: nginx HTTP/2 integer underflow via flow-control manipulation, RCE via glibc memcpy wraparound)
- 04e49dcbdb745733-vuln: https://thehackernews.com/2026/11/10-year-old-nginx-http2-flaw-lets.html (CVE-2026-123007 and four related CVEs, 10-year-old nginx HTTP/2 bug, unauthenticated RCE, public PoC, container escape chain)