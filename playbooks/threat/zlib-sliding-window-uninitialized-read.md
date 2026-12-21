---
agent: threat
version: 1
updated: '2026-12-15'
last_confirmed: '2026-12-15'
sources: 1
claims: 73
single_source_claims: 23
uncited_claims: 50
confidence: low
from_proposal: 20261211-134412.json
---

# zlib and fork sliding-window back-reference validation: uninitialized heap disclosure

## When it applies
- Vulnerability research on compression/decompression libraries (zlib, zlib-ng, chromium-zlib, cloudflare-zlib, apple-zlib).
- Security audits of optimized inflate/deflate fast-paths in compression code.
- Exploitation analysis where heap disclosure or uninitialized memory reads are suspected in compression operations.
- Incident response involving WebSocket permessage-deflate, HTTP compression, or any network protocol using DEFLATE.
- Allocator hardening validation when migrating from malloc to typed allocators or zero-on-free mechanisms.

## Triage signals
- WebSocket connections using permessage-deflate (RFC 7692) returning unexpected data to JavaScript, especially cross-origin HTTP responses, cookies, or network buffers. [53b3538801cd82fa]
- Memory sanitizer (MSan) reports of uninitialized reads in zlib inflate paths, particularly in optimized fast-path functions like inflate_fast or zopt_inffast. [53b3538801cd82fa]
- DEFLATE streams with back-references where distance approaches maximum window size (32768) immediately after partial window initialization. [53b3538801cd82fa]
- Compression library crashes or anomalies triggered by sequences of small output buffers (<=4KB) followed by large back-references. [53b3538801cd82fa]
- Allocator changes in zlib forks (reverting zero-init, switching to typed allocators) in release notes or commit history. [53b3538801cd82fa]

## Investigation path
1. **Understand the sliding-window back-reference validation bug class.** zlib and forks use a 32KB sliding window to hold recently decompressed data for back-references (copy-from-earlier-output). The window is allocated lazily on first inflate() call. The vulnerability occurs when optimized fast-paths validate back-references against allocated window size (`wsize`) but not initialized window bytes (`whave`), allowing out-of-bounds reads into uninitialized heap when distance exceeds initialized bytes. [53b3538801cd82fa]

2. **For CVE-2026-28920 (apple-zlib), trace the specific validation bypass.** In apple-zlib's AddOn/zopt_inffast.c (introduced in zlib-91, Sept 2023):
   - Normal path checks `match_pos < win_top` where `match_pos = win_base + (win_size - win_distance)`
   - Algebraic simplification: `win_base + win_size - win_distance < win_base + win_size` reduces to `win_distance > win_size`
   - This check ensures distance doesn't exceed allocated window, but crucially **never validates `win_distance <= state->whave`** (initialized bytes)
   - When back-reference has distance=32768 (max window size) but only 4KB initialized (`whave=4096`), the check passes but reads from uninitialized heap
   [53b3538801cd82fa]

3. **Reconstruct exploitation conditions using ZForge or manual DEFLATE construction.** To trigger CVE-2026-28920:
   - **Phase 1 (window allocation):** Send 4097 literals to allocate 32KB window via malloc with only 4096 bytes initialized. Use small output buffer (4KB) to force partial write.
   - **Phase 2 (uninitialized read):** Send 15 back-references with distance=32768, length=258. With 1-byte output buffer in second inflate() call, each back-ref copies 258 bytes starting at offset 4097, reading 3,870 bytes total from uninitialized heap.
   
   ZForge Python API example:
   ```python
   stream = ZForge.literal([0x41] * 4097)  # Allocate window with 4KB init
   for _ in range(15):
       stream += ZForge.backref(length=258, distance=32768)  # Leak uninit heap
   ```
   [53b3538801cd82fa]

4. **Identify remote attack vectors with matching buffer sizes.** The bug requires specific output buffer sizes to trigger (<=4KB for apple-zlib). Pivot to real-world call sites:
   - **Safari WebSocket permessage-deflate:** Uses 4KB initial output buffer in NetworkProcess, exact match for exploitation condition
   - **HTTP compression:** Check server-side zlib calls with small streaming buffers
   - **File format parsers:** PNG, ZIP, GZIP decompressors with chunked output
   
   When you find a 4KB (or smaller) output buffer in a context where attacker controls compressed input AND decompressed output is returned to attacker, treat it as high-risk remote vector. [53b3538801cd82fa]

5. **Analyze allocator behavior and zero-initialization changes.** For apple-zlib, the exploitation window opened due to two allocator changes:
   - **zlib-91 (Sept 2023):** Reverted zcalloc() from zero-initialization (zlib-61.20.1, 2015) back to unzeroed malloc, same release that introduced buggy AddOn/zopt_inffast.c
   - **zlib-100 (Oct 2025):** Switched to `malloc_type_malloc` with generic byte-buffer type_id; xzone_malloc skips zero-on-free for 32KB allocations
   
   When auditing zlib forks, trace allocator wrapper history:
   ```bash
   git log --all --oneline -- */zcalloc.c */zutil.c
   git diff zlib-61.20.1..zlib-91 -- zcalloc.c
   ```
   Look for commits that remove zero-init or change allocator types. If a fork removes zero-init, **re-audit all code that previously relied on zeroed allocations**. [53b3538801cd82fa]

6. **Hunt for similar bugs in other zlib forks and optimized paths.** Check chromium-zlib, cloudflare-zlib, zlib-ng, zlib-rs for:
   - Optimized inflate_fast or similar fast-path implementations
   - Back-reference validation checks that compare against `wsize` but not `whave`
   - Algebraic simplification of bounds checks where initialized-size variable cancels out
   
   Audit pattern:
   ```c
   // VULNERABLE: checks distance vs allocated size, not initialized size
   if (distance > state->wsize) { /* error */ }
   // SAFE: checks distance vs initialized bytes
   if (distance > state->whave) { /* error */ }
   ```
   [53b3538801cd82fa]

7. **Test with memory sanitizers and controlled allocation patterns.** To verify uninitialized-read bugs:
   - Build zlib fork with MSan (Memory Sanitizer) + ASAN + UBSAN
   - Control allocation pattern: force lazy window allocation with small first inflate() call, then trigger read on subsequent call with 1-byte output
   - For apple-zlib: 4KB first call + 1-byte second call maximizes uninitialized region (28KB)
   - MSan will report uninitialized reads at the exact copy site; ASAN may miss if read is in-bounds within allocated region
   [53b3538801cd82fa]

8. **Understand Memory Integrity Enforcement (MIE/EMTE) bypass.** CVE-2026-28920 bypasses Apple's Memory Integrity Enforcement because:
   - MIE tags heap allocations and validates tag on every load/store
   - The 32KB window is validly allocated and tagged
   - Reading uninitialized bytes **within the same 32KB allocation** does not cross tag boundaries
   - MIE prevents use-after-free and buffer overflows, but NOT in-bounds reads of uninitialized memory
   
   When assessing MIE-protected platforms, uninitialized-memory bugs bypass MIE if the read stays within the validly-tagged allocation. [53b3538801cd82fa]

9. **Correlate with real-world WebSocket exploitation.** For Safari WebSocket exploitation of CVE-2026-28920:
   - Attacker hosts WebSocket server and serves compressed message via permessage-deflate
   - Compressed message contains crafted DEFLATE stream (4097 literals + 15 back-refs with distance=32768)
   - Safari NetworkProcess decompresses using 4KB initial buffer, triggering uninitialized read
   - Leaked heap contains cross-origin HTTP responses, cookies, authentication tokens from other network operations in NetworkProcess
   - JavaScript receives leaked data directly via WebSocket `onmessage` callback
   
   When investigating WebSocket anomalies, check for:
   - Compressed messages with unusual back-reference patterns (high distance values)
   - WebSocket message payloads containing unexpected cross-origin data
   - Network telemetry showing same NetworkProcess handling multiple domains before WebSocket leak
   [53b3538801cd82fa]

10. **Validate patch and develop regression tests.** Apple's patch (commit 3dbd1140 in iOS 26.5 / macOS 26.5) replaced:
    ```c
    // BEFORE (vulnerable)
    if (match_pos < win_top) { /* copy */ }
    // AFTER (fixed)
    if (win_distance > state->whave) { /* error */ } else { /* copy */ }
    ```
    Test regression by running original PoC against patched version; MSan should report no uninitialized reads. [53b3538801cd82fa]

## Detection ideas
- **DEFLATE back-reference anomaly detection:** Monitor for DEFLATE streams with back-references where distance approaches or equals maximum window size (>=28KB) immediately after partial window initialization (output <8KB). Flag sequences with small initial output followed by large-distance back-references. [53b3538801cd82fa]
- **WebSocket permessage-deflate inspection:** For WebSocket connections using permessage-deflate, alert on compressed messages that decompress to include cross-origin HTTP response fragments, cookies, or authentication tokens that do not match the WebSocket origin. [53b3538801cd82fa]
- **Memory sanitizer deployment:** In instrumented environments (testing, staging), enable MSan to catch uninitialized reads in inflate_fast paths. Alert on MSan reports in zlib or fork code, especially in optimized fast-paths. [53b3538801cd82fa]
- **Allocator behavior monitoring:** When allocator changes occur (zero-init removed, typed allocator migration), immediately re-audit all code that previously relied on zeroed allocations. Flag allocator commits in zlib forks for security review. [53b3538801cd82fa]

## Response checks
- Patch to fixed versions: apple-zlib in iOS 26.5 / macOS 26.5 or later; check vendor advisories for other zlib forks.
- Audit all zlib and fork usage in your applications for output buffer sizes <8KB combined with attacker-controlled compressed input; these are highest-risk call sites.
- For WebSocket implementations using permessage-deflate, review output buffer allocation strategies and consider increasing initial buffer size to 32KB to avoid partial window initialization.
- Enable memory sanitizers (MSan, ASAN, UBSAN) in testing and staging environments to catch similar uninitialized-read bugs proactively.
- Rotate credentials and review audit logs for applications that may have leaked sensitive data via WebSocket or HTTP compression during the vulnerability window (apple-zlib zlib-91 Sept 2023 through iOS 26.5 / macOS 26.5 release).
- For iOS/macOS environments, audit NetworkProcess crash dumps and telemetry for uninitialized-read indicators during the vulnerability window.

## Pitfalls
- **Algebraic simplification hides missing checks.** When reviewing bounds-check inequalities involving pointer arithmetic, algebraically simplify by substituting pointer values—if the initialized-size variable (`whave`) cancels out, the check is incomplete. This is a systematic audit technique for finding validation bypasses. [53b3538801cd82fa]
- **MIE/EMTE does not prevent in-bounds uninitialized reads.** Memory Integrity Enforcement tags allocations but allows reads within the same tagged region. Uninitialized-memory bugs bypass MIE if they don't cross allocation boundaries. Don't assume MIE protects against this bug class. [53b3538801cd82fa]
- **Allocator changes can re-open closed vulnerabilities.** Apple's reversion from zero-init (zlib-61.20.1) to unzeroed malloc (zlib-91) re-enabled heap disclosure bugs. When reviewing commit history, track allocator changes and re-audit security-critical code that previously relied on zero-init. [53b3538801cd82fa]
- **Small buffer sizes are not just performance tuning.** The 4KB output buffer in Safari WebSocket was not arbitrary—it matched the exact size needed for exploitation. When you see small buffer sizes in production code, consider them part of the attack surface for compression bugs. [53b3538801cd82fa]
- **Optimized fast-paths bypass slow-path validation.** The bug existed in AddOn/zopt_inffast.c (optimized path), not the standard inflate_fast.c. Always audit optimized paths separately; they often skip validation that the slow path performs. [53b3538801cd82fa]
- **LLM-assisted fuzzing is now a threat actor capability.** CVE-2026-28920 was found using ZForge, an LLM-agent-generated synthesizer. If Project Zero can build this in weeks, assume sophisticated threat actors have similar toolchains. The bug-finding gap is narrowing. [53b3538801cd82fa]

## Open questions
- What other Apple services beyond Safari WebSocket use apple-zlib with small output buffers and return decompressed data to untrusted contexts? [53b3538801cd82fa]
- Do chromium-zlib, cloudflare-zlib, zlib-ng, or zlib-rs have similar optimized fast-paths with missing `whave` checks? [53b3538801cd82fa]
- What heap contents were observed in real NetworkProcess leaks—were cookies, auth tokens, or cross-site response bodies consistently present? [53b3538801cd82fa]
- Can the 3,870-byte leak be extended by chaining multiple inflate() calls with crafted back-reference sequences? [53b3538801cd82fa]
- What is the full scope of PKZIP_BUG_WORKAROUND usage across ZIP parsers (uz, unzip, ClamAV)—are any exposed to network input? [53b3538801cd82fa]
- How effective is the ZForge IL fuzzer at discovering similar bugs in HEVC and AV1 (mentioned as upcoming Project Zero posts)? [53b3538801cd82fa]
- What specific LLM agents and prompts did Project Zero use to generate ZForge, and can this approach be replicated for auditing other binary formats? [53b3538801cd82fa]

## Sources
- 53b3538801cd82fa-threat: https://projectzero.google/2026/12/ubiquitous-binary-zlib.html
