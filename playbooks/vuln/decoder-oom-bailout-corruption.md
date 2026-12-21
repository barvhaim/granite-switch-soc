---
agent: vuln
version: 4
updated: '2026-12-15'
last_confirmed: '2026-12-15'
sources: 5
claims: 40
single_source_claims: 13
uncited_claims: 10
confidence: medium
from_proposal: 20261211-083726.json
---

# Decoder Out-of-Bounds Write via Invalid State After Bailout

## When it applies
- Streaming decoders (compression, serialization, media formats) that process untrusted input: Brotli, zstd, lz4, snappy, WebP, JPEG, ZIP, protobuf, msgpack
- Native decoder libraries called from high-level runtimes (Node.js zlib, Python Pillow, browser image decoders) where middleware or runtime features invoke decompression automatically
- Any decoder with a state machine that distinguishes "need more input" from "invalid format"

## Root cause pattern
A state machine bug confuses **truncation** (stream ended early, need more input) with **corruption** (invalid metadata or transitions). When the decoder encounters an invalid state that *looks like* truncation, it returns `NEED_MORE_INPUT` instead of `FORMAT_ERROR`. On the next call, the decoder continues processing from an inconsistent internal state, leading to out-of-bounds access when it uses cached metadata (block counts, type tables, geometry) that doesn't match the actual stream structure. [1264e75d75dd692c-vuln, f472edec8b2ef6ef-vuln, 0099907153cfc09e-vuln]

Key indicators:
- Metadata that controls processing (block type, window size, frame dimensions) is validated **after** being used as an index or size
- Invalid transitions or out-of-range references are not explicitly checked, relying on "stream will end" as the safety net
- Decoder continues when internal state is inconsistent but buffer appears incomplete

## Investigation path
1. **Map metadata that controls memory operations.** Identify fields in the stream format that determine buffer sizes, loop bounds, block counts, or array indexes. These are: block type IDs in Brotli, frame geometry in WebP/JPEG, chunk counts in PNG, directory offsets in ZIP. [1264e75d75dd692c-vuln, f472edec8b2ef6ef-vuln, 0099907153cfc09e-vuln]
2. **Trace validation order.** For each metadata field, find where it's parsed and where it's used. Check if validation happens **before** the first use, or if the decoder assumes the value is safe based on earlier checks that can be bypassed. [f472edec8b2ef6ef-vuln, 0099907153cfc09e-vuln]
3. **Identify invalid-state handling.** Search for state machine code that returns `NEED_MORE_INPUT`, `EAGAIN`, or similar "try again later" codes. Check whether these returns can happen when internal state is inconsistent (e.g., block type is out of range but buffer appears truncated). [1264e75d75dd692c-vuln, 0099907153cfc09e-vuln]
4. **Craft streams with impossible references.** Create inputs where metadata references unavailable resources: a block type that doesn't exist in the type table, a frame dimension larger than the canvas, a chunk offset beyond file size. If the decoder doesn't immediately reject these but instead tries to continue, it's vulnerable. [f472edec8b2ef6ef-vuln, 0099907153cfc09e-vuln]
5. **Force state machine re-entry.** For streaming APIs, send the crafted input in chunks: first chunk contains the invalid metadata, second chunk is empty or malformed. Observe whether the decoder continues from the invalid state or returns an error. [1264e75d75dd692c-vuln, 0099907153cfc09e-vuln]
6. **Build with memory sanitizers.** Compile the decoder with AddressSanitizer (`-fsanitize=address`) and run the crafted input. Sanitizer will catch OOB writes at the exact instruction, showing both the write site and the metadata value that caused it. [f472edec8b2ef6ef-vuln, 0099907153cfc09e-vuln]
7. **Use LLM-generated synthesizers for precise test case construction.** When testing specific hypotheses during manual audit (e.g., "does distance=32768 with whave=4096 leak?"), use validator-free synthesizers that emit syntactically valid but semantically invalid inputs. For zlib, ZForge's Python API can construct bitstreams with exact literal counts and back-reference parameters to trigger edge cases coverage-guided fuzzing struggles to reach. [53b3538801cd82fa-vuln]

## Sliding-window bounds check bug (apple-zlib CVE-2026-28920)
**Root cause**: In apple-zlib's optimized inflate_fast path (AddOn/zopt_inffast.c), the sliding window bounds check only validates `win_distance > win_size` but never checks `win_distance <= state->whave` (initialized bytes). The else-branch arithmetic `match_pos = win_top - win_distance + win_size` causes `win_top` to cancel out in the comparison `match_pos < win_top`, reducing to `win_distance > win_size` which loses `whave` entirely. [53b3538801cd82fa-vuln]

**Triggering conditions**:
1. Use a 4KB streaming output buffer to trigger lazy window allocation (allocates 32KB but only initializes first 4096 bytes: whave=4096)
2. Send 4097 literals in first inflate() call to fill buffer and allocate window
3. Send BackRef(258, 32768) in second call: with distance=32768 and dst_available=1, match_pos becomes 4097
4. The wrap check `4097 < 4096` is false, so inflate_fast copies 258 uninitialized bytes from window[4097..4354] into output
5. Extend with 15 BackRef pairs to leak 3,870 contiguous bytes from window[4097..7966] [53b3538801cd82fa-vuln]

**Testing with ZForge**: Use ZForge synthesizer to construct precise test case with 4097 literals followed by BackRef(258, 32768) pairs. ZForge emits syntactically valid DEFLATE bitstreams with attacker-controlled semantic violations, enabling precise triggering of deep code paths. [53b3538801cd82fa-vuln]

**Testing with MemorySanitizer**: Compile apple-zlib with MSan (`-fsanitize=memory`) and run the PoC. MSan detects uninitialized memory read at the exact copy instruction. [53b3538801cd82fa-vuln]

**Allocator context**: Apple removed zero-on-alloc in zlib-91 (Sept 2023) when introducing zopt_inffast.c. The 32KB window uses malloc_type_malloc which skips zero-on-free for large allocations. MIE does not prevent in-bounds reads within a validly tagged buffer. [53b3538801cd82fa-vuln]

**Remote vector**: Safari's NetworkProcess handles WebSocket permessage-deflate (RFC 7692) with 4KB initial buffer. A malicious WebSocket server sends crafted DEFLATE stream that leaks 3,870 bytes of NetworkProcess heap (cross-origin HTTP responses, cookies) directly into attacker JavaScript via onmessage. PoC works on macOS 26.3 and iOS 26.3 with MIE enabled. [53b3538801cd82fa-vuln]

## Variant hypotheses
- **Sibling decoders in the same project.** If Brotli has this bug, check zlib's inflate (gzip/deflate), zstd, lz4, and snappy in the same application or library. Look for shared patterns in how they handle block metadata and state machine returns. [1264e75d75dd692c-vuln, 0099907153cfc09e-vuln]
- **Image decoders with frame/geometry caching.** WebP, GIF, and APNG use frame metadata (dimensions, offsets) that can change between frames or be supplied before pixel data. Check if geometry validation happens once at parse time or on every frame decode. [8ed1fe6e6ce5db3b-vuln]
- **Archive parsers with directory/offset metadata.** ZIP, TAR, RAR, and 7z parsers cache directory structures or file offsets. Check if offsets are validated against file size before being used in `fseek` or buffer indexing operations. [1264e75d75dd692c-vuln]
- **Serialization libraries with length-prefixed data.** Protobuf, msgpack, CBOR, and Avro use length fields to size allocations and loops. Check if length validation happens before the allocation or if oversized lengths can cause wraparound or OOB access. [1264e75d75dd692c-vuln]
- **Other zlib forks with optimized inflate_fast**: Check chromium-zlib, cloudflare-zlib, zlib-ng, zlib-rs for similar missing bounds checks. Forks with SIMD or architecture-specific optimizations (ARM NEON, AVX2) are highest risk for omitted checks. Grep for inflate_fast implementations and verify that distance validation includes both wsize and whave. [53b3538801cd82fa-vuln]

## Detection ideas
- **Runtime: Sanitizer-based detection.** Deploy instrumented builds with ASan/MSan in test/staging environments. Fuzz all decoder entry points with coverage-guided fuzzing (libFuzzer, AFL++) to catch OOB writes. [f472edec8b2ef6ef-vuln, 0099907153cfc09e-vuln]
- **Static: Grep for invalid-state returns.** Search decoder source for `NEED_MORE_INPUT`, `BZ_OK`, `Z_NEED_DICT`, `LZMA_OK` returns in state machine loops. Check if these can be reached when metadata is invalid (e.g., block type out of range). [1264e75d75dd692c-vuln, 0099907153cfc09e-vuln]
- **Patch-diff: Focus on new error-return paths.** When a decoder is patched, diff for new `return FORMAT_ERROR` or `return INVALID_STATE` paths added to state machines. These often replace old `NEED_MORE_INPUT` returns that incorrectly allowed continuation. [1264e75d75dd692c-vuln, f472edec8b2ef6ef-vuln, 0099907153cfc09e-vuln]

## Trust boundaries
Any interface where untrusted compressed/encoded data is passed to a native decoder:
- Incoming HTTP request/response bodies with `Content-Encoding: br` (Brotli), `gzip`, `deflate` [f472edec8b2ef6ef-vuln, 0099907153cfc09e-vuln]
- Middleware that auto-decompresses (Express body-parser, Node.js fetch, Flask, Rails) [f472edec8b2ef6ef-vuln, 0099907153cfc09e-vuln]
- File uploads (images, archives, documents) decompressed or parsed server-side [f472edec8b2ef6ef-vuln, 0099907153cfc09e-vuln]
- WebSocket or WebRTC messages with compression enabled [f472edec8b2ef6ef-vuln, 53b3538801cd82fa-vuln]
- Browser rendering of `<img>`, `<video>`, `<audio>` from untrusted origins [f472edec8b2ef6ef-vuln]

The application does not need to explicitly call the decoder; runtime features or middleware invoke it transparently. [f472edec8b2ef6ef-vuln, 0099907153cfc09e-vuln]

## Pitfalls
- **Don't confuse the bug with the exploit.** Finding an OOB write via fuzzing is the bug. Turning it into reliable RCE requires heap manipulation, architecture-specific offsets, and ASLR bypass. The bug is deterministic; the exploit may not be. Report the bug class, not just the demonstrated impact. [f472edec8b2ef6ef-vuln, 0099907153cfc09e-vuln]
- **Sanitizers have runtime cost.** ASan adds 2-3x memory overhead and 2x slowdown. Use it in testing, not production. For production detection, rely on crash telemetry (segfault signals, unexpected decoder exits) and log correlation with large or malformed inputs. [f472edec8b2ef6ef-vuln, 0099907153cfc09e-vuln]
- **Block-type and geometry bugs are not the same.** Block-type bugs (Brotli CVE-2023-38545, zstd frame header bugs) corrupt indexes; geometry bugs (WebP, JPEG) corrupt buffer sizes. Both cause OOB writes but require different fuzzing strategies: block-type bugs need invalid metadata combinations, geometry bugs need size mismatches. [1264e75d75dd692c-vuln, f472edec8b2ef6ef-vuln]

## Takeaways
- To find sliding-window bugs in decompression code, check every distance-based back-reference implementation for validation against the initialized byte count (whave, valid_bytes, etc.), not just the allocated size (wsize). Optimized fast paths often omit checks present in slow paths. [53b3538801cd82fa-vuln]
- When auditing wrapped/circular buffer logic, algebraically simplify the bounds check by substituting pointer arithmetic. If initialized-size variables cancel out of the inequality, the check is incomplete. In this case, `match_pos < win_top` reduced to `win_distance > win_size`, losing whave entirely. [53b3538801cd82fa-vuln]
- To verify uninitialized-read bugs, compile with MSan and control the allocation pattern: force lazy allocation with a small first call, then trigger the read on a subsequent call. For zlib, a 4KB first inflate() with a single-byte second call maximizes the uninitialized region (28KB). [53b3538801cd82fa-vuln]
- When a codebase removes zeroing (Apple reverted zcalloc in zlib-91), re-audit all code that previously relied on zero-initialization. The timing (Sept 2023) coincided with introducing the buggy fast path, suggesting inadequate review of the interaction. [53b3538801cd82fa-vuln]
- To find remote vectors for library bugs, search for contexts where: (1) attacker controls compressed input, (2) decompressed output is returned to attacker, (3) buffer sizes match the PoC constraints. For zlib, WebSocket permessage-deflate with 4KB buffers was ideal; HTTP content-encoding uses larger buffers. [53b3538801cd82fa-vuln]
- LLM-generated validator-free synthesizers (emitting syntactically valid but semantically invalid inputs) enable precise triggering of edge cases that coverage-guided fuzzing struggles to reach. Use them to test hypotheses during manual audit: 'does distance=32768 with whave=4096 leak?' becomes a 10-line ZForge script. [53b3538801cd82fa-vuln]

## Example: Node.js Brotli decoder OOB write (CVE-2026-111497)
Node.js's bundled Brotli decoder had a state machine bug where an invalid block transition (referencing an unavailable block type) caused the decoder to return a "need more input" signal instead of a format error. On the next call, the decoder used the invalid block type as an index, writing out-of-bounds into a 16KB buffer. The fix added an explicit check for the invalid transition to return a format error instead of continuing. [f472edec8b2ef6ef-vuln, 0099907153cfc09e-vuln]

**Attack surface:** Any Node.js application using Express 5.x/body-parser 2.x (incoming request bodies) or `fetch()` to consume external responses. Both paths reach the same vulnerable native decoder without application code explicitly invoking decompression. [f472edec8b2ef6ef-vuln, 0099907153cfc09e-vuln]

**Exploitation:** Crafted Brotli stream sent via HTTP POST or served as an HTTP response. The OOB write achieved code execution on official Node.js 24.22.0 arm64 builds. Reliability varied by heap layout; sanitizer confirmed the write but the post noted "multiple attempts" were needed for successful execution. CVE-2026-111497 was added to CISA KEV with evidence of active exploitation in the wild. [f472edec8b2ef6ef-vuln, 0099907153cfc09e-vuln]

**Ecosystem impact:** The bug affected not only Node.js but also Python (brotli package), .NET (System.IO.Compression.Brotli), Envoy proxy, and Istio service mesh—any project that bundled the Google Brotli C library. Language bindings that compile the same vulnerable C source inherited the flaw. [0099907153cfc09e-vuln]

## Sources
- 1264e75d75dd692c-vuln: https://hackerone.com/reports/2187833 (CVE-2023-38545: libcurl SOCKS5 heap buffer overflow)
- f472edec8b2ef6ef-vuln: https://www.imperva.com/blog/node2shell-from-brotli-data-to-remote-code-execution/ (CVE-2026-111497: Node.js Brotli decoder OOB write)
- 8ed1fe6e6ce5db3b-vuln: https://bugcrowd.com/crowdstream#disclosures-2026-11-04-faa835a7 (NASA/Settle Bugcrowd disclosures including path traversal and image decoder bugs)
- 0099907153cfc09e-vuln: https://www.rapid7.com/blog/post/etr-cve-2026-111497-critical-out-of-bounds-write-in-the-node-js-brotli-decoder (CVE-2026-111497: out-of-bounds write in Brotli decoder, affects Node.js, Python, .NET, Envoy, Istio, exploited in the wild per CISA KEV)
- 53b3538801cd82fa-vuln: https://projectzero.google/2026/12/ubiquitous-binary-zlib.html (CVE-2026-28920: apple-zlib inflate_fast uninitialized heap disclosure, ZForge synthesizer methodology)
