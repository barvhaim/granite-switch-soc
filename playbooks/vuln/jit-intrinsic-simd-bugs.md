---
agent: vuln
version: 1
updated: '2026-12-15'
last_confirmed: '2026-12-15'
sources: 1
claims: 46
single_source_claims: 35
uncited_claims: 11
confidence: low
from_proposal: 20261204-084043.json
---

# JIT Intrinsic SIMD Implementation Bugs

## When it applies
- Auditing JIT compilers with hand-written SIMD intrinsics (OpenJDK HotSpot, V8 TurboFan, SpiderMonkey IonMonkey, .NET RyuJIT)
- Reviewing performance-critical library functions optimized with AVX-512, AVX2, NEON, or other SIMD instruction sets
- Investigating memory corruption in encoding/decoding primitives (Base64, hex, UTF-8, compression)
- Hunting for variants of known JIT bugs in SIMD code paths

## Root cause pattern
JIT compilers replace commonly used library functions with hand-written assembly intrinsics for performance. SIMD intrinsics process multiple elements per instruction using vector registers, requiring careful mask/length calculation for the "tail" (remaining elements when input length isn't a multiple of vector width). Off-by-one errors in mask calculation, incorrect handling of padding/boundary conditions, or mismatched length assumptions between load and store operations cause out-of-bounds reads/writes. [a7b9d8f0e3792aae-vuln]

The trust boundary: SIMD intrinsics operate on untrusted data at scale (parsing HTTP headers, decoding file uploads, processing API requests) and sit below normal bounds checks. A bug in the intrinsic affects every caller in the entire codebase.

## Investigation path

### Finding SIMD intrinsic bugs
1. **Enumerate SIMD intrinsics in the target runtime.** For OpenJDK HotSpot: search `hotspot/src/cpu/x86/` for files with `stubGenerator`, `assembler`, `macroAssembler`. Grep for instruction mnemonics: `vmovdqu`, `vpermi2b`, `vpmovmskb`, `kshiftl`. For V8: search `src/codegen` for `TurboAssembler`, `Builtins`. [a7b9d8f0e3792aae-vuln]
2. **Focus on tail/padding handling.** SIMD code processes data in chunks (16, 32, 64 bytes for AVX-512). The "tail" is the remainder when input length % vector_width != 0. Find where the code switches from vectorized loop to tail handling. [a7b9d8f0e3792aae-vuln]
3. **Audit mask generation for tail stores.** SIMD stores use masks to avoid writing past buffer end. Check mask calculation: should be `(1 << remaining_elements) - 1`. Common bug: off-by-one in `remaining_elements` calculation (using input length instead of remaining bytes, forgetting to account for padding). [a7b9d8f0e3792aae-vuln]
4. **Trace length parameters through the intrinsic.** Check if input length, output length, and remaining length are distinct variables. Verify that output buffer allocation accounts for worst-case expansion (Base64 encoding: input * 4/3, decoding: input * 3/4). Check if padding characters affect length calculation. [a7b9d8f0e3792aae-vuln]
5. **Check for CPU feature detection bypasses.** Intrinsics are conditionally enabled based on CPU features (AVX-512 VBMI requires specific CPUID bits). Verify that feature detection can't be bypassed (JVM flags like `-XX:-UseBASE64Intrinsics`, `-XX:UseAVX=2`). If detection fails, code falls back to scalar implementation—check if scalar code has same bug. [a7b9d8f0e3792aae-vuln]
6. **Test with crafted inputs.** Build test cases with lengths that exercise edge cases: vector_width - 1, vector_width, vector_width + 1, 2 * vector_width - 1, etc. For Base64, test with 0, 1, 2, 3 padding characters. For encoders/decoders, test partial chunks at end. [a7b9d8f0e3792aae-vuln]
7. **Use AddressSanitizer or memory debugging tools.** Compile the runtime with `-fsanitize=address` or use Valgrind/Dr. Memory. Run test cases and monitor for out-of-bounds reads/writes. ASAN will catch off-by-one writes that might not cause immediate crashes. [a7b9d8f0e3792aae-vuln]

### Analyzing Java4Shell (CVE-2026-114938) as a template
8. **Review the OpenJDK Base64 intrinsic source.** Check `hotspot/src/cpu/x86/stubGenerator_x86_64.cpp` or similar for `generate_base64_decode_avx512vbmi`. Find the mask generation code for the final store. [a7b9d8f0e3792aae-vuln]
9. **Identify the miscalculation.** The bug is likely in computing `remaining_bytes` or the store mask for padded input. For Base64, padding affects the number of output bytes: `=` means last quantum has 2 input chars (1 output byte), `==` means 1 input char (should be invalid, but implementations vary). [a7b9d8f0e3792aae-vuln]
10. **Map attack surface.** Find where `java.util.Base64.Decoder.decode()` is called with attacker-controlled input: HTTP Authorization headers, Cookie headers, multipart file uploads, JSON/XML with base64-encoded fields, API request/response bodies, JWT tokens, SAML assertions. [a7b9d8f0e3792aae-vuln]
11. **Build exploitation primitive.** Determine what memory lies past the output buffer. If the OOB write is small (a few bytes), look for adjacent heap objects: Java objects with length/type fields, vtables, ClassLoader metadata, security manager references. Corruption of these can lead to type confusion or privilege escalation. [a7b9d8f0e3792aae-vuln]

### Variant hunting
12. **Check other intrinsics in the same codebase.** If Base64 decoder has a mask bug, audit: Base64 encoder, hex encoding/decoding, UTF-8 validation, string compression/decompression, array copy/compare, cryptographic primitives (AES, SHA). Search for similar mask generation patterns. [a7b9d8f0e3792aae-vuln]
13. **Check other SIMD implementations (AVX2, NEON).** OpenJDK may have separate intrinsics for different CPU features. If the AVX-512 version is buggy, check if AVX2 or SSE versions have the same logic error. [a7b9d8f0e3792aae-vuln]
14. **Check other JIT runtimes.** V8 (Chrome/Node.js), SpiderMonkey (Firefox), JavaScriptCore (Safari), .NET RyuJIT, Python CPython 3.11+ (specializing JIT) all have SIMD intrinsics. Look for Base64, UTF-8, or other encoding intrinsics with similar tail handling. [a7b9d8f0e3792aae-vuln]

## Variant hypotheses
- **Other encoding/decoding intrinsics**: If Base64 decoder has a tail mask bug, check Base64 encoder, hex encoder/decoder, URL encoding, percent-encoding, punycode, quoted-printable, uuencode. [a7b9d8f0e3792aae-vuln]
- **String operations with SIMD**: Check intrinsics for `String.indexOf`, `String.equals`, `Arrays.equals`, `Arrays.compare`, UTF-16 to UTF-8 conversion, case conversion (toUpperCase/toLowerCase). These often have similar "find the boundary, process the tail" patterns. [a7b9d8f0e3792aae-vuln]
- **Compression/decompression intrinsics**: If Zlib, LZ4, or Snappy have SIMD implementations in the runtime, audit them for OOB writes during flush/finalize. [a7b9d8f0e3792aae-vuln]
- **Cryptographic intrinsics**: AES, SHA, MD5, CRC32 intrinsics with SIMD optimizations. Check if padding (PKCS#7, OAEP) or finalization steps have length miscalculations. [a7b9d8f0e3792aae-vuln]
- **Other JIT compilers**: V8's TurboFan, SpiderMonkey's IonMonkey, .NET RyuJIT, Dart VM all have hand-written intrinsics. Search their repositories for `Base64`, `encoding`, `vpermi2b`, `vmovdqu` to find SIMD implementations. [a7b9d8f0e3792aae-vuln]

## Exploitation considerations
- **Requires specific CPU features**: AVX-512 VBMI requires Intel Ice Lake (2019+) or AMD Zen 4 (2022+). Check if target environment has these CPUs. Cloud providers (AWS c6i/c7i, Azure Dv5/Ev5, GCP N2/C3) support AVX-512. [a7b9d8f0e3792aae-vuln]
- **Heap layout and exploitation**: OOB write past a Java byte[] buffer likely corrupts adjacent Java objects. Heap layout depends on GC (G1, ZGC, Shenandoah), allocation order, and object sizes. Exploitation requires heap feng shui to place exploitable objects adjacent to the vulnerable buffer. [a7b9d8f0e3792aae-vuln]
- **JIT compilation threshold**: HotSpot compiles methods after ~10,000 invocations (C2 threshold). Exploitation requires triggering JIT compilation of the vulnerable intrinsic. For popular code paths (HTTP header parsing), this happens quickly in production. [a7b9d8f0e3792aae-vuln]
- **Mitigation bypasses**: `-XX:-UseBASE64Intrinsics` disables the intrinsic, falling back to Java bytecode. Check if this flag is set in production (unlikely, significant performance regression). `-XX:UseAVX=2` forces AVX2 instead of AVX-512, may avoid the bug if it's specific to AVX-512 implementation. [a7b9d8f0e3792aae-vuln]

## Detection ideas
- **Monitor for crashes in JIT-compiled code**: Crashes in `StubRoutines::` or `RuntimeStub::` with instruction pointer in dynamically generated code (addresses outside `.text` segment). Correlate with Base64 decoding operations.
- **Check for unusual JVM flags**: Alert on production JVMs with `-XX:+UnlockDiagnosticVMOptions -XX:+PrintAssembly` (attackers use these for exploitation development). Flag `-XX:-UseBASE64Intrinsics` as potential mitigation (but also performance regression).
- **Instrument Base64 decoder entry points**: Add logging/metrics to `java.util.Base64.Decoder.decode()` calls. Track input length distribution, padding patterns, and caller context. Alert on unusual patterns (many padded inputs from same source).
- **Heap corruption detection**: Enable `-XX:+HeapDumpOnOutOfMemoryError`, `-XX:+CrashOnOutOfMemoryError`, or use jemalloc with guard pages. These may catch OOB writes that corrupt heap metadata. [a7b9d8f0e3792aae-vuln]

## Pitfalls
- **Don't dismiss SIMD bugs as "requires specific CPU".** AVX-512 is widely deployed in enterprise servers and cloud environments. If the bug only triggers on modern CPUs, attackers can fingerprint and target those environments. [a7b9d8f0e3792aae-vuln]
- **Intrinsics are below normal bounds checks.** JIT-compiled intrinsics replace Java bytecode, bypassing array bounds checks in the bytecode verifier. The intrinsic must implement its own bounds checking, and bugs here are exploitable. [a7b9d8f0e3792aae-vuln]
- **Scalar fallback may have different bugs.** If the SIMD intrinsic has a bug, don't assume the scalar Java code is also buggy. Conversely, if scalar code is patched, check if intrinsic was also patched. Version skew between bytecode and intrinsic can create vulnerabilities. [a7b9d8f0e3792aae-vuln]
- **Exploitation is not universal.** Each target application requires custom exploitation chains. Memory layout, adjacent objects, and GC behavior differ across Java apps. The primitive is valuable, but RCE is not guaranteed. [a7b9d8f0e3792aae-vuln]

## Takeaways
- JIT intrinsics for SIMD operations are high-value audit targets because they: (1) handle untrusted data at scale, (2) involve complex mask/length calculations, (3) sit below normal bounds checks, and (4) affect every caller in the codebase. Focus on tail/padding handling where length isn't a multiple of vector width. [a7b9d8f0e3792aae-vuln]
- To find variants of AVX-512 intrinsic bugs: audit other OpenJDK intrinsics using VBMI/AVX-512 (search for `UseAVX`, `Intrinsic`, `vpermi2b`, `vmovdqu` in `hotspot/src/cpu/x86/`), especially in encoding/decoding paths (Base64, hex, UTF-8). Check store mask generation for off-by-one errors in remainder calculation. [a7b9d8f0e3792aae-vuln]
- Memory corruption in widespread library primitives has multiplicative impact: a single bug in Base64 decoder exposes every application using that path with attacker-controlled input (HTTP headers, file uploads, API bodies). Prioritize auditing intrinsic implementations over application logic. [a7b9d8f0e3792aae-vuln]
- When a bug requires specific CPU features (AVX-512 VBMI), check: (1) CPU detection logic for bypasses, (2) fallback paths (scalar code may have different bugs), (3) whether vendors backport fixes only to affected intrinsic or also to fallback code. Version skew between intrinsic and bytecode can create attack surface. [a7b9d8f0e3792aae-vuln]
- Track trust boundaries where untrusted data reaches performance-critical decoders: HTTP headers (Authorization, Cookie), multipart file uploads, JSON/XML with base64 fields, API request/response bodies, JWT tokens, SAML assertions, message queue payloads. These are common entry points for SIMD-optimized code paths. [a7b9d8f0e3792aae-vuln]
- SIMD mask calculation bugs: the pattern is `(1 << remaining_elements) - 1` for store masks. Common errors: (1) using total length instead of remaining length, (2) off-by-one when accounting for padding, (3) confusion between byte count and element count, (4) signed vs unsigned shift (negative shift is UB). When auditing: trace every variable involved in mask calculation from input length to store instruction. [a7b9d8f0e3792aae-vuln]

## Open questions
- What is the exact assembly code for the miscalculated store mask in the AVX-512 VBMI intrinsic? Request disassembly or patch diff.
- What are the specific exploitation primitives (read/write range, controllability, adjacent objects) provided by this OOB write? Needs heap layout analysis in target applications.
- Are there similar mask calculation bugs in other SIMD-optimized intrinsics in HotSpot (hex encoding, string operations, compression)? Systematic audit required.
- What is the minimum Base64 input length and padding configuration needed to trigger the OOB write? Needs reverse engineering of the mask calculation.
- How do the product-specific exploit chains (Keycloak, Jira, Confluence) bridge from memory corruption to RCE? Withheld by researcher; would reveal heap feng shui techniques. [a7b9d8f0e3792aae-vuln]

## Sources
- a7b9d8f0e3792aae-vuln: https://www.aikido.dev/blog/java-17-rce-vulnerability-cve-2026-114938 (CVE-2026-114938 Java4Shell: OpenJDK Base64 decoder AVX-512 VBMI intrinsic memory corruption, affects Java 17/21/25/27, RCE in Keycloak/Jira/Confluence/Artifactory/Jenkins)
