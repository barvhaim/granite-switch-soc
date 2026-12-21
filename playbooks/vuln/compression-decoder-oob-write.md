---
agent: vuln
version: 3
updated: '2026-12-15'
last_confirmed: '2026-12-15'
sources: 1
claims: 25
single_source_claims: 17
uncited_claims: 8
confidence: low
from_proposal: 20261201-102945.json
---

# Out-of-Bounds Write in Streaming Compression Decoders

## When it applies
- Streaming decompression libraries that process untrusted compressed data in chunks (Brotli, zlib, zstd, lz4, etc.)
- Parsers with small fixed-size internal buffers (4-16 bytes) that accumulate state across chunks
- Decoders that distinguish between temporary input-shortage states and permanent format errors

## Root cause in one sentence
The decoder incorrectly treats a permanent format error (invalid block switch, malformed structure) as a temporary input-shortage state and continues appending bytes to a fixed-size internal buffer beyond its bounds.

## How it was found
CVE-2026-111497 in Google Brotli was added to CISA KEV with evidence of active exploitation. The bug stems from incorrect error handling: invalid block switches are treated as needing more input rather than being rejected as format errors, allowing continued buffer appends. [0099907153cfc09e]

## Trust boundaries
- **Compressed data → decompression engine**: Any context where attacker-controlled compressed data is decompressed, especially in web servers (HTTP content-encoding), file parsers, package managers, or data ingestion pipelines. [0099907153cfc09e]
- **Error state → continuation decision**: The critical boundary is distinguishing between "need more input" (temporary, continue processing) and "invalid format" (permanent, abort immediately). [0099907153cfc09e]

## Investigation path
1. **Identify streaming decoder state machines**: Locate decompression functions that process data in chunks, maintaining state between calls (e.g., `BrotliDecoderDecompressStream`, `inflate`, `ZSTD_decompressStream`). [0099907153cfc09e]
2. **Find fixed-size accumulation buffers**: Search for small buffers (typically 4-16 bytes) used to accumulate partial structures across chunk boundaries. Look for comments like "ring buffer", "accumulator", or "temporary storage". [0099907153cfc09e]
3. **Trace error-handling paths**: For each format error (invalid block type, bad checksum, out-of-range value), check whether the function returns an error immediately or sets a "need more input" state. [0099907153cfc09e]
4. **Check append operations after errors**: If an error can be misclassified, verify whether subsequent calls can append data to the internal buffer. Look for loops that continue appending without checking buffer space. [0099907153cfc09e]
5. **Analyze unchecked return values**: Search for parsing functions whose return values indicate success/failure but are not checked by callers. Unchecked errors (CWE-252) often propagate to buffer overflows (CWE-787). [0099907153cfc09e]
6. **Reproduce with malformed input**: Craft compressed data with invalid block switches or malformed structures, feed it to the decoder in small chunks, and observe whether buffer boundaries are violated. Use AddressSanitizer or Valgrind. [0099907153cfc09e]

## Variant hypotheses
- **Other streaming compression libraries**: Check zlib (inflate/deflate), zstd, lz4, snappy, and bzip2 for similar error-handling patterns in chunk-boundary logic. [0099907153cfc09e]
- **Sibling parsers in the same library**: If Brotli's block switch handling was vulnerable, check other state transitions (dictionary updates, literal length decoding, distance code processing). [0099907153cfc09e]
- **Language bindings and wrappers**: When a vulnerability is found in a C library (like Brotli), check all language bindings (Python brotli, Node.js, .NET, Ruby) because they compile the same vulnerable source. [0099907153cfc09e]
- **Bundled vs. system libraries**: Applications that vendor compression libraries may remain vulnerable even after system packages are patched. Search for vendored copies in source trees. [0099907153cfc09e]

## Exploitability
Exploitation can lead to process crash, memory disclosure, or remote code execution. The impact depends on what lies beyond the overflowed buffer (heap metadata, adjacent objects, control data). CVE-2026-111497 was exploited in the wild per CISA KEV. [0099907153cfc09e]

## Detection ideas
- **Monitor for decompression crashes**: Alert on abnormal termination (SIGSEGV, SIGABRT) of processes decompressing external data, especially web servers, package managers, and data ingestion services. [0099907153cfc09e]
- **Detect malformed compressed data**: Flag HTTP requests with Content-Encoding headers where decompression fails or takes unusually long. [0099907153cfc09e]
- **Memory corruption telemetry**: Use canary values, AddressSanitizer, or memory tagging to detect out-of-bounds writes during decompression. [0099907153cfc09e]

## Pitfalls
- **Assuming all decompression errors are DoS-only**: Out-of-bounds writes in parsers can escalate to RCE if the attacker controls heap layout or adjacent memory. Always assess exploitability beyond crashes. [0099907153cfc09e]
- **Missing language bindings in impact analysis**: A C library vulnerability affects every language binding that compiles it. Check Python, Ruby, Node.js, .NET, Go, and Rust packages. [0099907153cfc09e]

## Code review checklist
When reviewing streaming decoders:
1. Identify all fixed-size internal buffers and their bounds
2. For each append operation, verify that buffer space is checked **before** writing
3. Trace all error paths: confirm that format errors return immediately and do not set "need more input" flags
4. Check that all parsing functions return success/failure and that callers check the result
5. Look for loops that accumulate data—ensure they cannot continue after an error

## Example vulnerable pattern (pseudocode)
```c
while (need_more_input) {
    result = parse_block_switch(&state);
    if (result == NEED_MORE_INPUT) {
        // WRONG: Invalid data may also return this
        continue; // Allows buffer overrun
    }
    // ... append to fixed buffer without checking space
}
```

## Example secure pattern (pseudocode)
```c
result = parse_block_switch(&state);
if (result == FORMAT_ERROR) {
    return ERROR; // Abort immediately
}
if (result == NEED_MORE_INPUT) {
    return NEED_MORE_INPUT; // Temporary state
}
// Only append if parse succeeded
if (buffer_space_available(&state)) {
    append_to_buffer(&state, data);
}
```

## Sources
- 0099907153cfc09e-vuln: https://www.rapid7.com/blog/post/etr-cve-2026-111497-critical-out-of-bounds-write-in-the-node-js-brotli-decoder (CVE-2026-111497: out-of-bounds write in Brotli decoder, affects Node.js, Python, .NET, Envoy, Istio, exploited in the wild per CISA KEV)