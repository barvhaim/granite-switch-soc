---
agent: vuln
version: 1
updated: '2026-12-15'
last_confirmed: '2026-12-15'
sources: 1
claims: 60
single_source_claims: 36
uncited_claims: 24
confidence: low
from_proposal: 20261203-081817.json
---

# String Encoding Expansion Memory Corruption

## When it applies
- Auditing string case conversion functions (upcase, downcase, capitalize, swapcase) in runtimes and libraries
- Reviewing size calculations for string operations across character encodings
- Investigating memory corruption in web frameworks that process attacker-controlled strings
- Hunting variants after disclosure of encoding-related buffer overflows

## Root cause pattern
String operations that assume 1:1 character mapping across encodings fail when certain characters expand during case conversion. Unicode and legacy character sets contain characters that expand from one to multiple characters during uppercase/lowercase conversion (e.g., German sharp-s ß → SS, Greek capital sigma Σ → ΣΣ in some contexts). When allocation size is calculated from input length without accounting for expansion, the subsequent write overflows the buffer. [9fba2d87f7b85f10-vuln]

Two distinct patterns:

1. **Fixed-size expansion overflow**: Single characters expand to 2-3 characters during conversion. If buffer allocation uses input length without expansion factor, the write overflows by a fixed amount (typically 1-2 bytes per expanding character). Ruby CVE-2026-132825: one-byte heap overflow when ß converts to SS in ISO-8859-1. [9fba2d87f7b85f10-vuln]

2. **Integer overflow in expansion calculation**: For exceptionally large strings with many expanding characters, the size calculation (input_length * expansion_factor) can overflow size_t, causing undersized allocation followed by massive heap overflow during conversion. Ruby GHSA-87fm-7w84-j2px: integer overflow when calculating memory for large strings with Unicode expansion characters. [9fba2d87f7b85f10-vuln]

## Trust boundary
The critical boundary is **unauthenticated HTTP input → privileged runtime string operations**. Web frameworks that automatically process HTTP parameters (method override, encoding negotiation, header parsing) before authentication checks create an unauthenticated attack surface to core runtime functions. Ruby on Rails Rack multipart processing of the `_method` parameter triggers case conversion on attacker-controlled input without authentication. [9fba2d87f7b85f10-vuln]

## Investigation path

### Finding expansion bugs in string operations
1. **Enumerate case conversion call sites**: Grep for `upcase`, `downcase`, `capitalize`, `swapcase`, `toupper`, `tolower`, `ToUpper`, `ToLower` in runtime libraries, web frameworks, and parsers. These are the primary expansion surfaces. [9fba2d87f7b85f10-vuln]
2. **Check allocation vs post-conversion length**: For each call site, trace backward to buffer allocation. Verify that allocation size accounts for post-conversion length, not input length. The bug pattern is: `alloc(input.length)` followed by `convert_case(input, buffer)` where convert_case writes more bytes than input.length. [9fba2d87f7b85f10-vuln]
3. **Identify character encodings in scope**: Expansion behavior depends on encoding. Check which encodings the code path handles: UTF-8, UTF-16, ISO-8859-*, Windows-125*, ASCII. Each has different expansion characteristics. [9fba2d87f7b85f10-vuln]
4. **Test with expansion characters**: Send inputs containing ß (sharp-s), Σ (Greek capital sigma), İ (Turkish capital i with dot), and other expansion characters in relevant encodings. Confirm whether bounds checks prevent overflow. [9fba2d87f7b85f10-vuln]
5. **Check for integer overflow in size calculations**: For large string handling, audit calculations like `size_t new_size = input_length * max_expansion_factor`. If this can overflow, the allocation will be undersized. Look for checked arithmetic or saturation logic. [9fba2d87f7b85f10-vuln]

### Tracing to unauthenticated entry points
6. **Map framework parameter processing**: Identify all HTTP parameters that frameworks automatically process before application code runs: HTTP method override (`_method`, `X-HTTP-Method-Override`), `Content-Type` encoding parameters, multipart form field names, header values used for routing. [9fba2d87f7b85f10-vuln]
7. **Trace parameter flow to case conversion**: For each auto-processed parameter, trace its flow through the framework. Check if it reaches string case conversion functions. Rails' `_method` parameter is normalized to uppercase for HTTP method validation, triggering the vulnerable code path. [9fba2d87f7b85f10-vuln]
8. **Confirm pre-authentication execution**: Verify that the vulnerable code path executes before authentication middleware. If case conversion happens during parameter parsing (before auth checks), it's exploitable without credentials. [9fba2d87f7b85f10-vuln]

### Exploitation primitive analysis
9. **Measure overflow extent**: For fixed-size expansion bugs, calculate maximum overflow: `(number_of_expansion_chars) * (bytes_per_expansion - 1)`. For ß→SS, one character creates a one-byte overflow. [9fba2d87f7b85f10-vuln]
10. **Check adjacent heap objects**: Single-byte overflows are exploitable if adjacent heap objects contain exploitable metadata (vtable pointers, function pointers, size fields). Examine heap layout after the vulnerable allocation. [9fba2d87f7b85f10-vuln]
11. **Assess RCE exploitability**: Integer overflow variants (GHSA-87fm-7w84-j2px) provide larger overflows but require complex exploitation: heap manipulation (via WebSocket connections or persistent HTTP connections), memory disclosure for ASLR bypass, and careful heap feng shui. Single-byte overflows may achieve RCE with simpler techniques if critical metadata is adjacent. [9fba2d87f7b85f10-vuln]

## Expansion character enumeration
Imperva identified 103 Unicode characters that expand during case conversion across 41 character encodings. Key expansion patterns: [9fba2d87f7b85f10-vuln]
- **German sharp-s (ß, U+00DF)**: Expands to SS in uppercase conversion (ISO-8859-1, Windows-1252, UTF-8)
- **Greek capital sigma (Σ, U+03A3)**: Expansion behavior varies by context in Greek encodings (ISO-8859-7)
- **Turkish İ and ı**: Special casing rules in Turkish locale
- **16 characters expand from one to three characters** (highest expansion ratio)

To find expansion characters systematically:
1. Enumerate Unicode characters with `Special_Case_Folding` property in Unicode data files
2. For legacy encodings (ISO-8859-*, Windows-125*), check character set mappings for characters with multi-byte case conversion targets
3. Test with encoding-specific case conversion test suites

## Variant hypotheses
- **Other Ruby string operations**: If `upcase` has expansion bugs, check `downcase`, `capitalize`, `swapcase`, `titleize`. Each may have different allocation logic. [9fba2d87f7b85f10-vuln]
- **Other language runtimes**: Python `str.upper()`, PHP `strtoupper()`, Java `String.toUpperCase()`, .NET `String.ToUpper()`, JavaScript `String.toUpperCase()`. Each implements case conversion independently and may have similar bugs. [9fba2d87f7b85f10-vuln]
- **Framework parameter normalization**: Any web framework that normalizes HTTP parameters (method names, header values, field names) before authentication could have similar attack surfaces. Check Express.js, Django, Flask, Sinatra, FastAPI. [9fba2d87f7b85f10-vuln]
- **Locale-aware case conversion**: Functions that use locale-specific rules (Turkish i/İ, German ß) may have additional expansion cases beyond Unicode defaults. [9fba2d87f7b85f10-vuln]
- **Other encoding transformations**: Similar bugs may exist in normalization (NFC, NFD, NFKC, NFKD), transliteration, and character set conversion where output length differs from input length. [9fba2d87f7b85f10-vuln]

## Detection ideas
- **Monitor for expansion characters in unauthenticated requests**: Alert on HTTP requests containing ß, Σ, İ, or other expansion characters in parameters processed by web frameworks, especially `_method`, `X-HTTP-Method-Override`, or multipart field names. [9fba2d87f7b85f10-vuln]
- **Baseline normal character encodings**: For each application, establish baseline character sets in HTTP parameters. Flag requests with unusual encodings (ISO-8859-7, Windows-1253) that contain expansion characters. [9fba2d87f7b85f10-vuln]
- **Detect heap exploitation post-conditions**: Monitor for unexpected process crashes in web workers, especially segfaults in string operations or memory allocation functions immediately after HTTP requests with expansion characters. [9fba2d87f7b85f10-vuln]

## Exploitation example: Ruby on Rails _method parameter
Ruby on Rails uses the `_method` parameter to override HTTP methods (POST with `_method=PUT` becomes a PUT request). Rack's multipart form processor reads `_method` and converts it to uppercase for validation. [9fba2d87f7b85f10-vuln]

**CVE-2026-132825 exploitation**:
1. Attacker sends POST request with multipart form containing `_method=ßßßß` (German sharp-s repeated)
2. Rack parses multipart form before authentication
3. `_method` value flows to Ruby's `String#upcase` function
4. Buffer allocated for 4 characters (ßßßß = 4 bytes in ISO-8859-1)
5. `upcase` converts to SSSSSSSS (8 bytes), writing 4 bytes beyond buffer
6. One-byte overflow corrupts adjacent heap metadata
7. Attacker leverages overflow to achieve RCE

**GHSA-87fm-7w84-j2px exploitation** (integer overflow variant):
1. Attacker sends POST with exceptionally large string containing many expansion characters
2. Size calculation: `new_size = input_length * 3` (for characters expanding to 3 bytes)
3. Integer overflow in size_t multiplication causes undersized allocation
4. Case conversion writes far beyond allocated buffer
5. Attacker uses WebSocket connections to manipulate heap layout and leak memory for ASLR bypass
6. Massive overflow corrupts multiple heap objects, achieving RCE

## Pitfalls
- **Don't assume 1:1 character mapping**: Unicode case conversion is NOT character-preserving. Single characters can become multiple characters. Always calculate output buffer size based on post-conversion length or use worst-case expansion factors. [9fba2d87f7b85f10-vuln]
- **Single-byte overflows are exploitable**: CVE-2026-132825 demonstrates that a one-byte heap overflow can achieve RCE. Don't dismiss small overflows as low-impact. [9fba2d87f7b85f10-vuln]
- **Encoding matters**: Expansion behavior depends on character encoding. Test all encodings the code path supports, not just UTF-8. [9fba2d87f7b85f10-vuln]
- **Integer overflow in size calculations is subtle**: `size_t x = a * b` can silently overflow, causing undersized allocations. Look for checked arithmetic or saturation logic in all size calculations involving attacker-controlled lengths. [9fba2d87f7b85f10-vuln]

## Takeaways
- When auditing string operations, always check size calculations for character-expanding operations across encodings. Unicode case conversion is not 1:1; single characters can expand to multiple bytes (ß→SS). Check allocation size against post-conversion length, not input length. [9fba2d87f7b85f10-vuln]
- To find variants of encoding-expansion bugs, grep for `upcase`, `downcase`, `capitalize`, `swapcase`, `toupper`, `tolower` in parsers and web frameworks, then check if allocation accounts for expansion across ISO-8859-*, Windows-125*, and UTF encodings. Test with ß, Σ, and Turkish İ. [9fba2d87f7b85f10-vuln]
- Framework parameter processing is a critical trust boundary. Enumerate all parameters that frameworks automatically process before application code (HTTP method override, encoding negotiation, multipart boundaries) and trace them to core runtime functions that operate on attacker-controlled data. [9fba2d87f7b85f10-vuln]
- Integer overflow in size calculations is exploitable even with modern allocators. Look for `size_t` calculations involving multiplication of attacker-influenced lengths and expansion factors. Check if validation happens before or after the multiplication. [9fba2d87f7b85f10-vuln]
- Single-byte overflows are not necessarily low-impact. CVE-2026-132825 achieved RCE via one-byte heap overflow. Check what metadata or pointers sit immediately after the buffer and what values the overflow byte can take. [9fba2d87f7b85f10-vuln]
- To find exploitation paths for runtime bugs, map framework entry points that reach vulnerable functions with untrusted input. For Rails apps, audit Rack middleware processing of HTTP headers, multipart parameters, and method override mechanisms. For other frameworks, check body parsers, header normalizers, and routing logic. [9fba2d87f7b85f10-vuln]
- When assessing patch diffs for string operations, check: (1) does it handle expansion ratios, (2) does size calculation use checked arithmetic, (3) are there TOCTOU issues between size check and allocation, (4) what encodings are affected. [9fba2d87f7b85f10-vuln]

## Open questions
- What is the exact set of 103 Unicode characters and their expansion behavior across all 41 encodings identified? A complete reference table would enable systematic testing. [9fba2d87f7b85f10-vuln]
- Do other Ruby standard library string methods (gsub, tr, encode) have similar expansion issues? [9fba2d87f7b85f10-vuln]
- Which other web frameworks (Express.js, Django, Flask, FastAPI) automatically process HTTP parameters with case conversion before authentication? [9fba2d87f7b85f10-vuln]
- What heap allocator behaviors (glibc malloc, jemalloc, tcmalloc) make exploitation more or less reliable for single-byte overflows? [9fba2d87f7b85f10-vuln]

## Sources
- 9fba2d87f7b85f10-vuln: https://www.imperva.com/blog/critical-ruby-string-case-conversion-vulnerabilities-could-lead-to-remote-code-execution/ (CVE-2026-132825 and GHSA-87fm-7w84-j2px: Ruby string case conversion memory corruption, 103 expansion characters across 41 encodings, Rails _method parameter exploitation)
