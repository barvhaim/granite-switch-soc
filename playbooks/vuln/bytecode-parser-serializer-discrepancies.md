---
agent: vuln
version: 1
updated: '2026-12-15'
last_confirmed: '2026-12-15'
sources: 1
claims: 63
single_source_claims: 27
uncited_claims: 36
confidence: low
from_proposal: 20261120-091326.json
---

# Bytecode and Structured Format Parser-Serializer Discrepancies

## When it applies
- Auditing bytecode transformation systems (Java ASM, Python bytecode rewriters, .NET IL transformers)
- Reviewing security sandboxes that rewrite or instrument code before execution
- Investigating encoding bugs in serialization libraries
- Analyzing polyglot file formats and parser differentials

## Root cause pattern
Security transformations that parse untrusted bytecode/IR, rewrite it for safety, and serialize it for execution create a trust boundary between the parser and serializer. If these components disagree about how input is interpreted or output is encoded, attackers can craft input that:
1. Parses as safe/innocuous to the sanitizer
2. Serializes to malicious output due to encoding transformation
3. Executes with privileges/capabilities that should have been removed

Two specific patterns:

### 1. Integer overflow in length fields
Serialization code writes length fields (strings, arrays, structures) without validating that the length fits in the allocated space (typically 2 bytes for UTF-8 strings). When length overflows, the parser skips the "wrong" number of bytes and re-interprets attacker-controlled data as privileged structures. [fa23aa184436fde3]

### 2. Encoding normalization amplification
Parser accepts multiple encodings of the same data (lenient parsing), but serializer normalizes to a canonical form. If normalized form is larger than input, attacker can smuggle oversized data that triggers condition #1. Example: ASM accepts literal null bytes (invalid MUTF-8) but serializes as 2-byte MUTF-8 encoding, doubling size. [fa23aa184436fde3]

## Investigation path

### Mapping the transformation pipeline
1. **Identify all trust boundaries**: Trace untrusted input through parsing → in-memory representation → transformation/rewriting → serialization → execution. Each transition is a potential discrepancy point. [fa23aa184436fde3]
2. **Enumerate parsers and serializers**: For each format (Java classfiles, Python .pyc, .NET assemblies), identify which libraries/functions handle parsing vs writing. Check if they're maintained by the same team or use consistent validation. [fa23aa184436fde3]
3. **Compare parser and serializer specs**: Parser may accept multiple encodings (MUTF-8, UTF-8, UTF-16) while serializer outputs only one. Parser may be lenient (accept malformed input) while serializer is strict. Document these differences. [fa23aa184436fde3]

### Finding encoding discrepancies
4. **Check length field handling**: For every serialization path that writes length fields, verify:
   - Is there overflow validation (e.g., `if (length > 65535) throw exception`)?
   - What happens when length overflows—silent truncation, wrap-around, or error?
   - Are length calculations done in wider types (uint32_t) then checked before narrow cast to uint16_t? [fa23aa184436fde3]
5. **Test encoding amplification**: For string/array/blob serialization, test inputs that expand during normalization:
   - Null bytes in UTF-8 contexts (MUTF-8 encodes as 2 bytes)
   - Surrogate pairs, combining characters, normalization forms (NFC vs NFD)
   - Escape sequences, encoding directives
   - Check if parser accepts denormalized input and serializer normalizes it [fa23aa184436fde3]
6. **Fuzz with boundary sizes**: For a 2-byte length field, test inputs with:
   - Encoded size exactly 65535 bytes
   - Encoded size 65536 bytes (overflow to 0)
   - Encoded size 65537 bytes (overflow to 1)
   - Input size 32768 items that each double on encoding (→ 65536 bytes) [fa23aa184436fde3]

### Constructing polyglot exploits
7. **Use disassemblers to inspect serializer output**: Tools like Krakatau (Java), `javap -v`, or custom bytecode hexdumps show the exact byte-level structure. Identify where your injected data appears and what structures surround it. [fa23aa184436fde3]
8. **Craft input that survives transformation**: Build input where:
   - Bytes 0-N parse as safe structures to the sanitizer
   - After serialization (with overflow/encoding), bytes N+1 onward parse as privileged structures to the executor
   - Use disassembler output to align attacker-controlled bytes with target structure offsets (constant pool indices, method descriptors) [fa23aa184436fde3]
9. **Test the polyglot**: Feed the crafted input through the full pipeline. Verify:
   - Sanitizer accepts it (no errors/warnings)
   - Serialized output contains injected structures
   - Executor parses injected structures as intended (e.g., custom ClassLoader, privileged method) [fa23aa184436fde3]

### Validating exploitation
10. **Confirm security bypass**: For sandbox bypasses, demonstrate that the polyglot achieves actions the sandbox should prevent:
    - Load arbitrary classes (Java: custom ClassLoader)
    - Execute privileged operations (ClassLoader.defineClass with AllPermission)
    - Bypass permission checks (AccessController.doPrivileged) [fa23aa184436fde3]

## Variant hypotheses
- **Other bytecode transformation systems**: Python bytecode rewriters (PEP 578 audit hooks, import hooks), .NET obfuscators/instrumenters, WASM module transformers, LLVM IR passes—any system that parses untrusted code, rewrites it, and re-serializes. [fa23aa184436fde3]
- **Other encoding mismatches**: Check for UTF-16 ↔ UTF-8 mismatches, character set conversions (ASCII → EBCDIC), base64 padding/whitespace handling, URL encoding normalization. [fa23aa184436fde3]
- **Other length field overflows**: Beyond 2-byte fields, check 1-byte (255 max), 3-byte (some custom formats), and 4-byte (if calculated in 64-bit types then cast down). [fa23aa184436fde3]
- **Other structured formats with length fields**: Protocol buffers, ASN.1, TLV structures, file format headers (ZIP, PNG, PDF)—anywhere size fields precede variable-length data. [fa23aa184436fde3]

## Exploitation example: ASM UTF-8 overflow in Google App Engine
Google App Engine's Java sandbox used ASM to rewrite untrusted classfiles, wrapping all security-sensitive methods. The exploit:

1. **Overflow trigger**: Crafted classfile with string constant containing 32768 null bytes (U+0000)
2. **Encoding amplification**: ASM parser accepts literal nulls (invalid MUTF-8) but serializer encodes each null as 2-byte MUTF-8 sequence (0xC0 0x80), producing 65536-byte output
3. **Integer overflow**: ASM writes 65536 as 2-byte length field, overflows to 0
4. **JVM re-parsing**: JVM reads length=0, skips 0 bytes of "string data", parses subsequent attacker-controlled bytes as next constant pool entry
5. **Polyglot payload**: Injected bytes form a malicious `Exploit` class extending `ClassLoader` with `sneakyLoad(byte[], ProtectionDomain)` method
6. **Privilege escalation**: `Main` class (safe, passed ASM checks) calls `Exploit.sneakyLoad` with `new ProtectionDomain(null, new AllPermission())`, loads `Payload` class with full permissions, escapes sandbox [fa23aa184436fde3]

## Detection ideas
- **Runtime bytecode analysis**: Before class loading, verify that the classfile parses consistently when read by multiple parsers (ASM, javap, JVM). Alert on discrepancies.
- **Length field validation**: Insert assertions in serialization code: before writing a length field, verify `encoded_length <= MAX_FOR_FIELD_WIDTH`. Log violations.
- **Encoding normalization checks**: Before and after transformation, compare encoded sizes. Alert if output is significantly larger than input (>10% growth suggests encoding amplification).
- **Constant pool integrity**: Validate that constant pool entry boundaries are consistent—no overlapping entries, no entries extending past pool end.
- **Transform stability**: Run sanitizer on its own output (`transform(transform(input))`). If output differs, the transform is not idempotent and may be vulnerable to polyglot attacks. [fa23aa184436fde3]

## Pitfalls
- **Parser leniency is a feature**: Many parsers intentionally accept malformed input for robustness (error recovery, backward compatibility). This creates security bugs when paired with strict serializers. [fa23aa184436fde3]
- **Specs are incomplete**: JVM classfile spec doesn't document all parser behaviors (like pre-45.3 version short field width). Always test against actual implementations, not just specs. [fa23aa184436fde3]
- **Overflow detection is insufficient**: Checking for overflow after the fact (catching exceptions) doesn't prevent exploitation—the serialized output already contains malicious data. Validate before serialization. [fa23aa184436fde3]
- **Client-side validation doesn't help**: Validating input classfiles before sending to the server is bypassed by attackers who craft requests directly. All validation must happen server-side, in the transformation pipeline itself. [fa23aa184436fde3]

## Takeaways
- When auditing bytecode rewriting or transformation systems, map the complete pipeline: parser → in-memory representation → transformer → serializer → executor. Test for discrepancies at each boundary by feeding malformed/edge-case input through the full chain and comparing parser interpretations. [fa23aa184436fde3]
- Integer overflows in length fields are especially dangerous in structured formats because they cause parsers to skip attacker-controlled data, which gets re-interpreted as high-privilege structures. Always validate size before writing length fields: `assert(encoded_size <= MAX_UINT16)` before casting. [fa23aa184436fde3]
- To find encoding confusion bugs: compare input validation rules with output encoding rules. If parser accepts multiple encodings (denormalized UTF-8, literal null bytes, surrogate pairs) but serializer normalizes, attacker can smuggle oversized data. Grep for encoding conversion functions and check if input size validation accounts for expansion. [fa23aa184436fde3]
- To construct polyglot files that bypass sanitizers: use disassemblers to inspect exact byte-level output of your sanitizer, then work backward to craft input that produces those bytes after transformation. Tools like Krakatau that show constant pool indices and byte offsets are essential for aligning injected data with target structure offsets. [fa23aa184436fde3]
- Defense technique: run the transformer on its own output (`transform(transform(input))`) and reject input if outputs differ. This detects parser differentials where first pass produces output the second pass interprets differently. Implement as a validation gate in sandbox entry points. [fa23aa184436fde3]
- To find variants: search for other systems with parse → transform → serialize → execute pipelines: Python import hooks with .pyc rewriting, .NET assemblies with IL instrumentation, WASM module transformers, LLVM IR optimization passes. Audit each for length field overflows and encoding normalization amplification. [fa23aa184436fde3]
- ClassLoader.defineClass is an intentional Java permission escalation primitive—it allows granting arbitrary permissions to loaded classes. When auditing sandboxes that allow custom classloaders, verify that all paths to defineClass (direct calls, reflection, MethodHandles) are wrapped or blocked. [fa23aa184436fde3]

## Sources
- fa23aa184436fde3: https://blog.polybdenum.com/2021/05/05/how-i-hacked-google-app-engine-anatomy-of-a-java-bytecode-exploit.html (Google App Engine Java sandbox bypass via ASM UTF-8 length overflow, MUTF-8 encoding amplification, polyglot classfile construction, ClassLoader.defineClass privilege escalation)
