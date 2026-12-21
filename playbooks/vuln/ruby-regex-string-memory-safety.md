---
agent: vuln
version: 1
updated: '2026-12-15'
last_confirmed: '2026-12-15'
sources: 1
claims: 37
single_source_claims: 22
uncited_claims: 15
confidence: low
from_proposal: 20261201-102945.json
---

# Ruby Regular Expression and String Handling Memory-Safety Vulnerabilities

## When it applies
- Auditing Ruby applications that compile user-supplied regular expressions (search features, input validation, templating engines)
- Reviewing Ruby standard library code for memory-safety issues in regex compilation, string case conversion, and character encoding operations
- Investigating Ruby vulnerabilities in production applications (Rails, Sinatra, Jekyll, etc.) that process untrusted input
- Hunting for variants after disclosure of Ruby regex or string handling bugs

## Root cause patterns
Seven distinct memory-safety bug classes in Ruby's regex engine and string operations:

### 1. Heap overflow via string case conversion (GHSA-34m4-m9fh-gqp5)
**Critical severity, RCE PoC exists**  
One-byte heap overflow when Ruby converts string case in certain single-byte encodings (ISO-8859-1, Windows-1252). The overflow occurs because case mappings can expand strings, and buffer allocation doesn't account for the expansion in all code paths. [29eb33240b0fe571-vuln]

### 2. Double-free via regex character-class intersection (GHSA-7x2q-68qv-6p8x)
**Critical severity, RCE PoC exists**  
Double-free when compiling a regex with the character-class intersection operator (&&). The bug occurs because intersection creates temporary objects during compilation that get freed twice—once during normal cleanup and once on error or during nested processing. [29eb33240b0fe571-vuln]

### 3. Heap overflow via regex compilation size overflow (GHSA-3p8q-wmhx-vm2w)
**Critical severity, RCE PoC exists**  
Heap overflow when the size of a compiled regular expression overflows during pattern compilation. The compiled form expands significantly from the source pattern, and size calculations can overflow before heap allocation, leading to undersized buffers. [29eb33240b0fe571-vuln]

### 4. Heap overflow via large case conversion result (GHSA-87fm-7w84-j2px)
**High severity, RCE PoC exists**  
Heap overflow when case conversion produces a result larger than 4 GiB. While the size requirement makes exploitation difficult in most scenarios, it's theoretically possible in long-running processes with large input. [29eb33240b0fe571-vuln]

### 5. Heap overflow via Regexp#to_s (GHSA-7whj-cfh7-xgm4)
**High severity, RCE PoC exists**  
Heap overflow when converting a crafted compiled regular expression back into text using the Regexp#to_s method. The serialization doesn't properly bound the output buffer based on the actual compiled size. [29eb33240b0fe571-vuln]

### 6. Out-of-bounds read in case-insensitive matching (GHSA-wpqw-5qxg-m68r)
**High severity, attacker-controlled memory corruption**  
Out-of-bounds read during case-insensitive pattern matching. PoC demonstrates attacker-controlled memory corruption; RCE is deemed possible but not yet demonstrated. [29eb33240b0fe571-vuln]

### 7. Out-of-bounds read via case-insensitive backreference (GHSA-pvgc-g7gj-pv6h)
**Moderate severity, memory disclosure or crash**  
Out-of-bounds read when matching a case-insensitive backreference against a crafted subject string. Unlike the other bugs, this triggers during matching (not compilation), meaning even developer-written patterns can be exploited if they contain case-insensitive backreferences and match against attacker-controlled input. [29eb33240b0fe571-vuln]

## Trust boundaries
- **Regex pattern compilation**: Applications that compile attacker-controlled patterns (via Regexp.new, Regexp.compile, or /.../ with interpolated variables) are vulnerable to bugs 1-6 above.
- **Case-insensitive backreference matching**: Applications that match attacker-controlled strings against developer-written patterns containing case-insensitive backreferences (e.g., /(.*)\1/i) are vulnerable to bug 7. This is a **distinct attack surface** from pattern compilation.
- **String case conversion**: Applications that call .upcase, .downcase, .swapcase, or .capitalize on attacker-controlled strings in single-byte encodings are vulnerable to bug 1.

## Investigation path

### Finding unsafe regex usage patterns
1. **Grep for dynamic regex compilation**: Search Ruby codebase for `Regexp.new`, `Regexp.compile`, and string interpolation inside regex literals (e.g., `/#{user_input}/`). These are the highest-risk patterns—they compile attacker-controlled regex patterns. [29eb33240b0fe571-vuln]

2. **Check for case-insensitive backreferences in fixed patterns**: Search for regexes with `/i` flag that contain backreferences (`\1`, `\2`, etc.). Even if the pattern is fixed by developers, it's vulnerable if it matches against user input. [29eb33240b0fe571-vuln]

3. **Audit string case conversion on untrusted input**: Grep for `.upcase`, `.downcase`, `.swapcase`, `.capitalize` calls on variables derived from request parameters, file input, or external APIs. Check the string encoding—ISO-8859-1 and Windows-1252 are highest risk. [29eb33240b0fe571-vuln]

4. **Reproduce with crafted input**: For each identified code path:
   - Pattern compilation bugs: craft regex patterns with character-class intersection (&&), deeply nested groups, or patterns that expand significantly when compiled
   - Case conversion bugs: test strings near memory limits (4 GiB) or in single-byte encodings
   - Backreference bugs: craft subject strings with unusual character sequences that trigger OOB reads during case-insensitive backreference matching [29eb33240b0fe571-vuln]

5. **Test with AddressSanitizer**: Run Ruby with ASAN enabled (`./configure --with-asan && make`) to catch memory corruption at the exact instruction. ASAN output shows the allocation site, the freed/OOB access site, and the corrupted memory region. [29eb33240b0fe571-vuln]

### Auditing Ruby regex engine internals
6. **Focus on size calculations in compilation**: Grep Ruby source for regex compilation entry points (regcomp.c, re.c). Trace size calculations through integer conversions and check for overflow before allocation. Look for patterns like `size * expansion_factor` without overflow checks. [29eb33240b0fe571-vuln]

7. **Check cleanup paths for double-frees**: For each operator that creates temporary objects during regex compilation (intersection, union, nested groups), verify that cleanup runs exactly once on success and once on error. Use refcount tracing or manual code inspection. [29eb33240b0fe571-vuln]

8. **Audit case-mapping tables**: String case conversion relies on Unicode case-mapping tables. Check whether buffer allocation accounts for the maximum possible expansion (some characters expand from 1 byte to 2+ bytes when case-mapped). [29eb33240b0fe571-vuln]

9. **Test backreference matching separately**: Case-insensitive backreference matching is implemented separately from normal matching. Audit the case-folding logic in backreference comparison code—look for off-by-one errors, incorrect length calculations, or missing bounds checks. [29eb33240b0fe571-vuln]

## Variant hypotheses
- **Other regex operations**: If pattern compilation and matching have bugs, check substitution (gsub, sub) and splitting (split with regex) for similar memory-safety issues—they share much of the same regex engine code. [29eb33240b0fe571-vuln]
- **Other Ruby string operations**: If case conversion has heap overflows, audit other string transformations: encoding conversion (encode, force_encoding), normalization (unicode_normalize), and character class operations (tr, delete, squeeze). [29eb33240b0fe571-vuln]
- **Other language regex engines**: If Ruby's regex engine has these bugs, check other Oniguruma-based engines (PHP's mb_ereg, Rust onig crate) and similar PCRE-style engines (Python re, Perl, JavaScript RegExp) for the same patterns. [29eb33240b0fe571-vuln]
- **Serialization/deserialization of compiled regexes**: If Regexp#to_s has a heap overflow, check Marshal.dump and Marshal.load with Regexp objects for similar size-calculation bugs. [29eb33240b0fe571-vuln]

## Detection ideas
- **Monitor regex compilation errors**: Log and alert on Regexp::Error exceptions, especially repeated failures from the same source. These may indicate fuzzing or exploitation attempts. [29eb33240b0fe571-vuln]
- **Rate-limit regex compilation**: If applications allow user-supplied patterns, rate-limit compilation attempts per user/session to slow down exploitation and fuzzing.
- **Alert on large case-conversion operations**: Flag string case conversions on inputs larger than 1 GB, especially in single-byte encodings.
- **Process crash monitoring**: Alert on Ruby process crashes (SIGSEGV, SIGABRT) with stack traces in regex or string handling code (regcomp.c, re.c, string.c).

## Pitfalls
- **Fixed developer patterns can still be vulnerable**: Don't assume that only dynamic regex compilation is dangerous. Bug 7 (case-insensitive backreference OOB read) triggers during matching, so even hardcoded patterns are at risk if they contain `/i` and backreferences. [29eb33240b0fe571-vuln]
- **Exploitability varies by bug class**: Heap overflows with RCE PoCs (bugs 1-5) are more severe than OOB reads without demonstrated RCE (bugs 6-7). Prioritize patching based on actual risk, not just CVSS score.
- **Encoding matters**: The case-conversion bug only affects single-byte encodings (ISO-8859-1, Windows-1252). UTF-8 strings may not be vulnerable. Check the application's default encoding and input validation.
- **Size requirements can limit exploitation**: The 4 GiB case-conversion bug is theoretically exploitable but practically difficult. Don't dismiss it entirely—long-running services with large inputs may still be at risk. [29eb33240b0fe571-vuln]

## Takeaways
- In regex engines, audit all paths where pattern size calculations can overflow before allocation—especially during compilation when operators like character-class intersection (&&) expand the compiled form. Check for integer overflow before heap allocation and verify that serialization (Regexp#to_s) uses the actual compiled size, not a stale cached value. [29eb33240b0fe571-vuln]
- String case-conversion functions in parsers are high-value targets: single-byte encodings (ISO-8859-1, Windows-1252) often have off-by-one bugs when upper/lower case mappings expand strings. Check every case-conversion for: (1) correct buffer size calculation including expansion, (2) proper handling when result exceeds expected size (especially near 4 GiB boundary), (3) bounds validation on both input and output. [29eb33240b0fe571-vuln]
- The trust boundary for regex engines is at pattern compilation AND at matching. Applications that compile user-supplied patterns are at risk (bugs 1-6), but applications that match user-supplied strings against developer-written patterns with case-insensitive backreferences are also at risk (bug 7). Audit both surfaces separately. [29eb33240b0fe571-vuln]
- Double-free bugs in parsers often cluster around error-handling paths and complex operators. In Ruby's case, character-class intersection (&&) triggered it—likely because intersection creates temporary objects that get freed twice on error or during nested processing. To find variants: look for operators that create temporary parse structures, check all cleanup paths (success and error), verify reference counting around object lifetime. [29eb33240b0fe571-vuln]
- When a project patches its regex engine multiple times in short succession (October and November Ruby releases), it signals either: (1) systematic fuzzing campaign underway, or (2) related bugs found during patch development. Both suggest high variant likelihood—prioritize auditing sibling code in the same engine and checking if other language runtimes use similar regex implementations (Oniguruma-based engines in PHP, Rust). [29eb33240b0fe571-vuln]
- To confirm exploitability of memory-corruption bugs in interpreters: verify the primitive (read/write/free), check ASLR/heap layout predictability, and test whether the interpreter allows sufficient control over heap state before triggering the bug. Ruby's five RCE PoCs suggest heap layout is controllable enough for reliable exploitation. [29eb33240b0fe571-vuln]

## Sources
- 29eb33240b0fe571-vuln: https://thehackernews.com/2026/11/ruby-releases-fixes-for-7-regex-and.html (Ruby 4.0.10, 3.4.13, 3.3.14 patches for 7 regex and string handling vulnerabilities, 5 with RCE PoCs)