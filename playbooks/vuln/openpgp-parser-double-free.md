---
agent: vuln
version: 1
updated: '2026-12-15'
last_confirmed: '2026-12-15'
sources: 1
claims: 38
single_source_claims: 16
uncited_claims: 22
confidence: low
from_proposal: 20261204-082832.json
---

# Double-Free Vulnerabilities in OpenPGP/Certificate Parsers

## When it applies
- Auditing cryptographic libraries that parse OpenPGP keys, X.509 certificates, or other ASN.1/structured formats
- Investigating memory corruption vulnerabilities in mail clients, encryption tools, or any software using GPGME or similar libraries
- Reviewing code that reallocates buffers to handle variable-length input (user IDs, extensions, comments)
- Patch diffing or variant hunting after disclosure of parser memory-safety bugs

## Root cause pattern
Parsers that handle variable-length fields often reallocate buffers when input exceeds initial capacity. The classic double-free pattern emerges when:
1. Code allocates a buffer and stores the pointer
2. Reallocation is attempted when input is too large
3. On reallocation **success**, the pointer is updated to the new address
4. On reallocation **failure**, the code returns an error but leaves the old pointer unchanged
5. Cleanup code runs and frees the old pointer (which was already freed by the failed realloc)

The bug is in the asymmetric handling: the new pointer is only recorded on success, but the old memory is freed in both cases. [3b426a1ae4872b68-vuln]

## Investigation path
1. **Identify variable-length field parsers**: Grep for code that parses user IDs, comments, extension fields, or any attacker-controlled variable-length data in certificate/key formats. These are high-value targets because attackers fully control the length. [3b426a1ae4872b68-vuln]

2. **Trace reallocation call sites**: Search for `realloc()`, `reallocarray()`, or equivalent in parsing code. For each call, check:
   - Where is the returned pointer stored?
   - Is the update conditional on success?
   - What happens to the old pointer if realloc fails?
   - Does cleanup code assume the old pointer is still valid? [3b426a1ae4872b68-vuln]

3. **Check error-path cleanup**: Trace from realloc failure through all error returns to cleanup functions. Check whether cleanup tries to free memory that realloc already freed. The cleanup code often doesn't know whether realloc succeeded or failed. [3b426a1ae4872b68-vuln]

4. **Example from GPGME**: In `read_status()` and `read_colon_line()`, when parsing long user IDs, the code reallocated buffers but only updated the pointer on success. An error during reallocation left a stale pointer to freed memory, which cleanup then freed again. [3b426a1ae4872b68-vuln]

5. **Audit sibling functions**: When you find the pattern in one parsing routine, check all similar routines in the same codebase. GPGME had the bug in both `read_status()` and `read_colon_line()`, suggesting the pattern was replicated. [3b426a1ae4872b68-vuln]

6. **Test with oversized input**: Craft test keys/certificates with unusually long user IDs, subject names, or extension fields. Verify that the parser handles them without crashes or memory corruption. [3b426a1ae4872b68-vuln]

## Variant hypotheses
- Other GPGME parsing routines that handle variable-length fields: attribute parsing, signature data, key metadata [3b426a1ae4872b68-vuln]
- Other OpenPGP libraries (GnuPG itself, Botan, OpenPGP.js, Sequoia-PGP) with similar reallocation patterns in key parsing
- X.509 certificate parsers (OpenSSL, GnuTLS, mbedTLS, NSS) that reallocate for long subject names, issuer fields, or extensions
- ASN.1 parsers in general: any code that handles variable-length TLV (tag-length-value) structures
- Applications that statically link or vendor old GPGME versions: even after system updates, they remain vulnerable [3b426a1ae4872b68-vuln]

## Exploitation considerations
- **Attack surface**: Any code path that parses attacker-supplied keys without user interaction. Mail clients that automatically import keys from signed messages, keyservers that parse uploaded keys, and applications that validate signatures on untrusted data are all reachable. [3b426a1ae4872b68-vuln]
- **Trigger vector**: Craft an OpenPGP key with a user ID long enough to trigger reallocation. The exact threshold depends on the parser's initial buffer size. [3b426a1ae4872b68-vuln]
- **Exploitation primitive**: Double-free typically provides heap metadata corruption, which can be leveraged for arbitrary write primitives in modern heap implementations. Exploitability depends on allocator and OS protections.

## Detection ideas
- Enable AddressSanitizer or Valgrind during testing to catch double-free conditions
- Monitor for crashes in key-parsing code paths, especially with memory corruption signatures (SIGSEGV in free() or malloc internals)
- Check application logs for failures when processing keys with unusually long fields

## Pitfalls
- **Statically linked libraries don't get patched by OS updates**: When a library bug is fixed, check which applications statically link the library or vendor their own copy. These won't receive automatic updates. [3b426a1ae4872b68-vuln]
- **Not all realloc patterns are vulnerable**: If the code properly handles realloc failure (e.g., keeps the old pointer valid or doesn't free on failure), the double-free won't occur. Always trace the full error path.
- **Length limits may prevent triggering**: Some parsers have hard limits on field sizes that prevent reaching the reallocation code. Check whether attacker-controlled input can actually reach the vulnerable realloc.

## Takeaways
- When auditing parsers that reallocate buffers for variable-length input, verify that pointer updates happen on **both** success and failure paths, or that cleanup correctly distinguishes between the two cases. [3b426a1ae4872b68-vuln]
- Double-free bugs often hide in error paths that are rarely tested. Fuzzing with malloc failure injection (e.g., using `LD_PRELOAD` to make malloc/realloc randomly fail) can expose these. [3b426a1ae4872b68-vuln]
- In libraries with multiple similar parsing functions (like `read_status()` and `read_colon_line()` in GPGME), the same bug pattern often appears in all of them. Check every sibling function. [3b426a1ae4872b68-vuln]
- Variable-length fields controlled by attackers (user IDs, comments, extensions) are higher-value targets than fixed-size fields. Prioritize auditing their parsing code. [3b426a1ae4872b68-vuln]
- To find variants after a GPGME-like disclosure, grep for `realloc` in OpenPGP and X.509 parsing libraries, then trace whether the returned pointer is unconditionally stored or only on success. [3b426a1ae4872b68-vuln]

## Sources
- 3b426a1ae4872b68-vuln: https://thehackernews.com/2026/11/gnupg-warns-critical-gpgme-flaw-could.html (GPGME CVE-2026-129975: double-free in read_status() and read_colon_line() triggered by long OpenPGP user IDs)
