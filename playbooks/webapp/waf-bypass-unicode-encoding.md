---
agent: webapp
version: 1
updated: '2026-12-15'
last_confirmed: '2026-12-15'
sources: 1
claims: 58
single_source_claims: 31
uncited_claims: 27
confidence: low
from_proposal: 20261203-090956.json
---

# WAF Bypass via Unicode Character Encoding and Charset Truncation

Web Application Firewalls (WAFs) may fail to detect malicious payloads when attackers replace ASCII characters with Unicode equivalents whose lower 8 bits match the original values. Java applications that truncate UTF-16 characters to bytes (discarding upper 8 bits) will reconstruct the original payload after WAF inspection, enabling SQL injection, RCE, path traversal, and other attacks against patched applications.

## When this applies

- Java web applications behind WAFs
- Spring Framework, GeoServer, and other Java-based web frameworks
- Applications with UTF-16 to byte conversion in parameter processing
- File upload features that check extensions or content
- Any scenario where WAF inspects before Java charset conversion

## Triage signals

- Java-based technology stack (Spring, Struts, GeoServer identified in recon)
- WAF blocking known exploit payloads (SQLi, RCE, path traversal)
- File extension validation blocking .jsp, .jspx uploads
- Known CVEs with existing WAF signatures (Spring4Shell CVE-2022-22965, GeoServer CVE-2024-36401)
- Parameter processing, header parsing, or filename handling in Java

## Investigation path

### Test basic Unicode truncation behavior

1. **Identify blocked payload** → Test known malicious pattern and capture WAF block *(via standard exploit attempt)* → Note exact payload and blocking signature [44d811712ef60360-webapp]
2. **Map ASCII to Unicode equivalents** → For each ASCII character in payload, find Unicode characters where `(unicode_value & 0xFF) == ascii_value` *(via Unicode character tables and bit masking)* → Example: 'a' (0x61) maps to U+0161 'š' (lower byte 0x61) [44d811712ef60360-webapp]
3. **Replace payload characters** → Substitute ASCII characters with Unicode equivalents *(via manual replacement or automated tool)* → WAF sees harmless Unicode characters, Java backend truncates to reconstruct original [44d811712ef60360-webapp]
4. **Test obfuscated payload** → Submit Unicode-encoded payload and observe response *(via proxy or curl with proper encoding)* → If WAF allows and backend executes, truncation bypass confirmed [44d811712ef60360-webapp]

### Exploit against known CVEs

1. **Identify patched vulnerability** → Check for CVEs with WAF signatures (Spring4Shell, GeoServer command injection) *(via public CVE databases and program scope)* → Note exact exploit patterns that trigger WAF blocks [44d811712ef60360-webapp]
2. **Apply Unicode encoding** → Replace payload characters with high-byte equivalents *(via substitution table)* → Focus on command characters, SQL keywords, path traversal sequences [44d811712ef60360-webapp]
3. **Test against patched application** → Submit encoded exploit to application with CVE patch and WAF *(via reproduction environment or authorized target)* → Demonstrate that signature-based protection fails while application remains vulnerable to encoded variant [44d811712ef60360-webapp]

### File upload extension bypass

1. **Test extension validation** → Attempt to upload .jsp or .jspx file and observe block *(via file upload feature)* → Capture validation error or WAF signature match [44d811712ef60360-webapp]
2. **Encode dangerous extension** → Replace extension characters with Unicode equivalents *(via character substitution)* → Example: '.jsp' becomes Unicode characters with lower bytes 0x2E, 0x6A, 0x73, 0x70
3. **Submit encoded filename** → Upload file with Unicode-encoded extension *(via multipart form data with proper encoding)* → Check if validation passes and backend reconstructs dangerous extension after truncation [44d811712ef60360-webapp]

### CRLF and header injection

1. **Test for injection point** → Identify parameter reflected in HTTP headers or causing request smuggling *(via standard CRLF injection techniques)* → Note any WAF blocking on \r\n patterns
2. **Encode CRLF sequence** → Use Unicode characters with lower bytes 0x0D (\r) and 0x0A (\n) *(via Unicode character selection)* → WAF may not recognize encoded line breaks [44d811712ef60360-webapp]
3. **Test injection** → Submit encoded CRLF in target parameter *(via HTTP request with Unicode-encoded control characters)* → Check for header injection or response splitting after Java processes truncation

## Common vulnerable patterns

- **Java char to byte cast**: `(byte)char` operations discard upper 8 bits [44d811712ef60360-webapp]
- **String.getBytes() without charset**: Default conversion may truncate UTF-16 to single bytes
- **ISO-8859-1 conversions**: This charset only uses lower 8 bits, enabling systematic truncation
- **WAF normalization gap**: WAF inspects full UTF-16 while backend processes truncated bytes [44d811712ef60360-webapp]

## Proof of impact

- **WAF bypass**: Show blocked payload succeeds when Unicode-encoded
- **Differential handling**: Demonstrate WAF sees harmless Unicode, backend reconstructs malicious ASCII [44d811712ef60360-webapp]
- **CVE exploitation**: Prove patched vulnerabilities remain exploitable via encoding [44d811712ef60360-webapp]
- **Attack type applicability**: Show technique works across SQLi, RCE, path traversal, file upload [44d811712ef60360-webapp]

## Detection ideas

- Normalize all Unicode characters to their potential truncated byte values before applying WAF rules [44d811712ef60360-webapp]
- For each character in request, if `char_value > 0xFF` (outside single-byte range), check if lower 8 bits (`char & 0xFF`) would match malicious patterns [44d811712ef60360-webapp]
- Flag requests containing Unicode characters whose lower bytes form SQL keywords, path traversal sequences (../, .jsp), RCE patterns, or CRLF sequences [44d811712ef60360-webapp]
- Alert on file uploads with Unicode characters in extensions where lower bytes match dangerous types (.jsp, .jspx, .php)
- Monitor for requests with high concentrations of non-ASCII characters in parameters typically containing ASCII-only data

## Pitfalls

- Not all Java applications truncate the same way; test actual conversion behavior on target
- Some WAFs may already normalize Unicode before pattern matching; verify bypass works in target environment
- Character encoding in HTTP requests must be properly set to deliver Unicode to backend
- Building complete substitution tables requires understanding which Unicode ranges have exploitable lower bytes
- Testing on production may require authorization; demonstrate on reproduction environment first

## Related techniques

- Double URL encoding to bypass input filters
- Mixed charset attacks (UTF-7, UTF-8 overlong sequences)
- Case manipulation and normalization bypasses
- Null byte injection in Java string handling

## Takeaways

- When a Java application blocks your payload, map each ASCII character to Unicode equivalents where `(unicode_value & 0xFF)` matches the original—if the backend truncates to bytes, your obfuscated payload reconstructs after WAF inspection [44d811712ef60360-webapp]
- Test Unicode encoding bypass specifically against known CVEs with existing WAF rules (Spring4Shell CVE-2022-22965, GeoServer CVE-2024-36401)—signature-based detection may fail on encoded variants even when application is patched [44d811712ef60360-webapp]
- For file upload bypasses on Java apps, replace extension characters (.jsp, .jspx) with Unicode equivalents whose lower bytes match, then monitor whether backend reconstructs the dangerous extension after validation [44d811712ef60360-webapp]
- Build a systematic substitution table: for each ASCII value 0x00-0x7F, enumerate Unicode characters where `(unicode & 0xFF) == ascii`—automate payload generation rather than manual replacement [44d811712ef60360-webapp]
- When recon reveals Java frameworks (Spring, Struts, GeoServer), prioritize testing Unicode encoding bypass as the truncation behavior is language-specific, not application-specific [44d811712ef60360-webapp]
- Search Java codebases for vulnerable patterns: `(byte)char` casts, `String.getBytes()` without charset parameter, ISO-8859-1 conversions—use these as grep patterns during code review [44d811712ef60360-webapp]
- Test CRLF injection with Unicode characters whose lower bytes are 0x0D and 0x0A to check if request smuggling protections normalize before detecting HTTP injection patterns [44d811712ef60360-webapp]
- Look for exploitable Unicode ranges beyond Latin Extended-A: test Halfwidth/Fullwidth Forms (U+FF00-U+FFEF) where lower bytes often match ASCII [44d811712ef60360-webapp]

## Real-world cases

- Ghost Bits technique (Black Hat Asia 2026): Disclosed as novel encoding-based bypass class exploiting UTF-16 to byte truncation in Java. Successfully bypassed WAF protections for Spring4Shell (CVE-2022-22965) and GeoServer (CVE-2024-36401) using Unicode character substitution where lower 8 bits matched original payload characters [44d811712ef60360-webapp]

## Open questions

- What specific Unicode character ranges are most commonly exploitable for each attack type (SQLi, RCE, path traversal)? [44d811712ef60360-webapp]
- Do other languages/frameworks beyond Java exhibit similar truncation behavior during character encoding conversion? [44d811712ef60360-webapp]
- Are there public PoC tools demonstrating Ghost Bits encoding for testing? [44d811712ef60360-webapp]
- Which Java frameworks beyond Spring and GeoServer have been confirmed vulnerable to this bypass? [44d811712ef60360-webapp]

## Sources

- [44d811712ef60360-webapp](https://www.imperva.com/blog/ghost-bits-imperva-customers-protected-against-unicode-encoding-bypass-attacks/)