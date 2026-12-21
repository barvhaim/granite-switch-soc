---
agent: vuln
version: 1
updated: '2026-12-15'
last_confirmed: '2026-12-15'
sources: 1
claims: 17
single_source_claims: 12
uncited_claims: 5
confidence: low
from_proposal: 20261205-221011.json
---

# Encoding truncation and normalisation mismatch (WAF/filter bypass)

## When it applies
- A WAF, filter or validator inspects input that a backend then decodes or narrows differently. The documented case is Java turning 16-bit UTF-16 chars into 8-bit bytes. [44d811712ef60360]
- You are re-testing a patched CVE whose fix is a string or pattern check, e.g. blocking `.jsp` or known exploit strings. [44d811712ef60360]

## Root cause
The backend turns a wide char into a byte and drops the upper 8 bits. A Unicode char whose low byte equals an ASCII byte therefore becomes that ASCII byte after inspection. Example: U+0161 'š' & 0xFF = 0x61 'a'. The WAF sees harmless Unicode, while the backend runs SQLi, path traversal, CRLF, an upload of a `.jsp` file, or RCE. [44d811712ef60360]

## Investigation path
1. **Find narrowing sinks in the backend.** Grep Java code for:
   - `(byte)` casts applied to char values
   - `String.getBytes()` called without a charset
   - ISO-8859-1 conversions
   - hand-written char-to-byte loops on paths that reach SQL, file paths, headers or command execution. [44d811712ef60360]
2. **Build a substitution table.** For each ASCII byte in the payload, list the code points where `(cp & 0xFF) == byte`. Then generate payloads automatically. One source says exploits used the Latin Extended-A (U+0100–U+017F) and Halfwidth/Fullwidth (U+FF00–U+FFEF) blocks. [44d811712ef60360]
3. **Test against a real WAF + backend pair.** Send the same logical payload in plain and substituted form, and confirm the substituted one passes the WAF and runs on the backend. Only a working end-to-end run counts as confirmed. [44d811712ef60360]
4. **Bring patched CVEs back.** Apply the substitution to public exploits whose fix or WAF rule matches on strings. The technique was demonstrated against Spring4Shell (CVE-2022-22965) and GeoServer CVE-2024-36401. [44d811712ef60360]
5. **Cover every bug class** that reaches the narrowing sink: SQLi, RCE, file-upload extension checks, path traversal and CRLF. [44d811712ef60360]

## Variant hypotheses
- Other languages with wide chars or lossy decoding, e.g. C# char, wchar_t→char casts, or Python's `errors='ignore'`. This is open; the card did not confirm any of them. [44d811712ef60360]
- Any two-layer stack (proxy→app, validator→ORM) where the layers normalise input differently.

## Detection ideas
- WAF normalisation: for every char above 0xFF, also build a variant using `char & 0xFF`, and match rules against both the original and the variant. This is how Imperva's fix is described. [44d811712ef60360]
- Hunting in logs: flag requests whose low bytes join up into attack syntax such as `'`, `;`, `../` or SQL keywords. Baseline normal multilingual traffic first to avoid false positives. [44d811712ef60360]

## Pitfalls
- A WAF rule added for a CVE without Unicode normalisation is likely bypassable. Check rule diffs for this. [44d811712ef60360]
- Not every Java conversion truncates; which frameworks do is still an open question. Prove the sink truncates before you claim the bypass. [44d811712ef60360]

## Sources
- 44d811712ef60360: https://www.imperva.com/blog/ghost-bits-imperva-customers-protected-against-unicode-encoding-bypass-attacks/
