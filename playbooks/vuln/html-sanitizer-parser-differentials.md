---
agent: vuln
version: 1
updated: '2026-12-15'
last_confirmed: '2026-12-15'
sources: 1
claims: 33
single_source_claims: 17
uncited_claims: 16
confidence: low
from_proposal: 20261206-033049.json
---

# HTML sanitizer vs browser parser differentials

## When it applies
- Auditing an HTML sanitizer library, or an app/WebUI that renders sanitized rich HTML (webmail, forums, editors) [8c1700e5b042e9dc].
- Hunting mutation XSS after a new HTML spec feature ships [8c1700e5b042e9dc].
- Boundary: you own the parser and code-level bug. The web-app specialist owns the app-level XSS impact.

## How the bugs were found
- Live differential testing beat code reading. Feed payloads to each of the 15 sanitizers, then load the output in real browsers (Chrome, Firefox, Safari, including Safari Technology Preview) and compare the DOM that results. Set up that harness first [8c1700e5b042e9dc].
- Use Shazzer to enumerate characters that mean different things to different parsers. Use Frag to rebuild exfiltrated tokens from overlapping 3-character windows [8c1700e5b042e9dc].

## Investigation checklist (run each against each sanitizer)
1. **Attribute allowlist threat model.** Every allowed attribute needs a threat model, not just the obvious script attributes [8c1700e5b042e9dc]:
   - `name` on img or form clobbers `document.getElementById` and `querySelector`. Symfony, AntiSamy and Loofah allowed it.
   - `for` on label targets elements outside the sanitized fragment (HTMLSanitizer allowed it).
   - `contenteditable` enables paste-based CSS exfiltration in Firefox (Loofah and HtmlSanitizer allowed it).
2. **Formatting-element reconstruction.** An unclosed `<a id=x>` inside `<p>` is cloned after `</p>`. One input element becomes two with the same id, which enables `x.y` clobbering. Test a, b, i, em, strong and the other formatting elements [8c1700e5b042e9dc].
3. **Numeric entity integer overflow.**
   - `&#x100000061;` wraps to 0x61 ('a') in OWASP java-html-sanitizer, AntiSamy and HtmlSanitizer, while the browser renders U+FFFD.
   - `0xFFFFFFFF` (-1) crashed AntiSamy.
   - Compare the sanitizer's integer width with the Unicode maximum of 0x10FFFF [8c1700e5b042e9dc].
4. **Serialization of non-void elements.** AntiSamy emits `<textarea/>`, which browsers treat as an unclosed textarea that swallows later content. Grep serializers for self-closing output of non-void elements [8c1700e5b042e9dc].
5. **Comment data rewriting.**
   - With AntiSamy's preserveComments on, stripping `[if IE]` turns `--[if IE]-!>` into `---!>`.
   - The serializer only checks for `-->`, but browsers also close comments on `--!>`, so the img executes.
   - Grep for any transformation of comment.data between parse and serialize [8c1700e5b042e9dc].
6. **Foreign-content mode switches.**
   - Safari treats `&#15;` (0x0F) as `/` in the annotation-xml `encoding` attribute.
   - So Loofah's HTML5 mode sees `text\x0Fhtml` and parses the content as XML, while Safari sees `text/html` and parses HTML.
   - Fuzz encoding and content-type strings with Shazzer [8c1700e5b042e9dc].
7. **New content-moving features.**
   - Template markers can stream `<style><img src onerror=...></style>` into `<?marker?>` inside math or svg.
   - The sanitizer treats style as raw text, but in foreign content style isn't raw text, so the img becomes a real element.
   - Watch spec changes for any mechanism that moves content between HTML and SVG/MathML [8c1700e5b042e9dc].
8. **CSS exfiltration primitives in beta browsers.** Safari TP 257 lets `attr()` produce a URL inside `-webkit-image-set()`, which leaks attribute values with no selector brute force [8c1700e5b042e9dc].

## Variant hypotheses
- Other sanitizers built on NekoHTML or another non-spec parser are likely to share the comment and serialization quirks [8c1700e5b042e9dc].
- Other entity decoders (Markdown renderers, template engines) may use 32-bit code-point arithmetic and wrap the same way [8c1700e5b042e9dc].
- Other characters Safari folds to `/` or `+` in attribute values are an open question [8c1700e5b042e9dc].

## Pitfalls
- A sanitizer's output being "safe" in its own parser proves nothing. Only the browser's parse of the serialized output counts as reproduction [8c1700e5b042e9dc].
- Some bugs are browser-specific (Safari 0x0F, Firefox paste). Report the browser and version you reproduced on [8c1700e5b042e9dc].

## Sources
- 8c1700e5b042e9dc: https://portswigger.net/research/hypertext-mischief-language
