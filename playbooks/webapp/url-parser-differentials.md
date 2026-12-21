---
agent: webapp
version: 1
updated: '2026-11-06'
last_confirmed: '2026-11-06'
sources: 1
claims: 77
single_source_claims: 41
uncited_claims: 36
confidence: low
from_proposal: 20261106-093005.json
---

# URL Parser Differentials for Domain Whitelist Bypasses

Applications often implement domain validation using custom regex patterns or URL parsing libraries that differ from how browsers natively parse URLs. By exploiting these parser differentials—especially around authority terminator characters like backslash—attackers can craft URLs that pass application whitelists but resolve to attacker-controlled domains in the browser. This enables bypasses of postMessage origin restrictions, SSRF protections, and domain-based allowlists.

## When this applies

- Applications with domain whitelist validation for postMessage target origins
- SSRF protections checking if fetched URLs match allowed domains
- iframe src validation requiring specific domain suffixes
- OAuth redirect_uri validation
- Any feature where application validates URL domain/authority before browser processes it
- Shared library code implementing URL parsing (Google Closure, Apache Commons, custom regex)

## Triage signals

- Domain validation implemented via regex patterns rather than native URL parsing APIs
- Error messages revealing rejected domains or URL validation logic
- Whitelist checks looking for domain suffix matches (e.g., ends with `.corp.google.com`)
- postMessage features with user-controllable target origin parameters
- URL parameters controlling iframe src or fetch destinations
- Complex regex patterns containing lookahead assertions for URL component boundaries
- Validation code using character-by-character parsing rather than browser URL constructor

## Investigation path

### Identify URL validation logic

1. Locate feature accepting URL input (postMessage target, redirect_uri, fetch URL) [4e141b5c015c0282-webapp]
2. Test with attacker domain and observe rejection error [4e141b5c015c0282-webapp]
3. Extract or reverse-engineer validation logic from JavaScript or error messages [4e141b5c015c0282-webapp]
4. Identify if validation uses regex pattern or custom parsing vs native URL constructor [4e141b5c015c0282-webapp]

### Extract and analyze validation regex

1. If regex-based, extract the full pattern from source code [4e141b5c015c0282-webapp]
2. Visualize regex on debuggex.com to understand component extraction logic [4e141b5c015c0282-webapp]
3. Identify which characters the regex treats as authority terminators (typically `/`, `?`, `#`) [4e141b5c015c0282-webapp]
4. Example vulnerable pattern from Google Closure:
   ```regex
   /^(?:([^:/?#.]+):)?(?:\/\/(?:([^/?#]*)@)?([^/#?]*?)(?::([0-9]+))?(?=[/#?]|$))?([^?#]+)?(?:\?([^#]*))?(?:#([\s\S]*))?$/
   ```
5. Note the lookahead `(?=[/#?]|$)` defines authority terminators [4e141b5c015c0282-webapp]

### Fuzz for additional authority terminators

1. Write JavaScript fuzzer testing all printable ASCII characters [4e141b5c015c0282-webapp]:
   ```javascript
   for (let i = 32; i < 127; i++) {
     const char = String.fromCharCode(i);
     const testUrl = `https://attacker.com${char}.corp.google.com`;
     const browserParsed = new URL(testUrl).hostname;
     const regexParsed = testUrl.match(VALIDATION_REGEX)[3]; // authority group
     if (browserParsed !== regexParsed) {
       console.log(`Differential found: char=${char} browser=${browserParsed} regex=${regexParsed}`);
     }
   }
   ```
2. Key finding: backslash `\` is treated as authority terminator by browsers but not by most regex patterns [4e141b5c015c0282-webapp]
3. Test in multiple browsers (Chrome, Firefox, Safari) to confirm consistent behavior [4e141b5c015c0282-webapp]

### Confirm browser behavior in source code

1. Search Chromium source for URL parsing functions [4e141b5c015c0282-webapp]
2. Locate `IsAuthorityTerminator` and `IsURLSlash` functions [4e141b5c015c0282-webapp]
3. Verify `IsURLSlash` explicitly treats both `/` and `\` as URL slashes:
   ```cpp
   inline bool IsURLSlash(char ch) {
     return ch == '/' || ch == '\\';
   }
   ```
4. This confirms backslash behavior is by design per URL specification [4e141b5c015c0282-webapp]

### Craft bypass payload

1. Construct URL with backslash separating attacker domain from whitelisted suffix [4e141b5c015c0282-webapp]:
   ```
   https://attacker.com\.corp.google.com
   ```
2. Regex extracts authority as `attacker.com\.corp.google.com` (ends with `.corp.google.com`, passes whitelist) [4e141b5c015c0282-webapp]
3. Browser parses hostname as `attacker.com` (backslash terminates authority) [4e141b5c015c0282-webapp]
4. Test in target feature (postMessage, iframe, fetch) to confirm bypass works [4e141b5c015c0282-webapp]

### Test for library-wide impact

1. If bypass confirmed, grep for same regex pattern across application [4e141b5c015c0282-webapp]
2. Search vendor's open-source repositories (Google Closure, Apache Commons, etc.) [4e141b5c015c0282-webapp]
3. Test bypass against multiple products using the same library [4e141b5c015c0282-webapp]
4. In Google case, same regex appeared across nearly all products [4e141b5c015c0282-webapp]

## Common vulnerable patterns

- **Regex authority extraction**: Custom regex patterns for extracting hostname/authority from URLs [4e141b5c015c0282-webapp]
- **Suffix-based whitelisting**: Validation checking if URL ends with `.trusted-domain.com` [4e141b5c015c0282-webapp]
- **Missing backslash handling**: Regex lookaheads containing `(?=[/#?]|$)` without backslash [4e141b5c015c0282-webapp]
- **Character-by-character parsing**: Custom parsing logic not matching browser URL specification
- **Shared library bugs**: URL validation in widely-used libraries (Closure, Commons) affecting many applications [4e141b5c015c0282-webapp]

## Proof of impact

- **postMessage origin bypass**: Demonstrate sending messages to attacker domain despite whitelist [4e141b5c015c0282-webapp]
- **SSRF via whitelist bypass**: Show fetching attacker-controlled URLs that pass domain validation
- **OAuth redirect_uri bypass**: Redirect authentication tokens to attacker domain
- **iframe src injection**: Load attacker content in trusted frame context
- **Cross-product impact**: Document multiple affected applications using same library [4e141b5c015c0282-webapp]
- **API key theft**: In henhouse case, exfiltrate API keys via postMessage to bypassed origin [4e141b5c015c0282-webapp]

## Detection ideas

- Alert on URLs containing backslash characters in authority section (between `://` and first `/`)
- Monitor for postMessage calls where target origin contains backslash
- Flag URL validation regex patterns missing backslash in authority terminator sets
- Detect URLs with whitelisted domain suffix but non-whitelisted hostname when parsed by browser
- Search codebase for regex patterns containing `(?=[/#?]|$)` or similar lookaheads missing backslash
- Log URLs that pass validation but browser URL constructor extracts different hostname

## Pitfalls

- Not all URL parser differentials involve backslash; fuzz for other characters (tab, newline, Unicode) [4e141b5c015c0282-webapp]
- Some browsers may normalize backslash to forward slash only in certain schemes (http/https vs file)
- Validation regex may have multiple issues; backslash is one example but not exhaustive
- Programs may not consider library-level bugs as high severity if impact is limited to one feature; emphasize cross-product scope [4e141b5c015c0282-webapp]
- URL encoding may affect bypass (test both `%5C` and literal backslash)
- Browser version differences may affect URL parsing behavior; test on target browser versions

## Related techniques

- Open redirect via URL validation bypasses
- SSRF via parser differentials
- CRLF injection in URL components
- Unicode normalization bypasses
- DNS rebinding for TOCTOU attacks

## Takeaways

- When testing domain whitelist bypasses, fuzz the boundary between what the application's parser considers part of the authority versus what the browser considers; backslash is treated as authority terminator by browsers but not by many regex patterns [4e141b5c015c0282-webapp]
- If you find a domain validation bypass in one feature, grep for the same validation logic across other products of the same vendor—it may be a shared library bug with much wider impact [4e141b5c015c0282-webapp]
- Use custom JavaScript fuzzers (looping through characters with new URL() constructor) to discover authority terminator characters the browser recognizes beyond the obvious /, ?, # [4e141b5c015c0282-webapp]
- On postMessage features that embed iframes, check if the target origin is user-controllable through URL parameters; combine with URL parser differentials to bypass origin restrictions [4e141b5c015c0282-webapp]
- When encountering complex regex patterns for URL parsing, visualize them on debuggex.com and compare their matching behavior against browser native URL constructors to find discrepancies [4e141b5c015c0282-webapp]
- Don't dismiss low-impact bugs too quickly—a simple API key theft in one app may reveal a parser bug affecting an entire product ecosystem if the validation logic is shared [4e141b5c015c0282-webapp]
- Check browser source code (Chromium, WebKit) to confirm observed URL parsing behaviors; functions like IsURLSlash and IsAuthorityTerminator reveal implementation details useful for finding parser differentials [4e141b5c015c0282-webapp]

## Real-world cases

- Google Closure Library URL Parser Bypass (Google VRP): Researcher discovered that Google's Closure library used a regex for URL parsing that treated only `/`, `?`, and `#` as authority terminators. Browsers also treat backslash `\` as terminator per URL spec. Crafted URL `https://attacker.com\.corp.google.com` passed Closure's whitelist check (extracted `attacker.com\.corp.google.com`) but browser parsed hostname as `attacker.com`. Exploited in GMail API henhouse app to exfiltrate API keys via postMessage origin bypass. Same regex found across nearly all Google products. Fixed in Closure library. $6,000 bounty. [4e141b5c015c0282-webapp]

## Open questions

- What other URL parser differentials exist beyond backslash (tab, newline, Unicode characters)? [4e141b5c015c0282-webapp]
- Are there similar widespread parser bugs in other common libraries (Apache Commons, OWASP ESAPI, Microsoft .NET)?
- How many applications beyond Google products used Closure library and were vulnerable? [4e141b5c015c0282-webapp]
- Do modern URL parsing libraries (WHATWG URL API, Python urllib) have any similar edge cases?

## Sources

- [4e141b5c015c0282-webapp](https://bugs.xdavidhu.me/google/2020/03/08/the-unexpected-google-wide-domain-check-bypass/)
