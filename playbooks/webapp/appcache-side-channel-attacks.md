---
agent: webapp
version: 1
updated: '2026-11-05'
last_confirmed: '2026-11-05'
sources: 1
claims: 78
single_source_claims: 28
uncited_claims: 50
confidence: low
from_proposal: 20261105-163523.json
---

# AppCache Network Section Side-Channel for Cross-Origin Redirect URL Leaks

Chrome's deprecated AppCache implementation allowed leaking full cross-origin redirect URLs through two methods: pattern matching abuse in the Network section using non-standard glob semantics, and prefix-based URL matching in the specification itself. Both techniques leveraged the Network section's allowlist behavior where non-matching redirects failed with observable network errors, creating an oracle for binary search attacks to extract sensitive data from redirect URLs character-by-character.

## When this applies

- Legacy web applications still using AppCache before removal (Chrome removed in M95, 2021)
- Testing deprecated browser features with allowlist/blocklist semantics
- Any feature where redirect destinations are subject to allowlist matching with observable failures
- OAuth flows, post-login redirects, or password reset flows with tokens in redirect URLs
- Historical research on deprecated features to understand attack patterns applicable to modern replacements

## Triage signals

- Presence of `<html manifest="/cache.manifest">` attribute in HTML
- Endpoints with sensitive data in redirect Location headers (CSRF tokens, OAuth codes, session IDs)
- Cache-Control: private headers on redirect responses enabling response freezing
- Browser features with glob pattern matching or prefix-based URL allowlists
- Cross-origin redirect chains where intermediate URLs contain secrets

## Investigation path

### Test AppCache NETWORK section redirect oracle

1. Identify endpoint that redirects cross-origin with sensitive data in URL [269570e4b599e33b-webapp]
2. Create AppCache manifest with target endpoint in CACHE section:
   ```
   CACHE MANIFEST
   CACHE:
   https://target.com/redirect-endpoint
   NETWORK:
   *
   ```
3. Monitor AppCache events (oncached vs onerror) after fetch [269570e4b599e33b-webapp]
4. AppCache cannot cache redirects; creates one-bit oracle (redirect happened or not)
5. This alone cannot distinguish between multiple redirect destinations

### Test NETWORK section allowlist behavior

1. Create manifest with specific redirect destination URLs in NETWORK section [269570e4b599e33b-webapp]:
   ```
   CACHE MANIFEST
   NETWORK:
   https://target.com/destination1
   https://target.com/destination2
   ```
2. Issue fetch to redirect endpoint while manifest is active
3. NETWORK section acts as allowlist—requests to URLs not listed are blocked with network error
4. Fetch promise resolves if redirect matches allowlist entry, rejects if not [269570e4b599e33b-webapp]
5. This enables targeted detection but requires knowing possible destinations

### Exploit non-standard pattern matching (CVE-2020-6399)

1. Discover Chrome's non-standard 'isPattern' suffix for glob matching [269570e4b599e33b-webapp]
2. Check Chrome source code or issue tracker for pattern matching keywords
3. Create manifest with wildcard patterns:
   ```
   CACHE MANIFEST
   NETWORK:
   https://target.com/callback?token=a* isPattern
   https://target.com/callback?token=b* isPattern
   ```
4. Binary search approach: split charset in half each iteration [269570e4b599e33b-webapp]
5. First iteration: patterns cover a-m and n-z
6. Check which pattern matches via fetch success/failure
7. Narrow to next character and repeat
8. Reduces from O(n*charset_size) to O(n*log(charset_size)) requests

### Stabilize attack with cache poisoning

1. Problem: many endpoints generate fresh tokens on each redirect, breaking character-by-character leak [269570e4b599e33b-webapp]
2. Check if redirect response has Cache-Control: private header
3. Use fetch with `cache: 'force-cache'` option:
   ```javascript
   fetch('https://target.com/redirect', {cache: 'force-cache'})
   ```
4. This freezes the initial redirect response (including Location header with token) [269570e4b599e33b-webapp]
5. All subsequent requests use cached redirect with same token
6. Enables stable character-by-character extraction

### Exploit specification-level prefix matching (CVE-2021-21168)

1. After pattern-based attack was fixed, revisited AppCache specification [269570e4b599e33b-webapp]
2. Discovered NETWORK section entries match any URL starting with that prefix
3. Same attack works without 'isPattern' using prefix-based matching:
   ```
   CACHE MANIFEST
   NETWORK:
   https://target.com/callback?token=a
   https://target.com/callback?token=b
   ```
4. Entry for `?token=a` matches `?token=[redacted: credential-like value, kept in the IOC store]`
5. Binary search proceeds identically to pattern-based attack

## Vulnerable patterns

- **Allowlist with observable failures**: Feature blocks non-matching requests with distinguishable errors [269570e4b599e33b-webapp]
- **Redirect chain coverage**: Allowlist applies to entire redirect chain, not just initial request [269570e4b599e33b-webapp]
- **Non-standard extensions**: Browser-specific features not in specification (Chrome's isPattern) [269570e4b599e33b-webapp]
- **Prefix matching ambiguity**: Specification allows prefix-based matching without explicit delimiters [269570e4b599e33b-webapp]
- **Cacheable redirects with secrets**: Cache-Control: private on redirects with sensitive data in Location header [269570e4b599e33b-webapp]

## Proof of impact

- **CSRF token theft**: Extract anti-CSRF tokens from redirect URLs to forge state-changing requests
- **OAuth authorization code leak**: Steal OAuth codes from callback URLs enabling account takeover
- **Session token disclosure**: Leak session identifiers from post-login redirects
- **Character-by-character extraction**: Demonstrate complete token recovery via binary search
- **Cross-origin attack**: Show attacker-controlled page can leak tokens from victim's authenticated redirect

## Detection ideas

- Monitor for AppCache manifest files with NETWORK section entries using isPattern suffix
- Detect repeated fetch requests to same redirect endpoint with cache: 'force-cache' option
- Alert on manifests with many similar NETWORK entries suggesting character enumeration
- Track AppCache onerror events correlated with redirect responses
- Log prefix-based pattern matching in any allowlist/blocklist feature with observable failures

## Pitfalls

- AppCache was removed from Chrome in 2021; technique is primarily historical [269570e4b599e33b-webapp]
- Some redirect endpoints generate fresh tokens each request, breaking the attack without cache poisoning
- Binary search requires initial knowledge of charset and approximate token length
- Browser may rate-limit or block excessive AppCache manifest updates
- Service Workers replaced AppCache; check if similar side-channels exist in SW Cache API
- Not all redirect responses have Cache-Control: private; verify caching behavior

## Related techniques

- Timing side-channels for cross-origin information leaks
- Cache probing attacks (XS-Leaks)
- Service Worker cache poisoning
- OAuth redirect URI validation bypasses
- CSRF token leak via Referer header

## Takeaways

- On deprecated features nearing end-of-life, check for non-standard extensions that deviate from specs—Chrome's 'isPattern' glob matching existed for 7+ years before being exploited [269570e4b599e33b-webapp]
- When a feature acts as an allowlist and fails observably on non-matches, test whether it applies to redirect chains—the failure of redirected-to URLs creates an oracle [269570e4b599e33b-webapp]
- If an attack requires multiple requests but the target generates fresh tokens each time, check Cache-Control headers and test if 'force-cache' or similar options can freeze the response to stabilize the leak across iterations [269570e4b599e33b-webapp]
- Binary search optimization for character-by-character leaks: create one manifest with entries for half the charset rather than testing one character at a time—reduces iterations from O(n*charset_size) to O(n*log(charset_size)) [269570e4b599e33b-webapp]
- After reporting and fixing a browser-specific issue, revisit the original spec text itself—prefix matching in the AppCache spec enabled the same attack without needing the non-standard pattern feature [269570e4b599e33b-webapp]
- Cross-origin redirect URL leaks are high-value when redirects contain session tokens, CSRF tokens, or profile identifiers in query strings or paths—prioritize endpoints like post-login redirects and OAuth callbacks [269570e4b599e33b-webapp]
- Test whether error events from fetch promises, AppCache events (onerror/oncached), or other async APIs can be used as distinguishable oracles for different backend states [269570e4b599e33b-webapp]

## Real-world cases

- Chrome AppCache Pattern Matching (CVE-2020-6399): Exploited non-standard 'isPattern' suffix in NETWORK section to binary search redirect URLs character-by-character. Targeted Chromium bug tracker /p/chromium/issues/entryafterlogin endpoint with CSRF token in redirect Location header. Used cache: 'force-cache' to freeze redirect response across multiple requests. $5,000 bounty. [269570e4b599e33b-webapp]
- Chrome AppCache Prefix Matching (CVE-2021-21168): One year after pattern-based fix, discovered specification-level prefix matching enabled identical attack without 'isPattern'. NETWORK section entry `https://example.com/callback?token=a` matches any URL starting with that prefix. Second $5,000 bounty for bypassing the fix. [269570e4b599e33b-webapp]

## Open questions

- Were there other browsers besides Firefox that implemented pattern matching before AppCache deprecation? [269570e4b599e33b-webapp]
- Are there similar side-channel oracles in Service Workers (AppCache's replacement) that could leak redirect destinations? [269570e4b599e33b-webapp]
- Could the prefix-matching specification flaw have been exploited in other contexts beyond Chrome's implementation? [269570e4b599e33b-webapp]
- What was the exact timeline between pattern matching being added (2013) and security researchers discovering sandbox escapes with AppCache? [269570e4b599e33b-webapp]

## Sources

- [269570e4b599e33b-webapp](https://blog.lbherrera.me/posts/appcache-forgotten-tales/)
