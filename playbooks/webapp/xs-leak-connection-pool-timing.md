---
agent: webapp
version: 1
updated: '2026-12-15'
last_confirmed: '2026-12-15'
sources: 1
claims: 58
single_source_claims: 28
uncited_claims: 30
confidence: low
from_proposal: 20261111-084513.json
---

# XS-Leak via Connection-Pool Timing and Browser Performance API

Cross-site search (XS-Search) attacks can leak whether a victim's search query returned results by measuring HTTP connection reuse to shared CDN domains. When a search result page conditionally loads images from a CDN with `timing-allow-origin: *`, the browser reuses existing HTTP connections, creating a detectable timing side-channel via the Performance API. By comparing `connectStart` with `startTime` in `performance.getEntries()`, attackers can infer whether the victim's search matched specific terms, leaking private information about photos, documents, or other user content.

## When this applies

- Search features that conditionally load images or resources from CDN domains based on query results
- CDN domains with `timing-allow-origin: *` headers allowing cross-origin timing observation
- Applications where search results loading behavior differs detectably between "has results" and "no results"
- Features requiring cross-origin window navigation to set up the attack (may need COOP bypass)
- Photo galleries, document repositories, email search, shopping wishlists, or any private content search

## Triage signals

- Search functionality that loads images or media from a separate CDN domain (lh3.googleusercontent.com, cloudfront.net, etc.)
- Response headers showing `timing-allow-origin: *` on CDN resources
- Observable difference in network behavior when search returns results vs. empty results
- Application uses COOP (Cross-Origin-Opener-Policy) that might block cross-origin navigation
- Search URLs are predictable and can be constructed for arbitrary queries

## Investigation path

### Test for connection reuse side-channel

1. **Identify CDN domain for conditional content** → Perform a search that returns results and observe network traffic *(via Browser DevTools Network tab)* → Note the CDN domain used for images/resources and check if it loads only when results exist [0f6f5f93d17ab87b-webapp]
2. **Verify timing-allow-origin header** → Fetch a resource from the CDN domain and inspect response headers *(via curl or fetch in DevTools)* → Look for `timing-allow-origin: *` which eliminates need for statistical timing attacks [0f6f5f93d17ab87b-webapp]
3. **Close existing connections via idle timeout** → Wait 30+ seconds without activity to the CDN domain *(via timing control in test script)* → Ensures clean baseline for connection reuse detection [0f6f5f93d17ab87b-webapp]
4. **Navigate victim window to search URL** → Open or navigate a window to the target search URL *(via window.open() or iframe.contentWindow.location)* → Let the page fully load to establish connections if results exist [0f6f5f93d17ab87b-webapp]
5. **Probe for connection reuse** → Fetch a resource from the CDN domain and check Performance API entries *(via performance.getEntries())* → Compare `connectStart` with `startTime`: if `connectStart === startTime`, connection was reused, indicating search had results [0f6f5f93d17ab87b-webapp]
6. **Repeat with different queries** → Test with queries known to have results vs. known to have no results *(via automated script with multiple test cases)* → Confirm correlation between connection reuse and result presence

### Bypass COOP restrictions if needed

1. **Test if cross-origin navigation is blocked** → Try navigating a victim window via `window.open().location` or `iframe.src` *(via JavaScript in attacker page)* → COOP policies may block navigation or lose window reference [0f6f5f93d17ab87b-webapp]
2. **Set up local HTTP server with auto-reloader trigger** → Create server that responds with invalid HTTP body on first request *(via Python http.server or Node.js)* → Invalid response (like `<invalid>`) triggers Chromium's auto-reloader behavior [0f6f5f93d17ab87b-webapp]
3. **Serve 307 redirect on second request** → After auto-reload triggers, respond with 307 redirect to target search URL *(via server logic tracking request count per session)* → Auto-reloader preserves window handle and grants user activation, bypassing COOP [0f6f5f93d17ab87b-webapp]
4. **Test redirect-limit exhaustion alternative** → Send 20+ redirects in a chain to exhaust browser limit *(via server redirect loop)* → Redirect limit exhaustion also triggers auto-reload and preserves window handle [0f6f5f93d17ab87b-webapp]

## Common vulnerable patterns

- **Conditional CDN loading**: Search results page loads images from CDN only when results exist, not on empty results [0f6f5f93d17ab87b-webapp]
- **Permissive timing headers**: CDN serves resources with `timing-allow-origin: *`, exposing precise timing to all origins [0f6f5f93d17ab87b-webapp]
- **Connection pooling**: Browser reuses HTTP connections to CDN across different pages/contexts when credentials and protocol match [0f6f5f93d17ab87b-webapp]
- **Performance API exposure**: `performance.getEntries()` reveals `connectStart` and `startTime` values allowing exact connection reuse detection [0f6f5f93d17ab87b-webapp]

## Proof of impact

- **Search query leak**: Demonstrate inferring whether victim has photos/documents matching specific search terms ("passport", "bank", "confidential") [0f6f5f93d17ab87b-webapp]
- **Binary search optimization**: Show how connection reuse oracle enables binary search through search term space to narrow down content
- **Privacy violation**: Frame as leak of private search history or presence of sensitive documents without authorization
- **Minimal interaction**: Prove attack works with single victim page visit to attacker-controlled site
- **Cross-origin isolation bypass**: If COOP bypass was needed, document it as separate finding for additional impact

## Detection ideas

- Monitor for automated sequential search requests to same user account from external origins
- Detect Performance API usage patterns: repeated calls to `performance.getEntries()` filtering for specific CDN domains
- Alert on cross-origin navigations to search URLs followed immediately by CDN resource fetches from the same origin
- Track connection pool statistics for abnormal reuse patterns across different origin contexts
- Flag requests to search endpoints with high-sensitivity terms from external Referer headers

## Pitfalls

- Connection idle timeout must be respected (30+ seconds) to ensure clean baseline; premature probing gives false results [0f6f5f93d17ab87b-webapp]
- Not all search features load resources conditionally; verify observable difference between result/no-result states
- COOP bypass requires local HTTP server; may not work if victim's network blocks arbitrary HTTP connections
- Browser variations in connection pooling behavior may affect reliability; test across Chrome, Firefox, Safari
- Some CDN domains use different connection pools for different subdomains or resource types
- Performance API timing may be quantized or reduced precision in some browser contexts

## Related techniques

- Timing attacks via statistical analysis (not needed when timing-allow-origin permits)
- Cache-based XS-Leaks
- COOP/COEP bypass techniques
- WebSocket connection state leaks
- Frame counting attacks

## Takeaways

- When testing search or conditional-load features, check if the CDN domain has `timing-allow-origin: *` by inspecting response headers—this makes connection-reuse detection trivial via `performance.getEntries()` without needing statistical timing [0f6f5f93d17ab87b-webapp]
- To measure connection reuse, wait 30 seconds for idle timeout to close existing connections, then navigate victim window to target URL and fetch from the CDN—check if `connectStart === startTime` in Performance API entries [0f6f5f93d17ab87b-webapp]
- On search features that load images/resources from shared CDN domains (like lh3.googleusercontent.com), test if the loading is conditional on results—connection reuse to the CDN leaks whether search returned matches [0f6f5f93d17ab87b-webapp]
- If COOP blocks cross-origin window navigation, serve an invalid HTTP response body (like `<invalid>`) on first request to trigger Chromium's auto-reloader, then 307 redirect on the auto-reload request—this preserves window handle and grants user activation for cross-origin navigation [0f6f5f93d17ab87b-webapp]
- Test other browser error conditions that trigger auto-reload for COOP bypasses: max redirect limit exhaustion (20+ redirects) also worked, suggesting retry logic in browsers is a broader bypass primitive [0f6f5f93d17ab87b-webapp]
- Document COOP bypass primitives separately from the main XS-Leak; the auto-reloader technique also defeated iframe sandbox and extension WAR protections in the reported case [0f6f5f93d17ab87b-webapp]
- When reporting XS-Leaks on Google properties, focus on features that conditionally load from shared CDN domains with permissive timing-allow-origin headers—these are high-value targets [0f6f5f93d17ab87b-webapp]

## Real-world cases

- Google Photos XS-Search (Google VRP): Researcher leaked whether a Google Photos user had searched or photographed specific terms (like "duck") using connection-pool timing. When search returned results, photos loaded from lh3.googleusercontent.com with `timing-allow-origin: *`, causing detectable connection reuse via `performance.getEntries()`. COOP bypass via Chromium auto-reloader (invalid HTTP response triggering retry with 307 redirect) enabled cross-origin navigation. Fixed via connection-pool changes and Chromium update. $1,337 for XS-Leak + $3,000 for COOP bypass = $4,337 total (plus $500 grant mentioned). [0f6f5f93d17ab87b-webapp]

## Open questions

- What other Google services or user-generated content platforms have similar connection-reuse XS-Leaks with permissive `timing-allow-origin` headers? [0f6f5f93d17ab87b-webapp]
- Are there other browser behaviors beyond auto-reloader that can bypass COOP without user activation? [0f6f5f93d17ab87b-webapp]
- How many other sites have search or state-dependent CDN loading patterns detectable via connection reuse? [0f6f5f93d17ab87b-webapp]
- Does Firefox or Safari's connection pooling behavior differ enough to affect this technique's reliability? [0f6f5f93d17ab87b-webapp]
- Can the auto-reloader COOP bypass be triggered by other invalid HTTP states beyond malformed response body? [0f6f5f93d17ab87b-webapp]

## Sources

- [0f6f5f93d17ab87b-webapp](https://ndevtk.github.io/writeups/2024/09/25/photos/)