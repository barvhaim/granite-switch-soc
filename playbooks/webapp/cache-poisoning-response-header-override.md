---
agent: webapp
version: 1
updated: '2026-12-15'
last_confirmed: '2026-12-15'
sources: 1
claims: 69
single_source_claims: 34
uncited_claims: 35
confidence: low
from_proposal: 20261213-075145.json
---

# Cache Poisoning via Cloud Storage Response Header Override

Cloud storage services (AWS S3, Wasabi, Azure Blob) support query parameters that override response headers (Content-Type, Content-Disposition, Cache-Control). When proxies or CDNs sign arbitrary GetObject requests and cache responses, attackers can manipulate these parameters to cache malicious content that is served to all users accessing the original URL. Combined with XSS gadgets in JavaScript frameworks or HTML injection, this enables persistent attacks affecting entire user bases.

## When this applies

- Applications using cloud storage behind proxy/CDN (S3 + Varnish, Wasabi + Cloudflare, Azure Blob + Akamai)
- File upload features generating download URLs with response header parameters
- Static asset hosting with proxy-signed URLs to cloud storage
- Any scenario where proxy signs cloud storage URLs without restricting response override parameters
- JavaScript framework files (AngularJS, Vue, React) served from cloud storage where Content-Type can be changed

## Triage signals

- Download URLs containing `response-content-type`, `response-content-disposition`, `response-cache-control`, or similar parameters
- Cloud storage domains in URL (s3.amazonaws.com, *.s3.amazonaws.com, *.wasabisys.com, blob.core.windows.net)
- Cache headers present in responses (Via, X-Cache, X-Varnish, CF-Cache-Status)
- Proxy or CDN configuration signing cloud storage requests
- JavaScript bundles or framework files served from cloud storage with vendor signatures/checksums in filenames

## Investigation path

### Test response header override capability

1. **Identify cloud storage URL** → Extract download or asset URL containing cloud storage domain *(via application UI, HTML source, or network traffic)* [8527323b3e8551f3-webapp]
2. **Test response-content-type parameter** → Add or modify `response-content-type=text/html` to URL query string *(via browser or curl)* [8527323b3e8551f3-webapp]
3. **Verify Content-Type override** → Check response headers for `Content-Type: text/html` matching injected value *(via HTTP response inspection)* [8527323b3e8551f3-webapp]
4. **Test additional override parameters** → Try `response-content-disposition`, `response-cache-control`, `response-refresh` (Wasabi-specific) [8527323b3e8551f3-webapp]
5. **Document which parameters work** → Note all functional response override parameters for later exploitation

### Identify XSS gadgets in existing content

1. **Download JavaScript files from storage** → Fetch vendor JavaScript libraries, framework files, or application bundles *(via wget/curl of asset URLs)* [8527323b3e8551f3-webapp]
2. **Search for XSS gadgets** → Grep file contents for common framework gadgets *(via text search)* → AngularJS: `{{constructor.constructor('alert(1)')()}}`, Vue: template injection, React: dangerouslySetInnerHTML patterns [8527323b3e8551f3-webapp]
3. **Identify injectable contexts** → Look for string constants, comments, or JSON that would parse as HTML if Content-Type changed [8527323b3e8551f3-webapp]
4. **Craft minimal XSS proof** → Build URL with `response-content-type=text/html` pointing to file containing gadget [8527323b3e8551f3-webapp]

### Test cache poisoning impact

1. **Observe cache behavior** → Check for cache headers in baseline response (X-Cache: MISS, X-Cache: HIT, CF-Cache-Status) [8527323b3e8551f3-webapp]
2. **Send poisoned request** → Request URL with `response-content-type=text/html` and `response-content-disposition=inline` [8527323b3e8551f3-webapp]
3. **Verify cache key excludes parameters** → Fetch original URL without override parameters *(via clean request in new session/browser)* [8527323b3e8551f3-webapp]
4. **Check if poisoned response served** → Original URL should return Content-Type: text/html from cache (X-Cache: HIT) [8527323b3e8551f3-webapp]
5. **Test persistence** → Verify cached malicious response continues serving to multiple users/sessions [8527323b3e8551f3-webapp]
6. **Document cache TTL** → Note Cache-Control max-age or Expires header to understand poison duration

### Escalate to file upload abuse

1. **Locate file upload feature** → Find functionality allowing users to upload and share files [8527323b3e8551f3-webapp]
2. **Upload HTML file with XSS payload** → Create file containing `<script>alert(document.domain)</script>` [8527323b3e8551f3-webapp]
3. **Obtain download/share URL** → Extract generated URL for uploaded file [8527323b3e8551f3-webapp]
4. **Modify response headers** → Add `response-content-type=text/html` and `response-content-disposition=inline` to URL [8527323b3e8551f3-webapp]
5. **Share poisoned cache** → Send modified URL to victim or rely on cache to serve malicious response to anyone accessing original URL [8527323b3e8551f3-webapp]

## Common vulnerable patterns

- **Proxy signing arbitrary GetObject**: Proxy authenticates and signs cloud storage requests without restricting response override parameters [8527323b3e8551f3-webapp]
- **Cache key excludes override parameters**: Varnish, Cloudflare, or Akamai exclude `response-*` parameters from cache key but include changed headers in cached response [8527323b3e8551f3-webapp]
- **Content-Type manipulation**: Changing JavaScript files to text/html triggers browser HTML parsing, executing XSS gadgets in framework code [8527323b3e8551f3-webapp]
- **Framework XSS gadgets**: AngularJS template expressions in string constants become executable when file served as HTML [8527323b3e8551f3-webapp]
- **Inline disposition override**: Changing Content-Disposition from attachment to inline enables browser rendering of attacker-controlled content [8527323b3e8551f3-webapp]

## Proof of impact

- **Persistent XSS**: Show cached malicious response served to multiple users accessing original URL [8527323b3e8551f3-webapp]
- **Framework gadget execution**: Demonstrate AngularJS or similar framework gadget executing via Content-Type override [8527323b3e8551f3-webapp]
- **Cache duration**: Document cache TTL to show how long poison persists [8527323b3e8551f3-webapp]
- **User impact scope**: Prove attack affects all users, not just those clicking attacker-modified URL
- **Authentication bypass**: If cached response includes authenticated content, show unauthenticated users receiving it

## Detection ideas

- Alert on cloud storage URLs with `response-content-type`, `response-content-disposition`, or `response-cache-control` parameters where value differs from file's actual Content-Type
- Monitor for requests to JavaScript/CSS files with `response-content-type=text/html` or other mismatched types
- Detect cache poisoning: flag when cache key excludes parameters that modify response headers
- Alert on `response-content-disposition=inline` for file types normally served as attachments (executables, archives, office docs)
- Monitor for sequential requests to same URL with and without response override parameters from different source IPs (poisoning + victim pattern)
- Flag response-refresh parameter usage on Wasabi URLs (Wasabi-specific extension)

## Pitfalls

- Not all proxies/CDNs exclude override parameters from cache key; test actual cache behavior rather than assuming
- Some cloud storage providers may not support all response override parameters; test each provider specifically (Wasabi supports response-refresh, S3 does not)
- Framework gadgets require specific framework versions; verify target actually uses vulnerable version
- Cache poisoning may affect production users; coordinate with program and use test accounts/isolated environments where possible
- Some proxies validate parameter names or values; test with minimal proof before assuming full exploit works
- TTL on cached responses may be short; document actual cache duration observed in testing

## Related techniques

- Classic web cache poisoning (via Host header, X-Forwarded-Host)
- Cache deception attacks
- Content-Type confusion attacks
- XSS via MIME type mismatch
- File upload XSS

## Real-world cases

- AWS S3 + Varnish cache poisoning: Banking application proxy signed arbitrary S3 GetObject requests; attacker modified `response-content-type` to `text/html` on vendor JavaScript file containing AngularJS gadget; Varnish excluded override parameters from cache key but cached modified Content-Type response, serving XSS to all users accessing original URL [8527323b3e8551f3-webapp]
- Wasabi response-refresh header override: Wasabi cloud storage supported `response-refresh` parameter enabling HTTP Refresh header injection; combined with cache poisoning for persistent redirects [8527323b3e8551f3-webapp]

## Open questions

- Do other cloud storage providers (Google Cloud Storage, Azure Blob, DigitalOcean Spaces) support similar response override parameters?
- What is the prevalence of cache configurations excluding response override parameters from cache key across major CDN providers?
- Are there other HTTP response headers beyond Content-Type, Content-Disposition, Cache-Control, and Refresh that can be overridden via query parameters?
- How common is the pattern of proxies signing arbitrary cloud storage requests without parameter restrictions?

## Takeaways

- On file upload features, test download URLs for `response-content-type` and `response-content-disposition` parameters; if they work, check if cache (Varnish, Cloudflare) includes them in cache key by sending modified request then fetching original URL [8527323b3e8551f3-webapp]
- When you find response header override capability on cloud storage URLs, immediately check if JavaScript framework files (AngularJS, Vue, React) are served from same storage—changing Content-Type to text/html can trigger XSS gadgets in framework code [8527323b3e8551f3-webapp]
- Grep vendor JavaScript files for AngularJS template expressions in string constants like `{{constructor.constructor('alert(1)')()}}` even if the application doesn't use AngularJS—framework code shipped with gadgets becomes exploitable when Content-Type changed [8527323b3e8551f3-webapp]
- Cache poisoning impact is highest when cache key excludes override parameters but response includes changed headers—test by requesting with parameters, then fetch original URL to see if malicious response cached [8527323b3e8551f3-webapp]
- Wasabi cloud storage supports `response-refresh` parameter that S3 doesn't—test provider-specific extensions when standard parameters don't work [8527323b3e8551f3-webapp]
- Build scan checks for response override parameters: automate GET requests with `response-content-type` parameter to common static asset paths at scale across bug bounty targets [8527323b3e8551f3-webapp]

## Sources

- [8527323b3e8551f3-webapp](https://portswigger.net/research/pwned-as-intended)