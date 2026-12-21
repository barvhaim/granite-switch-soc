---
agent: webapp
version: 1
updated: '2026-12-15'
last_confirmed: '2026-12-15'
sources: 1
claims: 69
single_source_claims: 28
uncited_claims: 41
confidence: low
from_proposal: 20261213-075145.json
---

# Reverse Proxy Internal Header Misconfiguration

Reverse proxies (Envoy, Nginx, HAProxy) may expose internal control headers to external clients when misconfigured to treat requests as internal based on immediate upstream IP rather than original client IP. This allows attackers to manipulate internal-only headers for DoS amplification, service enumeration via timing, and blind XSS in administrative interfaces. The vulnerability occurs when multi-tier architectures classify requests by the proxy's private IP instead of the true client source.

## When this applies

- Envoy proxy deployments behind another reverse proxy or load balancer
- Multi-tier architectures with front-end proxy and back-end application proxies
- Systems where internal request classification relies on immediate upstream IP
- Applications with administrative interfaces accessible via same proxy as public endpoints
- Envoy configurations with internal-only headers (X-Envoy-* family)

## Triage signals

- Response headers containing X-Envoy-* values (X-Request-Id, X-Envoy-Upstream-Service-Time)
- Requests to public endpoints returning Envoy-specific error messages or headers
- Unusual response timing patterns when testing X-Envoy-* headers
- Different status codes or error messages when including X-Envoy-Force-Trace header
- Administrative paths (/stats, /admin, /health) accessible from public endpoints
- Multi-tier proxy architecture visible in Via or X-Forwarded-For headers

## Investigation path

### Test for internal header exposure

1. **Send test request with X-Envoy-Force-Trace header** → `GET / HTTP/1.1` with `X-Envoy-Force-Trace: 1` *(via curl or Burp)* [8527323b3e8551f3-webapp]
2. **Check for X-Request-Id in response** → If response includes `X-Request-Id` header, Envoy is treating request as internal [8527323b3e8551f3-webapp]
3. **Enumerate other X-Envoy-* headers** → Test `X-Envoy-Expected-Rq-Timeout-Ms`, `X-Envoy-Upstream-Rq-Per-Try-Timeout-Ms`, `X-Envoy-Max-Retries`, `X-Envoy-Upstream-Alt-Stat-Name` [8527323b3e8551f3-webapp]
4. **Document which headers affect behavior** → Record response differences (status codes, timing, error messages) for each header

### Test DoS amplification

1. **Send request with retry and timeout manipulation** [8527323b3e8551f3-webapp]:
   ```
   GET /expensive-endpoint HTTP/1.1
   Host: target.com
   X-Envoy-Max-Retries: 100
   X-Envoy-Upstream-Rq-Per-Try-Timeout-Ms: 1
   ```
2. **Monitor backend load** → Single request with max retries + minimal timeout can generate ~1000 backend requests [8527323b3e8551f3-webapp]
3. **Calculate amplification factor** → `X-Envoy-Max-Retries × retry attempts = total backend requests` [8527323b3e8551f3-webapp]
4. **Document resource consumption** → Measure response time increase and backend request count

### Enumerate internal services via timing

1. **Set upstream timeout to 1ms** → `X-Envoy-Upstream-Rq-Per-Try-Timeout-Ms: 1` [8527323b3e8551f3-webapp]
2. **Request different paths/endpoints** → Send to `/api/v1/users`, `/api/v2/admin`, `/internal/health` [8527323b3e8551f3-webapp]
3. **Analyze status codes and error messages** → Different backends return distinct errors when timing out [8527323b3e8551f3-webapp]
4. **Build service map** → Document which paths correspond to which internal services based on timeout behavior and error messages [8527323b3e8551f3-webapp]
5. **Test discovered services** → Use enumerated paths without timeout header to confirm access

### Test blind XSS in admin interface

1. **Locate admin interface path** → Check for `/stats`, `/admin`, `/server_info` endpoints in Envoy documentation [8527323b3e8551f3-webapp]
2. **Inject XSS payload via stat name header** [8527323b3e8551f3-webapp]:
   ```
   GET / HTTP/1.1
   X-Envoy-Upstream-Alt-Stat-Name: <script>alert(document.domain)</script>
   ```
3. **Monitor for execution** → Set up callback domain to detect when admin views /stats page [8527323b3e8551f3-webapp]
4. **Verify statistics rendering** → If Envoy /stats page doesn't escape stat names in HTML, XSS executes when administrator accesses page [8527323b3e8551f3-webapp]
5. **Document admin access patterns** → Note which admin endpoints are accessible and how often they might be viewed

## Common vulnerable patterns

- **IP-based internal classification**: Envoy behind another proxy sees upstream proxy's private IP (10.x.x.x, 172.16-31.x.x, 192.168.x.x) and treats all requests as internal [8527323b3e8551f3-webapp]
- **Missing XFF validation**: Proxy doesn't properly propagate or validate X-Forwarded-For to distinguish true client IP from internal proxy IP
- **Exposed DoS amplification**: X-Envoy-Max-Retries and X-Envoy-Upstream-Rq-Per-Try-Timeout-Ms accepted from external clients enable request multiplication [8527323b3e8551f3-webapp]
- **Unescaped stat names**: Envoy /stats admin interface renders X-Envoy-Upstream-Alt-Stat-Name header value directly in HTML without escaping [8527323b3e8551f3-webapp]
- **Timing oracle**: Minimal timeout values (1ms) with error message differences allow internal service fingerprinting [8527323b3e8551f3-webapp]

## Proof of impact

- **DoS amplification**: Show single request generating hundreds of backend requests via retry and timeout manipulation [8527323b3e8551f3-webapp]
- **Service enumeration**: Document internal services and paths discovered via timing oracle [8527323b3e8551f3-webapp]
- **Blind XSS**: Demonstrate XSS payload execution in admin interface statistics page [8527323b3e8551f3-webapp]
- **Internal request forgery**: Prove ability to manipulate internal routing and retry behavior
- **Admin interface access**: Show that internal-only administrative paths are reachable from external requests

## Detection ideas

- Alert on requests containing X-Envoy-* headers from external IP addresses (outside private ranges)
- Monitor for X-Envoy-Max-Retries values >10 or X-Envoy-Upstream-Rq-Per-Try-Timeout-Ms <100 from public clients
- Detect unusual retry patterns: single client requests generating disproportionate backend load
- Flag requests with X-Envoy-Upstream-Alt-Stat-Name containing HTML/JavaScript patterns
- Monitor /stats and /admin endpoint access from non-administrative sources
- Alert when requests include both X-Forwarded-For with public IP and are classified as internal requests
- Track response time anomalies: requests with 1ms timeout causing timeouts on slow endpoints but not fast ones

## Pitfalls

- Not all Envoy deployments are vulnerable; depends on multi-tier architecture and IP classification logic
- Some headers may require specific Envoy versions or configurations to have effect
- DoS testing may impact production services; use minimal amplification factors for PoC
- Blind XSS requires admin to actually view /stats page; timing is unpredictable
- Service enumeration via timing may produce false positives; validate with multiple requests
- Some programs may not consider DoS or blind XSS high severity; document full attack chain

## Related techniques

- HTTP request smuggling
- Host header authentication bypass
- X-Forwarded-For spoofing
- Cache poisoning via internal headers
- Admin interface exposure

## Real-world cases

- Envoy behind reverse proxy misconfiguration: Envoy classified external requests as internal because it saw upstream proxy's private IP instead of original client; allowed external control of X-Envoy-Max-Retries and X-Envoy-Upstream-Rq-Per-Try-Timeout-Ms for DoS amplification (~1000x backend requests); 1ms timeout on different paths revealed internal service fingerprints via distinct error messages; X-Envoy-Upstream-Alt-Stat-Name injection caused blind XSS in /stats admin interface where statistic names rendered unescaped in HTML [8527323b3e8551f3-webapp]

## Open questions

- What is the prevalence of multi-tier Envoy deployments with IP-based internal classification misconfigured?
- Are there other reverse proxies beyond Envoy with similar internal-only header families that could be exposed?
- What other Envoy internal headers beyond the X-Envoy-* family exist and what do they control?
- How often do administrators actually view Envoy /stats pages in production, affecting blind XSS exploitability?
- Can X-Envoy-* headers be used to bypass rate limiting or authentication in addition to DoS?

## Takeaways

- On reverse proxy deployments, test X-Envoy-Force-Trace header; if response includes X-Request-Id, proxy misconfiguration treats external requests as internal and other X-Envoy-* headers may be exploitable [8527323b3e8551f3-webapp]
- Combine X-Envoy-Max-Retries with X-Envoy-Upstream-Rq-Per-Try-Timeout-Ms for DoS amplification—single request can generate hundreds of backend requests when retry limit is high and timeout is minimal [8527323b3e8551f3-webapp]
- Use X-Envoy-Upstream-Rq-Per-Try-Timeout-Ms=1 with different paths to fingerprint internal backend services via distinct error messages and timing patterns—timing oracle for service enumeration [8527323b3e8551f3-webapp]
- Test X-Envoy-Upstream-Alt-Stat-Name with XSS payload for blind XSS in Envoy /stats admin interface where statistic names may not be properly escaped in HTML rendering [8527323b3e8551f3-webapp]
- Build scan check for internal header exposure: send GET request with X-Envoy-Force-Trace: 1 and check for X-Request-Id in response as indicator of misconfiguration [8527323b3e8551f3-webapp]
- When you find one internal header working, systematically test all X-Envoy-* headers documented in Envoy documentation—different headers control different internal behaviors [8527323b3e8551f3-webapp]

## Sources

- [8527323b3e8551f3-webapp](https://portswigger.net/research/pwned-as-intended)