---
agent: threat
version: 1
updated: '2026-12-15'
last_confirmed: '2026-12-15'
sources: 1
claims: 48
single_source_claims: 20
uncited_claims: 28
confidence: low
from_proposal: 20261118-163111.json
---

# CRLF-Powered HTTP Desync: header injection to request smuggling

## When it applies
- HTTP header injection findings from scanners or manual testing where the injection point is in URL path, query parameters, or custom headers.
- Investigations of request smuggling, cache poisoning, or session hijacking where CRLF sequences appear in proxy or CDN logs.
- Webapp pentests where you need to escalate low-severity header injection to critical impact.
- Incidents involving malicious redirects served to victims who made unrelated requests to the same domain.

## Triage signals
- HTTP header injection vulnerability detected by scanner (Burp Scanner, ZAP, manual testing) in path, query, or custom header parameters. [dea192c2a3b70885-threat]
- CRLF sequences (%0d%0a, \r\n) in HTTP request logs followed by duplicate HTTP method keywords (GET, POST, TRACE) or fake HTTP versions. [dea192c2a3b70885-threat]
- Status code 400 when injecting `CRLF + Host: x` but not when injecting CRLF alone, indicating custom header placement upstream. [dea192c2a3b70885-threat]
- Unexpected redirects to attacker-controlled domains served to users who accessed unrelated pages on the same site. [dea192c2a3b70885-threat]
- Requests to infrastructure endpoints (/assets/, /static/) that generate Location headers incorporating Host or X-Forwarded-Host headers. [dea192c2a3b70885-threat]

## Investigation path
1. **Test header position upstream by injecting CRLF with and without Host header to determine where custom headers are placed.** Start with basic CRLF injection: `GET /%0d%0a%0d%0a HTTP/1.1`. Note the status code (e.g., 200 or benign 400). Then inject CRLF with Host header: `GET /%0d%0aHost:%20x%0d%0a%0d%0a HTTP/1.1`. If this returns status 400 but the first request did not, the injected header appears **after** the upstream Host header. This means the injection point is rewritten to a custom header (X-Original-Path, X-Rewrite-URL) positioned after Host, which is critical for request splitting. If both return the same status, header position may not be exploitable via this path. [dea192c2a3b70885-threat]

2. **Fuzz request splitting payloads with different HTTP methods and fake protocol versions to collect distinct status codes proving upstream request modification.** Inject payloads like:
   - `GET /%0d%0aGET%20/x%20HTTP/1.1%0d%0aHost:%20x%0d%0a%0d%0a HTTP/1.1`
   - `GET /%0d%0aTRACE%20/x%20HTTP/1.1%0d%0aHost:%20x%0d%0a%0d%0a HTTP/1.1`
   - `GET /%0d%0aGET%20/x%20HTTP/13.37%0d%0aHost:%20x%0d%0a%0d%0a HTTP/1.1`
   
   Send each payload multiple times and collect status codes (e.g., 404, 405, 400, 501). If you observe 2-3 **unique** status codes corresponding to the different prefixes (GET -> 404, TRACE -> 405, fake version -> 501), this proves the upstream server is processing the injected prefix as a separate request. This confirms desync is achievable. If you only see one status code regardless of prefix, the injection may not reach upstream in a parsed form. [dea192c2a3b70885-threat]

3. **Launch mini-crawl to discover redirect gadgets that incorporate Host or X-Forwarded-Host headers into Location response headers.** Use Burp's crawler or manual testing to find endpoints that:
   - Redirect to normalize paths (e.g., `/assets` -> `/assets/`)
   - Redirect based on domain (e.g., subdomain routing)
   - Use absolute URLs in Location headers
   
   For each redirect, test with manipulated Host header: `Host: attacker.com`. Check if the Location header contains `attacker.com`. Common gadget patterns: `/assets` redirects to `/assets/` with `Location: http://<Host-header>/assets/`, or `/api` redirects to subdomain using X-Forwarded-Host. Also test X-Forwarded-Host and X-Forwarded-Proto headers. Document gadget endpoints and their Location header construction logic. [dea192c2a3b70885-threat]

4. **Chain request splitting payload with redirect gadget to poison victim request queues.** Construct exploit payload combining confirmed desync primitive from step 2 with gadget from step 3. Example structure:
   ```
   GET /%0d%0aGET%20/assets%20HTTP/1.1%0d%0aHost:%20attacker.com%0d%0a%0d%0a HTTP/1.1
   Host: victim.com
   Connection: keep-alive
   ```
   
   This smuggles a request to `/assets` with `Host: attacker.com` into the upstream queue. Send this payload repeatedly over **different TCP connections** to the target. Use Burp Collaborator or your own domain to monitor for redirect callbacks. If you observe redirects to your collaborator domain from connections that sent unrelated requests, the desync is exploitable: your smuggled request poisoned another user's request, and they received the redirect response. [dea192c2a3b70885-threat]

5. **If full exploit fails, fall back to blind request tunneling for access control bypasses.** Use Burp Intruder to pre-populate payloads with structural variations:
   - Internal paths: `/admin`, `/internal`, `/api/v1/admin`
   - HTTP methods: GET, POST, PUT, DELETE, PATCH
   - Headers: X-Forwarded-For, X-Original-IP, Authorization
   
   Smuggle requests to these endpoints and observe status codes or timing differences that indicate successful access to restricted resources. Even if redirect gadget is unavailable, blind tunneling may reveal access control bypass or SSRF opportunities. [dea192c2a3b70885-threat]

6. **For network-level detection and forensics, hunt for CRLF in proxy/CDN logs with tight proximity to duplicate HTTP methods.** Search logs for patterns where CRLF-encoded sequences (%0d%0a, \r\n) appear within 20 bytes of a second HTTP method keyword (GET, POST, TRACE). This distance-based signature (inspired by Suricata rule with `distance:0; within:20`) identifies request splitting attempts. Distinguish between CRLF in application logs (reflection artifact) and protocol-level injection by checking if the server processed split requests (multiple status codes, duplicate requests in upstream logs). [dea192c2a3b70885-threat]

7. **Assess caching behavior on exploited endpoints for cache poisoning escalation.** Once desync-based redirect primitive is confirmed, test whether affected endpoints are cached by CDN or reverse proxy. Send exploit payload with cache-busting query parameter, then request the same resource from a different connection. If the malicious redirect is cached and served to unrelated users, the impact escalates to full-site takeover. Check Cache-Control, Age, X-Cache headers in responses. [dea192c2a3b70885-threat]

## Detection ideas
- **Proxy/WAF log signature:** Alert on URL-encoded CRLF sequences (%0d%0a, %0d, %0a, \r\n) in URI path or query parameters, especially when followed within 20 bytes by HTTP method keywords (GET, POST, TRACE) or HTTP version strings. [dea192c2a3b70885-threat]
- **Chunked encoding evasion:** Detect chunked transfer encoding combined with CRLF in request body or path, as this can bypass naive CRLF filters. [dea192c2a3b70885-threat]
- **LF-only injection:** Alert on line feed (%0a) without carriage return (%0d), as some parsers treat LF alone as line terminator, bypassing %0d%0a-only filters. [dea192c2a3b70885-threat]
- **Alternate encoding with spaces:** Detect CRLF with embedded spaces (%0d%20%0a) which may bypass naive regex-based filters. [dea192c2a3b70885-threat]
- **Suricata network signature (reconstructed from hunter specialist):** `alert http any any -> any any (msg:"CRLF Injection Request Splitting"; content:"GET"; http_method; content:"%0d%0a"; http_uri; content:"GET"; distance:0; within:20; http_uri; sid:1000001;)` — Detects GET method followed by CRLF and another GET within 20 bytes in URI. [dea192c2a3b70885-threat]
- **Application-level reflected URI logging:** Many applications log or reflect encoded URIs, creating false positives. Distinguish reflection artifacts from protocol-level injection by testing if the server actually processes split requests (check for multiple status codes or duplicate upstream requests). [dea192c2a3b70885-threat]

## Response checks
- Patch HTTP header injection at the root cause: validate and sanitize all user input before placing it into HTTP headers or URL components. Reject requests containing CRLF sequences.
- Deploy WAF rules blocking CRLF sequences (%0d%0a, %0d, %0a, \r\n) in URI path, query parameters, and custom headers. Include evasion variants: LF-only, chunked encoding, spaces.
- Audit custom header rewriting rules in reverse proxies, load balancers, and CDNs. Ensure headers like X-Original-Path, X-Rewrite-URL are placed **before** Host header if they contain user input, or reject them entirely.
- Test all endpoints that generate redirects for Host header injection. Ensure Location headers use whitelisted domains or are constructed from server-side configuration, not from user-controlled headers.
- Review and harden request parsing in upstream components. Ensure front-end and back-end parsers agree on request boundaries and do not allow request splitting.
- For confirmed desync: rotate session tokens and credentials for any users who accessed the site during the exploitation window, as their requests may have been poisoned.

## Pitfalls
- **Applications logging or reflecting encoded URIs create high false positives for CRLF detection.** Distinguish between CRLF in logs (reflection artifact) and protocol-level injection by testing if the server actually processes the split request. If only one status code is returned regardless of injected prefix, the injection may not reach upstream in parsed form. [dea192c2a3b70885-threat]
- **Header position matters.** If the injected header appears **before** the upstream Host header, request splitting is harder to exploit because the attacker cannot control the Host for the smuggled request. The 400 status code test in step 1 is critical to determine exploitability. [dea192c2a3b70885-threat]
- **Unique status codes are the proof.** Collecting 2-3 distinct status codes from different smuggled prefixes (GET, TRACE, fake version) is what **proves** desync. If you only see one status code, the injection may be filtered or not parsed upstream. Do not assume exploitability without this step. [dea192c2a3b70885-threat]
- **Gadgets are required for exploitation.** Request splitting alone does not always lead to critical impact. You need a redirect gadget (or other response primitive like error page, cache poisoning) to deliver attacker-controlled content to victims. If no gadget is found, fall back to blind tunneling for access control bypasses. [dea192c2a3b70885-threat]
- **Evasion variants bypass simple filters.** LF-only (%0a without %0d), chunked encoding, and alternate encodings (%0d%20%0a) can evade naive CRLF filters. When deploying detections, test all variants. [dea192c2a3b70885-threat]
- **Response queue poisoning is more dangerous but riskier.** The post mentions this as a more severe exploitation route but rejected it due to risk. If you see desync primitives in a high-value target, consider whether attackers might escalate to response desync (desynchronizing response ordering to deliver attacker-controlled responses to victim requests), but do not test this in production without explicit authorization. [dea192c2a3b70885-threat]

## Open questions
- What are the specific criteria Burp AT uses to determine 'enough distinct status codes' in Phase 2? Is it exactly 2, or does it require 3+?
- How does the blind request tunneling fallback skill work when full desync fails—what payloads and detection logic does it use?
- What percentage of header injection findings successfully escalate to exploitable desync in real-world testing?
- How does the tool handle rate limiting or WAF interference during the multi-phase exploitation?
- What are the bail-out conditions that trigger 'tentative issue' reporting vs. validated findings?

## Sources
- dea192c2a3b70885-threat: https://portswigger.net/research/making-http-header-injection-critical-with-one-prompt
