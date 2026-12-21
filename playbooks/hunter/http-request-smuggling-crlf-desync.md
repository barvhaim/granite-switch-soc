---
agent: hunter
version: 1
updated: '2026-12-15'
last_confirmed: '2026-12-15'
sources: 1
claims: 35
single_source_claims: 23
uncited_claims: 12
confidence: low
from_proposal: 20261203-075200.json
---

# HTTP request smuggling via CRLF injection (CRLF-Powered Desync, request queue poisoning)

## When it applies
- HTTP header injection vulnerabilities in web applications where CRLF sequences in paths, headers, or parameters can split requests and desynchronize front-end/back-end HTTP parsing [dea192c2a3b70885].
- Request queue poisoning attacks where attacker's partial request prefixes subsequent users' requests, delivering malicious redirects or capturing credentials [dea192c2a3b70885].
- Architectures with reverse proxies, load balancers, or CDNs that rewrite or forward requests in ways that expose CRLF injection points [dea192c2a3b70885].

## Triage signals
- HTTP requests containing CRLF sequences (%0d%0a, \r\n) in URI paths, headers, or parameters, especially when followed by HTTP method verbs (GET, POST, TRACE) or additional headers (Host:, Content-Length:) [dea192c2a3b70885].
- Multiple unique status codes (200, 400, 405, 500) from same source IP in short timeframe when testing request splitting payloads with varying HTTP method prefixes and versions [dea192c2a3b70885].
- Burst activity targeting redirect-prone endpoints (/assets, /static, paths with trailing slashes) with varying Host headers or X-Forwarded-Host values from same source [dea192c2a3b70885].
- HTTP responses redirecting to external collaborator domains (Burp Collaborator, interactsh, etc.) from internal application endpoints [dea192c2a3b70885].
- Unusual HTTP version numbers in logs (e.g., HTTP/13.37) indicating desync testing [dea192c2a3b70885].
- Content-Length headers appearing in URI paths rather than proper header positions [dea192c2a3b70885].

## Investigation path
1. **Phase 1: Detect upstream header rewriting behavior** → Test CRLF payloads in path components with and without additional headers *(via HTTP response status codes from target application)* → Baseline with GET /%0d%0a%0d%0a, then test GET /%0d%0aHost:%20x%0d%0a%0d%0a. If second triggers 400 but first doesn't, injection point is in custom header after upstream Host header, indicating path is rewritten into custom header (X-Original-Path, X-Rewrite-URL) [dea192c2a3b70885].
2. **Phase 2: Prove request splitting and desync** → Systematically fuzz request splitting payloads with various HTTP method prefixes and versions over fresh connections *(via HTTP response status codes and timing analysis)* → Send payloads like GET /%0d%0a%0d%0aGET%20/, GET /%0d%0a%0d%0aTRACE%20/x%20HTTP/1.1, test with HTTP/1.0 and HTTP/1.1. Collect 2-3 unique status codes confirming prefixes modify requests upstream. Testing over multiple fresh connections distinguishes true queue poisoning from single-connection artifacts [dea192c2a3b70885].
3. **Phase 3: Crawl for open redirect gadgets** → Mini-crawl of target domain testing for Host header redirects, X-Forwarded-Host trust, or absolute URL manipulation *(via HTTP responses from crawled endpoints)* → Identify gadgets like /assets → /assets/ redirects that use Host header for Location construction, /api endpoints trusting X-Forwarded-Host, or any path that reflects Host in redirect Location [dea192c2a3b70885].
4. **Phase 4: Combine primitive with gadget for queue poisoning** → Send request splitting payload targeting redirect gadget repeatedly over different connections *(via HTTP response redirects pointing to attacker collaborator domain)* → Example: GET /%0d%0a%0d%0aGET%20/assets%20HTTP/1.1%0d%0aHost:%20attacker.burpcollaborator.net%0d%0a%0d%0a. Subsequent user requests will receive redirects to attacker domain if desync is successful [dea192c2a3b70885].
5. **Fallback: Blind request tunnelling** → If full desync fails, attempt to tunnel requests through injection point to bypass access controls *(via application responses to tunnelled requests)* → Inject CRLF to append requests for restricted endpoints, check if upstream processing grants access based on front-end authentication context [dea192c2a3b70885].
6. **Post-exploitation forensics** → Analyze proxy/WAF logs for CRLF patterns in URIs during exploitation window; correlate burst activity with status code variation; identify victim IPs receiving malicious redirects *(via Web application logs, reverse proxy logs, WAF logs)* [dea192c2a3b70885].

## Detection ideas
```heuristic
Monitor for HTTP requests containing CRLF sequences (%0d%0a, %0a, \r\n) in URI paths, headers, or parameters. Alert on patterns like: (1) Path contains %0d%0a%0d%0a followed by HTTP method verbs (GET, POST, TRACE), (2) Multiple Host headers in single request, (3) Malformed HTTP version numbers (e.g., HTTP/13.37), (4) Content-Length headers appearing in URI paths. Baseline normal application behavior first, as some frameworks may legitimately encode CRLF. High false positive risk in applications that log or reflect encoded URIs; distinguish between encoded CRLF in logs vs. actual protocol-level injection.
```
```sigma
title: HTTP Request Smuggling via CRLF Injection
status: experimental
logsource:
  category: proxy
detection:
  selection_crlf:
    c-uri|contains:
      - '%0d%0a%0d%0a'
      - '%0d%0aHost:'
      - '%0aHost:'
      - '\r\n\r\n'
  selection_method:
    c-uri|contains:
      - 'GET%20'
      - 'POST%20'
      - 'TRACE%20'
  condition: selection_crlf and selection_method
falsepositives:
  - Applications that legitimately encode CRLF in URIs for logging
  - WAF testing tools
fields:
  - c-uri
  - c-ip
  - cs-host
level: high
```
```suricata
alert http any any -> any any (msg:"Possible HTTP Request Smuggling - CRLF in URI with HTTP Method"; flow:established,to_server; content:"GET"; http_uri; content:"%0d%0a"; http_uri; distance:0; content:"GET%20"; http_uri; distance:0; within:20; classtype:web-application-attack; sid:9000001; rev:1;)
alert http any any -> any any (msg:"Possible HTTP Request Smuggling - Multiple Host Headers via CRLF"; flow:established,to_server; content:"%0d%0aHost:"; http_uri; nocase; classtype:web-application-attack; sid:9000002; rev:2;)
```
```kql
// Azure WAF / Application Gateway logs
AzureDiagnostics
| where Category == "ApplicationGatewayAccessLog" or Category == "ApplicationGatewayFirewallLog"
| where requestUri_s contains "%0d%0a" or requestUri_s contains "\r\n"
| where requestUri_s matches regex @"(%0d%0a|\\r\\n).*(GET|POST|TRACE|PUT|DELETE)\s"
| extend SuspiciousPattern = case(
    requestUri_s contains "%0d%0a%0d%0a", "Double CRLF in URI",
    requestUri_s contains "%0d%0aHost:", "Host Header Injection",
    requestUri_s contains "Content-Length:", "Content-Length in URI",
    "Other CRLF Pattern"
)
| project TimeGenerated, clientIP_s, host_s, requestUri_s, httpStatus_d, SuspiciousPattern
| order by TimeGenerated desc
```
```heuristic
Phase-based exploitation pattern detection: look for burst activity from same source IP with varying status codes (200, 400, 405) across short timespan (< 5 minutes), followed by requests to redirect-prone endpoints like /assets, /static, or trailing-slash paths, then connections to external collaborator domains. This sequence indicates active desync testing and exploitation. Requires correlation across proxy logs and outbound network connections.
```

## Pitfalls
- Upstream header rewriting (path → custom header like X-Original-Path or X-Rewrite-URL) creates blind spots; detection requires visibility at multiple layers (front-end proxy AND backend app server) to catch injection points that move between request components [dea192c2a3b70885]. Single-layer monitoring will miss cases where CRLF in path becomes CRLF in custom header upstream.
- Testing over multiple fresh connections is critical to validate true request queue poisoning vs. single-connection artifacts [dea192c2a3b70885]. Detection must account for this by looking at patterns across connections, not just within single sessions.
- CRLF evasion is trivial: LF-only injection (%0a), alternate encodings (%0d%20%0a with spaces), UTF-8 or double-encoding (%250d%250a), or using alternate line terminators [dea192c2a3b70885]. Build detection variants for these; a single rigid signature will miss real attacks.
- High false-positive risk in applications that log or reflect encoded URIs legitimately [dea192c2a3b70885]. Baseline normal URL encoding in analytics, tracking parameters, and log aggregation before alerting. Distinguish between encoded CRLF in logs vs. actual protocol-level injection by checking if request reached backend with CRLF intact.
- Gadget-based exploitation requires prior reconnaissance of redirect endpoints with Host header trust issues [dea192c2a3b70885]. Hunt for automated crawling activity targeting /assets, /api, /admin paths with varying Host headers from same source IP as precursor to exploitation.
- Network-level detection (Suricata) will miss attacks in chunked encoding, HTTP/2, or TLS-encrypted traffic unless decrypted inline [dea192c2a3b70885]. Layer application-level detection (WAF, app server logs) with network detection for coverage.
- Blind request tunnelling as fallback technique is harder to detect than full desync [dea192c2a3b70885]; requires monitoring for requests to restricted endpoints appearing to originate from authenticated contexts when timeline doesn't match user session activity.
- Phase 1 detection (upstream header rewriting discovery) is most reliable when you can observe both front-end and backend request formats; if you only see one layer, you'll miss the rewriting behavior and misclassify injection attempts [dea192c2a3b70885].

## Sources
- dea192c2a3b70885-hunter: https://portswigger.net/research/making-http-header-injection-critical-with-one-prompt