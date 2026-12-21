---
agent: webapp
version: 1
updated: '2026-12-15'
last_confirmed: '2026-12-15'
sources: 1
claims: 46
single_source_claims: 24
uncited_claims: 22
confidence: low
from_proposal: 20261129-082515.json
---

# HTTP Header Injection via Duplicate Header Removal Bypass

Authentication proxies and API gateways that inject security-sensitive headers often fail to remove all occurrences of those headers from incoming requests, only removing the first instance. When backend applications parse headers differently than the proxy (last value, comma-joined, array access), attackers can inject duplicate headers to bypass authentication by having their controlled value override the legitimate proxy-injected header.

## When this applies

- API gateways and reverse proxies that inject authentication context headers
- Google Cloud Endpoints with ESPv1 (nginx-based proxy)
- Systems where proxy removes user-supplied security headers before injecting its own
- Any proxy-backend architecture where header parsing differs between components
- Authentication mechanisms using special headers (X-Endpoint-API-UserInfo, X-Forwarded-For with auth, X-Original-User)

## Triage signals

- Documentation mentions proxy-injected headers for authentication (X-Endpoint-API-UserInfo, X-User-Context, etc.)
- Proxy claims to "remove" or "sanitize" specific headers from client requests
- Base64-encoded JSON in security headers (structured authentication data)
- Backend frameworks that parse headers differently than proxy (PHP reading last, Go reading first)
- nginx-based API gateways or authentication proxies
- Authentication context passed via HTTP headers rather than tokens/cookies

## Investigation path

1. **Read proxy/gateway documentation** → Identify headers the proxy injects for authentication context *(via documentation, API specs, or reverse engineering)* → Note headers like X-Endpoint-API-UserInfo that carry user identity [ef0166cbb336fe90-webapp]
2. **Test unauthenticated endpoint with duplicate headers** → Send request with 2-3 duplicate instances of the security header to an endpoint not requiring authentication *(via curl or Burp Repeater)* → Example: `curl -H "X-Endpoint-API-UserInfo: fake1" -H "X-Endpoint-API-UserInfo: fake2" https://target.com/public/endpoint` [ef0166cbb336fe90-webapp]
3. **Observe proxy header handling** → Check if first header is removed/emptied but subsequent duplicates pass through *(via response analysis or backend logs if accessible)* → If duplicate headers reach backend, sanitization is incomplete [ef0166cbb336fe90-webapp]
4. **Test authenticated endpoint** → Send duplicate headers to endpoint requiring valid authentication *(via curl with valid ID token plus duplicate header)* → Backend receives both legitimate proxy-constructed header and attacker-controlled duplicate [ef0166cbb336fe90-webapp]
5. **Identify backend header parsing behavior** → Determine which header value the backend uses: first (Go), last (PHP/Symfony), comma-joined, or array *(via testing different framework deployments or reviewing backend code)* → PHP frameworks often read last header value, making them high impact [ef0166cbb336fe90-webapp]
6. **Craft authentication bypass payload** → Base64-encode fake userinfo JSON with arbitrary claims *(via command line: `echo '{"user_id":"admin","email":"attacker@evil.com"}' | base64`)* → Send as second duplicate header targeting PHP backend that reads last value [ef0166cbb336fe90-webapp]
7. **Verify arbitrary user context** → Confirm backend processes attacker-controlled authentication data *(via accessing user-specific resources or admin functions)* → Full authentication bypass with arbitrary user identity achieved [ef0166cbb336fe90-webapp]

## Common vulnerable patterns

- **Single-pass removal**: Proxy removes first occurrence using `remove_first` or `erase_once` patterns, missing duplicates [ef0166cbb336fe90-webapp]
- **Language/framework mismatch**: Proxy written in C/Go reads first header, backend in PHP reads last [ef0166cbb336fe90-webapp]
- **Base64 JSON structure**: Authentication headers with structured data are high-value injection targets [ef0166cbb336fe90-webapp]
- **nginx header sanitization**: nginx-based proxies with single-pass header removal logic [ef0166cbb336fe90-webapp]

## Proof of impact

- **Authentication bypass**: Show access to authenticated endpoints without valid credentials
- **Arbitrary user impersonation**: Demonstrate access as different user by crafting custom user_id/email in duplicate header
- **Privilege escalation**: If header includes role/permission claims, show elevation to admin
- **Backend-specific impact**: Document which backend frameworks/languages are exploitable (PHP high, Go protected)

## Detection ideas

```heuristic
Alert when multiple instances of security-sensitive headers (X-Endpoint-API-UserInfo, X-Forwarded-For, X-Original-URL, X-Rewrite-URL) appear in a single HTTP request reaching the backend application
```

```heuristic
Monitor for mismatches between authentication context headers at proxy ingress versus what backend processes—if proxy logs show header removal but backend logs show the header present, duplicate bypass likely
```

```heuristic
Detect requests where security header count changes between proxy and backend (1 header sent by proxy, 2+ received by backend)
```

```heuristic
Flag base64-decoded authentication headers with suspicious claims (mismatched user_id/email, admin roles for non-admin IPs, etc.)
```

## Pitfalls

- Not all duplicate header scenarios are exploitable; impact depends on which occurrence backend reads [ef0166cbb336fe90-webapp]
- Testing may require access to backend code or multiple framework deployments to confirm parsing behavior
- Some proxies intentionally allow duplicate headers for legitimate use cases; demonstrate actual auth bypass
- ESPv2 (Envoy-based) is not affected by this class; only ESPv1 (nginx-based) [ef0166cbb336fe90-webapp]
- Presence of signature on headers doesn't guarantee enforcement—test if unsigned duplicates are accepted

## Related techniques

- X-Forwarded-For header injection for IP-based auth bypass
- Host header injection
- HTTP Request Smuggling (CL.TE, TE.CL) for header manipulation
- Header overrides (X-HTTP-Method-Override, X-Original-URL)

## Takeaways

- When testing API gateways or reverse proxies that inject authentication headers, always send duplicate instances of the security header (2-3 copies) to check if sanitization removes only the first occurrence [ef0166cbb336fe90-webapp]
- Language/framework header-parsing behavior determines exploitability: test which occurrence is used (first via Header.Get() in Go, last via Symfony in PHP, all via array access, or comma-joined) [ef0166cbb336fe90-webapp]
- On authentication proxy bypass research, check official docs for special headers the proxy injects, then test if client-supplied versions of those headers are fully removed [ef0166cbb336fe90-webapp]
- Base64-encoded JSON in security headers (like X-Endpoint-API-UserInfo) is a signal that backend trusts structured data from the proxy—high-value target for injection [ef0166cbb336fe90-webapp]
- ESPv1 is nginx-based; look for similar header manipulation bugs in other nginx-based proxies, especially those that front authenticated services [ef0166cbb336fe90-webapp]
- When a proxy claims to 'remove' or 'sanitize' a header, test with 2-3 duplicate instances to verify all are removed, not just the first match [ef0166cbb336fe90-webapp]
- Grep proxy source code (nginx modules, Envoy filters) for single-pass removal patterns like `remove_first` or `erase_once` in header manipulation code—these are red flags for incomplete sanitization [ef0166cbb336fe90-webapp]

## Real-world cases

- Google ESPv1 (CVE-2026-109618, CVE-2026-109619): ESPv1 nginx-based proxy removed only first X-Endpoint-API-UserInfo header from incoming requests instead of all occurrences. PHP/Symfony backends reading last header value allowed authentication bypass with arbitrary base64-encoded JSON claims. Go backends reading first header were protected. ESPv2 (Envoy-based) not affected. [ef0166cbb336fe90-webapp]

## Open questions

- Were there production deployments exploited before disclosure? [ef0166cbb336fe90-webapp]
- What other reverse proxies or API gateways have similar duplicate-header sanitization flaws? [ef0166cbb336fe90-webapp]
- How many ESPv1 instances remain unpatched in the wild? [ef0166cbb336fe90-webapp]

## Sources

- [ef0166cbb336fe90-webapp](https://seclists.org/fulldisclosure/2021/Sep/51)