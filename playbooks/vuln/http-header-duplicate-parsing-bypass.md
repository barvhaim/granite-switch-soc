---
agent: vuln
version: 1
updated: '2026-12-15'
last_confirmed: '2026-12-15'
sources: 1
claims: 47
single_source_claims: 29
uncited_claims: 18
confidence: low
from_proposal: 20261120-092526.json
---

# HTTP Header Duplicate Parsing Bypass in Proxies and Gateways

## When it applies
- Auditing reverse proxies, API gateways, or authentication proxies that sanitize security-critical HTTP headers before forwarding to backends
- Reviewing authentication mechanisms where proxy injects trusted headers (user identity, authorization claims) for backend consumption
- Investigating trust boundaries between edge proxies (nginx, Envoy, ESPv1, API Gateway) and backend application servers
- Testing access control bypasses in multi-tier architectures where one tier removes attacker-controlled headers

## Root cause in one sentence
The proxy removes only the first occurrence of a security-critical header (authentication, authorization, rate-limit bypass headers), allowing an attacker to inject a second occurrence that the backend processes, enabling authentication bypass when backend and proxy disagree on which occurrence to read.

## How it was found
Google ESPv1 vulnerability (affecting Cloud Endpoints) was discovered through analysis of header sanitization code that removed X-Endpoint-API-UserInfo from incoming requests before injecting the proxy's own authenticated header. Testing revealed the removal was incomplete—only the first occurrence was deleted. [ef0166cbb336fe90-vuln]

## Trust boundaries
- **Proxy header sanitization → backend trust**: Backend applications trust that security-critical headers (X-Endpoint-API-UserInfo, X-Forwarded-User, X-Auth-User, etc.) are injected by the proxy after authentication, not by the client. If the proxy's removal is incomplete, the attacker can inject a duplicate that the backend trusts. [ef0166cbb336fe90-vuln]
- **HTTP parsing ambiguity**: When multiple instances of the same header exist, different HTTP libraries/frameworks choose different occurrences: PHP/Symfony parses the last, Golang's Header.Get() returns the first, Python/WSGI may join them, Ruby/Rack may return an array. This ambiguity turns a partial sanitization bug into an authentication bypass when proxy and backend disagree. [ef0166cbb336fe90-vuln]

## Investigation path
1. **Identify security-critical headers injected by proxy**: Review proxy configuration and code to determine which headers it injects after authentication. Common patterns: X-Endpoint-API-UserInfo, X-Forwarded-User, X-Auth-Claims, X-User-Email, X-Remote-User. [ef0166cbb336fe90-vuln]
2. **Locate header removal/sanitization logic**: Find the code that removes attacker-controlled instances of these headers from incoming requests. In nginx modules, look for ngx_http_headers_in removal; in Envoy, check filter configurations; in custom proxies, grep for header deletion functions. [ef0166cbb336fe90-vuln]
3. **Test duplicate header handling**: Send a request with two instances of the security-critical header to an unauthenticated endpoint. Observe whether both reach the backend or only one is removed. Use tools like curl to craft requests with duplicate headers: `curl -H "X-Header: first" -H "X-Header: second"`. [ef0166cbb336fe90-vuln]
4. **Determine backend parsing behavior**: Identify which HTTP library/framework the backend uses (PHP/Symfony, Golang net/http, Python WSGI, Ruby Rack, Node.js Express). Consult documentation or test empirically to determine whether it reads the first, last, all, or joined value when multiple headers exist. [ef0166cbb336fe90-vuln]
5. **Exploit condition**: If the proxy removes only the first occurrence and the backend reads the last (PHP/Symfony case), the attack succeeds. Craft a payload with valid authentication token plus duplicate header containing attacker-controlled claims: `Authorization: Bearer <valid_token>` + `X-Endpoint-API-UserInfo: <empty>` + `X-Endpoint-API-UserInfo: <base64_encoded_fake_claims>`. [ef0166cbb336fe90-vuln]
6. **Reproduce against live endpoint**: Set up test environment following official deployment tutorials (e.g., Google Cloud Endpoints PHP tutorial). Send crafted request with duplicate headers and valid token, verify backend processes attacker-controlled claims. [ef0166cbb336fe90-vuln]

## Variant hypotheses
- When one header (X-Endpoint-API-UserInfo) is vulnerable, check all other headers the proxy sanitizes: X-Forwarded-For, X-Real-IP, X-Original-URL, X-Auth-Token, custom rate-limit bypass headers. [ef0166cbb336fe90-vuln]
- Other API gateway products (AWS API Gateway, Azure Application Gateway, Kong, Apigee) with header injection features may have similar incomplete removal bugs. [ef0166cbb336fe90-vuln]
- Nginx modules and Lua scripts that perform header manipulation are high-value targets. Search GitHub for nginx configurations that remove headers (ngx.req.clear_header, proxy_set_header with empty value) and test with duplicates. [ef0166cbb336fe90-vuln]
- Envoy filters that modify headers (Lua, WASM, ext_authz) may have similar single-pass removal patterns. [ef0166cbb336fe90-vuln]
- Authentication proxies like oauth2-proxy, Vouch Proxy, Pomerium that inject user identity headers after authentication. [ef0166cbb336fe90-vuln]

## Exploitability
Authentication bypass in Google ESPv1 allowed attackers to inject arbitrary user identity claims (email, user ID, roles) when backend used PHP/Symfony. Impact: full account takeover on Cloud Endpoints APIs. Attack requires only network access to the API endpoint. [ef0166cbb336fe90-vuln]

## Detection ideas
- **Monitor for duplicate security headers**: Alert on HTTP requests containing multiple instances of the same authentication/authorization header (X-Endpoint-API-UserInfo, X-Forwarded-User, X-Auth-User, custom auth headers). Legitimate traffic should never contain duplicates of these headers. [ef0166cbb336fe90-vuln]
- **Backend-side detection**: Log which occurrence of a header the backend processed (first, last, joined). Compare with expected proxy behavior. Flag mismatches. [ef0166cbb336fe90-vuln]
- **Proxy-backend correlation**: When proxy injects header X with value V, verify backend logs show the same value. Alert on discrepancies indicating the backend processed a different occurrence. [ef0166cbb336fe90-vuln]
- **Header count anomalies**: Track header count in proxy logs versus backend logs. If proxy sees 1 instance of X-Header but backend sees 2, sanitization is incomplete. [ef0166cbb336fe90-vuln]

## Pitfalls
- **Don't assume HTTP libraries agree on duplicate header behavior**: RFC 7230 does not mandate which occurrence to return. Always test backend parsing empirically. [ef0166cbb336fe90-vuln]
- **Blacklisting specific header names is insufficient**: Even if the proxy removes X-Endpoint-API-UserInfo, check if X-Endpoint-Api-Userinfo (case variation) or similar bypasses exist. [ef0166cbb336fe90-vuln]
- **Client-side validation is not authorization**: If the proxy's role is to inject trusted identity after authentication, but the backend also accepts the header from unauthenticated clients, the architecture is fundamentally broken. [ef0166cbb336fe90-vuln]
- **Testing only with single headers misses this bug**: Always include duplicate-header tests in security assessments of proxies and gateways. [ef0166cbb336fe90-vuln]

## Code review checklist
When auditing proxy/gateway header handling:
1. Identify all security-critical headers the proxy injects or sanitizes
2. For each header, locate the removal/sanitization code
3. Check whether removal uses single-pass logic (remove_first, erase_once) or exhaustive removal (while loop, remove_all)
4. Verify removal happens **before** proxy injects its own trusted value
5. Test with duplicate headers in incoming requests
6. Map backend parsing behavior for each HTTP library/framework in use

## Exploitation example: Google ESPv1 X-Endpoint-API-UserInfo bypass
Google Extensible Service Proxy v1 (nginx-based, used by Cloud Endpoints) removed X-Endpoint-API-UserInfo from incoming requests to prevent forgery, then injected its own authenticated header for the backend. The removal logic only deleted the first occurrence.

**Attack steps**:
1. Attacker obtains valid Google ID token via `gcloud auth print-identity-token`
2. Attacker crafts base64-encoded fake userinfo JSON with arbitrary claims (email, user_id, roles)
3. Attacker sends request to Cloud Endpoints API with:
   - `Authorization: Bearer <valid_token>`
   - `X-Endpoint-API-UserInfo: ` (empty first occurrence)
   - `X-Endpoint-API-UserInfo: <base64_fake_claims>` (second occurrence with attacker claims)
4. ESP removes first (empty) header, keeps second
5. Backend (PHP/Symfony) parses last occurrence of X-Endpoint-API-UserInfo
6. Backend processes attacker-controlled claims, granting access as arbitrary user [ef0166cbb336fe90-vuln]

**Impact**: Full authentication bypass on PHP/Symfony-based Cloud Endpoints APIs. Attacker can impersonate any user.

## Takeaways
- When auditing proxy/gateway code that sanitizes headers, always check whether ALL occurrences of a header are removed, not just the first. Test with duplicate headers in requests. [ef0166cbb336fe90-vuln]
- Trust-boundary bugs compound with parsing ambiguities: a proxy removing 'the header' and a backend reading 'the header' may disagree on which one when duplicates exist. Map out which occurrence each framework reads (first, last, all, joined). [ef0166cbb336fe90-vuln]
- To find variants of incomplete header removal: grep for header deletion/removal code in proxies (nginx modules, Envoy filters, API gateways), then test with duplicate instances of security-critical headers (auth, forwarding, rate-limit bypass). [ef0166cbb336fe90-vuln]
- Authentication bypass impact depends on downstream parsing: a partial sanitization bug becomes critical only when the backend's HTTP library favors the unsanitized occurrence. Always verify exploitability against real backend frameworks. [ef0166cbb336fe90-vuln]
- When a proxy injects its own trusted headers, the removal of attacker-controlled versions must be exhaustive. Look for single-pass removal patterns (remove_first, erase_once) in header manipulation code. [ef0166cbb336fe90-vuln]
- For detection, security-critical headers injected by authentication proxies should NEVER appear in incoming client requests. Any presence of X-Endpoint-API-UserInfo, X-Forwarded-User, etc. in unauthenticated traffic is suspicious and warrants alerting. [ef0166cbb336fe90-vuln]
- HTTP parsing behavior varies across languages: PHP/Symfony reads last occurrence, Golang Header.Get() reads first, Python WSGI may join with commas, Ruby Rack may return array. When reviewing multi-tier architectures, document which occurrence each tier processes. [ef0166cbb336fe90-vuln]

## Sources
- ef0166cbb336fe90-vuln: https://seclists.org/fulldisclosure/2021/Sep/51 (Google Extensible Service Proxy v1 X-Endpoint-API-UserInfo header injection via incomplete duplicate header removal, authentication bypass on PHP/Symfony backends)
