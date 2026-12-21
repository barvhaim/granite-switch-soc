---
agent: vuln
version: 1
updated: '2026-12-15'
last_confirmed: '2026-12-15'
sources: 1
claims: 46
single_source_claims: 23
uncited_claims: 23
confidence: low
from_proposal: 20261114-080618.json
---

# HTTP Method Override Headers for Authentication Bypass

## When it applies
- Auditing API gateways, reverse proxies, or middleware stacks that process HTTP method override headers
- Reviewing authentication/authorization filters in web frameworks with request transformation capabilities
- Investigating authentication bypass vulnerabilities in RESTful APIs with method-based access control
- Analyzing filter chain or middleware execution order in proxy architectures (Envoy, NGINX, custom L7 proxies)

## Root cause in one sentence
Authentication or authorization filters make security decisions based on the original HTTP method, then subsequent filters or middleware process HTTP method override headers (x-http-method-override, X-HTTP-Method-Override, X-Method-Override) to change the effective method, causing the request to be re-routed or re-processed without re-authentication. [3df7f967773de9b8-vuln]

## How it was found
Code review of Google Cloud API Gateway's ESPv2 proxy implementation (open-source on GitHub) revealed filter chain architecture where JWT authentication filter executed before Service Control filter's handleHttpMethodOverride function, which cleared route cache and triggered re-routing without re-authentication. [3df7f967773de9b8-vuln]

## Trust boundaries
- **Authentication filter → Request transformation filter**: Authentication decisions made on original request properties should remain valid after transformations, or re-authentication must occur
- **Route cache → Request method**: Route selection based on HTTP method must either happen after all method transformations or be invalidated and re-evaluated securely when method changes
- **Method-based ACLs → Actual executed method**: When access control is method-specific (e.g., JWT required for POST but not PUT), the enforced method must match the executed method [3df7f967773de9b8-vuln]

## Investigation path
1. **Map the complete filter/middleware chain**: For API gateways, reverse proxies, or web frameworks, document the execution order of all filters/middleware. Identify which ones perform authentication/authorization and which ones transform requests (method override, header manipulation, body parsing). [3df7f967773de9b8-vuln]
2. **Locate HTTP method override processing**: Search codebase for references to x-http-method-override, X-HTTP-Method-Override, X-Method-Override, or similar headers. Common locations: request preprocessing, routing logic, REST framework middleware. [3df7f967773de9b8-vuln]
3. **Trace route cache invalidation**: If routing decisions are cached, find where cache is cleared or invalidated. Check if this happens after authentication has already passed. ESPv2's clearRouteCache() was called by handleHttpMethodOverride after JWT filter. [3df7f967773de9b8-vuln]
4. **Identify method-based access control**: Determine if authentication/authorization rules vary by HTTP method (e.g., POST requires JWT, GET does not). This is common in RESTful APIs where write operations require auth but read operations don't. [3df7f967773de9b8-vuln]
5. **Test with crafted requests**: Send requests with non-restricted methods (GET, PUT) and x-http-method-override header set to restricted method (POST, DELETE). Monitor whether authentication checks are bypassed. Example: `PUT /restricted HTTP/1.1` with `x-http-method-override: POST` header and no JWT token. [3df7f967773de9b8-vuln]
6. **Check for re-authentication after method override**: Verify whether changing the HTTP method via override header triggers a new authentication check. In vulnerable systems, the original authentication result persists despite method change. [3df7f967773de9b8-vuln]
7. **Test multiple override header variants**: Some systems check only one variant of the header. Test x-http-method-override (lowercase), X-HTTP-Method-Override (capitalized), X-Method-Override (short form), and X-HTTP-Method (alternate). [3df7f967773de9b8-vuln]

## Variant hypotheses
- **Other Google Cloud proxy components**: Check Envoy-based proxies, Cloud Run proxy, App Engine proxy, Cloud Functions proxy for similar filter ordering issues with method override headers [3df7f967773de9b8-vuln]
- **Other API gateway products**: Test AWS API Gateway, Azure API Management, Kong, Apigee for method override handling in authentication flows
- **Web framework middleware**: Check Express.js, Django, Rails, Flask middleware stacks where method override middleware exists (methodOverride() in Express) - verify it runs after auth middleware
- **Other request transformation headers**: If method override bypasses auth, test whether other transformation headers (X-Forwarded-Host, X-Original-URL, X-Rewrite-URL) have similar issues
- **Other routing/caching invalidation points**: When route cache is cleared anywhere in the request processing pipeline, check if earlier security decisions become invalidated [3df7f967773de9b8-vuln]

## Exploitability
**Preconditions**:
- API gateway or proxy with method-based authentication rules (e.g., POST requires JWT, PUT does not)
- HTTP method override header processing enabled
- Authentication filter executes before method override processing
- Route cache or routing logic allows re-routing after authentication [3df7f967773de9b8-vuln]

**Attack**:
```http
PUT /restricted HTTP/1.1
Host: api.example.com
x-http-method-override: POST

{"sensitive": "data"}
```
Authentication filter sees PUT (no JWT required) → allows request → Service Control filter processes x-http-method-override → request becomes POST → routing logic re-evaluates → POST handler executes without JWT. [3df7f967773de9b8-vuln]

## Detection ideas
- Alert on HTTP requests to authenticated endpoints containing x-http-method-override or similar headers where actual HTTP method differs from override value and override method requires stronger authentication [3df7f967773de9b8-vuln]
- Monitor for method mismatches in API gateway logs: log both the original method and effective method after transformations, alert on discrepancies for protected resources
- Track JWT validation events vs. actual endpoint access: flag cases where protected endpoints are accessed without corresponding JWT validation logs
- For ESPv2/Envoy specifically: alert on requests with method override headers to JWT-protected routes [3df7f967773de9b8-vuln]

## Pitfalls
- **Not all method override usage is malicious**: Legitimate clients use these headers to tunnel PUT/DELETE through firewalls that only allow GET/POST. Don't assume presence of header indicates attack—check for method mismatch with auth requirements. [3df7f967773de9b8-vuln]
- **API key authentication was not affected in ESPv2 case**: Only JWT-based authentication had the filter ordering issue. When reporting or investigating, verify which authentication methods are vulnerable. [3df7f967773de9b8-vuln]
- **Fix requires changing filter order or adding re-authentication**: Simply validating the header value is insufficient—the core issue is processing order. Ensure transformations happen before security checks or re-authentication occurs after transformations. [3df7f967773de9b8-vuln]

## Takeaways
- When auditing API gateways or reverse proxies, map the complete filter/middleware chain execution order and identify where security checks occur vs. where request transformation happens; transformations after security checks create bypass opportunities. [3df7f967773de9b8-vuln]
- HTTP method override headers (x-http-method-override, X-HTTP-Method-Override, X-Method-Override) are high-value audit targets in authentication bypass scenarios; check if they're processed before or after authentication/authorization filters. [3df7f967773de9b8-vuln]
- Trust boundary violations occur when route caching is cleared and routes are recalculated after authentication: search for clearRouteCache(), route recalculation, or similar patterns following request modification in proxy codebases. [3df7f967773de9b8-vuln]
- To find variants in other proxy implementations: grep for 'method.*override' header handling, then trace backwards to see if JWT/auth filters run before the override is applied; check Envoy filters, NGINX modules, and other L7 proxies. [3df7f967773de9b8-vuln]
- Business logic bugs in filter chains are most likely at transition points between filters where state assumptions break down; look for filters that modify request properties (method, path, headers) that earlier filters made security decisions based on. [3df7f967773de9b8-vuln]
- When analyzing trust boundaries in API gateways, the critical question is: what request properties are immutable after authentication? If any can be changed by subsequent filters, that's a potential bypass vector. [3df7f967773de9b8-vuln]

## Example: Google Cloud API Gateway ESPv2 (CVE-2023-30845)
**Vulnerable period**: November 2020 to March 2023 (ESPv2 introduction to patch)

**Architecture**: ESPv2 proxy with filter chain: JWT Filter → Service Control Filter → Routing Filter

**Vulnerability**: Service Control Filter's handleHttpMethodOverride processed x-http-method-override header and cleared route cache after JWT Filter had already executed. Route recalculation allowed restricted methods to execute without JWT.

**Affected**: Google Cloud API Gateway, Cloud Run, App Engine, Cloud Functions when using JWT authentication with method-specific rules

**Not affected**: API key authentication, services without method-specific auth rules [3df7f967773de9b8-vuln]

## Detection for Google Cloud specifically
**Forensic search**: Check Cloud Audit Logs for API Gateway requests containing x-http-method-override header between November 2020 and March 2023 where:
- Original HTTP method was not POST/DELETE
- Override value was POST/DELETE
- No JWT token present in request
- Request returned 200/201/204 (success) [3df7f967773de9b8-vuln]

**Log correlation**: Compare three sources:
1. API Gateway access logs: HTTP methods and x-http-method-override headers
2. JWT validation events: Check if JWT validation logged for the request
3. Backend service logs: What method did backend actually receive

Discrepancy between (1)/(3) with missing (2) indicates exploitation. [3df7f967773de9b8-vuln]

## Open questions
- What was the specific mitigation Google deployed—did they reorder filters, add re-authentication, or block method override headers entirely?
- Were any production Google Cloud API Gateway deployments actually exploited using this technique before the fix?
- What other API gateway or reverse proxy implementations might have similar filter-chain ordering vulnerabilities with method override headers?

## Sources
- 3df7f967773de9b8-vuln: https://securingbits.com/bypassing-google-cloud-api-gateway (CVE-2023-30845: Google Cloud API Gateway ESPv2 authentication bypass via x-http-method-override header, filter chain ordering vulnerability)