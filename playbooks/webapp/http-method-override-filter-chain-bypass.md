---
agent: webapp
version: 1
updated: '2026-12-15'
last_confirmed: '2026-12-15'
sources: 1
claims: 72
single_source_claims: 23
uncited_claims: 49
confidence: low
from_proposal: 20261113-090831.json
---

# HTTP Method Override Filter Chain Bypass

API gateways and reverse proxies that implement authentication via filter chains may be vulnerable to bypass when HTTP method override headers (x-http-method-override, X-HTTP-Method, X-Method-Override) are processed after authentication filters. The vulnerability occurs when: (1) authentication filters validate only configured HTTP methods, (2) a subsequent filter transforms the HTTP method based on override headers, and (3) the request reaches the backend with a different method than what was authenticated. This allows sending an unrestricted method that gets transformed to a restricted method after authentication is skipped.

## When this applies

- API gateways with method-specific authentication rules (JWT required only for POST, PUT, DELETE)
- Reverse proxies using filter/middleware chains (Envoy, Kong, Ambassador, NGINX with modules)
- Cloud platform API gateways (Google Cloud API Gateway/ESPv2, AWS API Gateway, Azure API Management)
- Applications where authentication middleware runs before routing or method transformation
- Custom proxies with pluggable filter architectures

## Triage signals

- API endpoints protected by method-specific authentication (e.g., "JWT required for POST but not GET")
- Documentation mentioning filter chains, middleware ordering, or request transformation
- Support for HTTP method override headers in routing layer
- Error messages indicating filter execution order ("JWT validation failed" before "route not found")
- Open-source proxy components with documented filter architecture (ESPv2, Envoy filters)

## Investigation path

1. **Map API authentication requirements by method** → Document which HTTP methods require authentication on target endpoints *(via API documentation, OpenAPI specs, or empirical testing)* → Example: POST /restricted requires JWT, PUT /restricted not documented [3df7f967773de9b8-webapp]
2. **Test unrestricted methods with override headers** → Send requests using unrestricted HTTP methods with x-http-method-override header set to restricted methods *(via Burp Suite, curl, or custom scripts)* → Example: `PUT /restricted` with `x-http-method-override: POST` without JWT token [3df7f967773de9b8-webapp]
3. **Observe authentication bypass** → Check if backend receives the restricted method without authentication *(via Backend logs, response behavior, or error messages)* → Success indicates filter chain ordering vulnerability [3df7f967773de9b8-webapp]
4. **Test all HTTP method combinations** → Systematically test all unrestricted methods (GET, PUT, PATCH, DELETE, OPTIONS, HEAD) with override headers pointing to restricted methods *(via Automated testing script)* → Document which combinations succeed [3df7f967773de9b8-webapp]
5. **Verify with authenticated request** → Compare bypass behavior to properly authenticated request *(via Same endpoint with valid JWT)** → Ensure unauthorized request achieves same backend access as authorized request
6. **Test alternative override headers** → Try X-HTTP-Method, X-Method-Override, and custom headers *(via Header fuzzing)* → Different proxies may support different header names

## Architecture analysis for vulnerability confirmation

### Source code review (when available)

1. **Identify filter chain configuration** → Locate proxy/gateway filter ordering in source code or config *(via GitHub repositories, vendor documentation)* → Example: ESPv2 uses Envoy filters in sequence: JWT Filter → Service Control Filter → Routing Filter [3df7f967773de9b8-webapp]
2. **Find method override handling** → Search for functions processing method override headers *(via Code search for "http-method-override", "handleHttpMethodOverride", "X-HTTP-Method")* → Locate where HTTP method modification occurs in the filter chain [3df7f967773de9b8-webapp]
3. **Trace route recalculation triggers** → Identify calls to clearRouteCache(), recalculateRoute(), or similar functions *(via Source code analysis)* → These indicate when routing decisions are changed after initial processing [3df7f967773de9b8-webapp]
4. **Verify authentication re-evaluation** → Check if authentication filters are re-invoked after method transformation *(via Filter chain code flow)* → Absence of re-authentication confirms vulnerability [3df7f967773de9b8-webapp]

### Black-box testing indicators

- Different error messages for PUT vs PUT-with-override-to-POST ("Route not found" vs "Access denied" or successful request)
- Response timing differences suggesting different code paths executed
- Backend logs showing transformed method when authentication should have blocked it
- Header reflection in error messages showing both original and transformed method

## Common vulnerable patterns

### Filter chain ordering vulnerability

```
Request: PUT /protected
Header: x-http-method-override: POST

1. JWT Filter executes:
   - Checks if PUT /protected requires authentication
   - Configuration says PUT doesn't require JWT
   - Filter passes request through

2. Service Control Filter executes:
   - Reads x-http-method-override: POST header
   - Changes HTTP method from PUT to POST
   - Calls clearRouteCache() to recalculate routing
   - JWT Filter is NOT re-invoked

3. Backend receives:
   - POST /protected
   - No JWT validation occurred
   - Authentication bypass complete
```

### Vulnerable architectures

- **Envoy-based gateways**: Custom filters between authentication and routing [3df7f967773de9b8-webapp]
- **Middleware chains**: Authentication middleware before routing middleware that supports method override
- **Multi-stage proxies**: Authentication proxy in front of routing proxy, with method override in routing layer

## Proof of impact

- **Authentication bypass**: Show unauthenticated request reaching protected endpoint by comparing with authenticated equivalent
- **Method transformation proof**: Capture backend logs showing transformed HTTP method when authentication should have prevented access
- **Multiple authentication methods affected**: Test whether bypass works against JWT, API key, OAuth, and other configured auth methods [3df7f967773de9b8-webapp]
- **Complete reproduction**: Provide infrastructure-as-code (Terraform) and OpenAPI specs for full reproduction [3df7f967773de9b8-webapp]
- **Scope of impact**: Document all affected endpoints and authentication mechanisms

## Detection ideas

- Alert on requests containing x-http-method-override, X-HTTP-Method, or X-Method-Override headers where the original HTTP method differs from the override value
- Monitor for successful responses (200, 201, 202) from protected endpoints when method override headers are present but authentication tokens are absent
- Log filter chain execution order and flag when method transformation occurs after authentication validation
- Detect authentication bypass attempts: requests with override headers to endpoints requiring auth for the override method but not the original method
- Track ratio of override header usage to total requests; sudden increases may indicate exploitation attempts

## Pitfalls

- Not all method override header support indicates vulnerability; verify the filter chain ordering actually causes bypass
- Some APIs intentionally allow different methods via override for legitimate clients; confirm whether authentication is actually required for the target method
- Testing may trigger rate limits or security alerts; use appropriate throttling and coordinate with program
- The vulnerability requires method-specific authentication rules; if all methods require auth, override alone won't bypass
- Fixes may be applied at multiple layers (gateway config, filter code, backend validation); test thoroughly after patches

## Related techniques

- HTTP verb tampering (changing method without override headers)
- Filter bypass via request smuggling
- Authentication bypass via header injection
- Race conditions in filter chain execution
- JWT algorithm confusion attacks

## Takeaways

- When auditing API gateways or reverse proxies, map the exact filter/middleware execution order and identify any state-modifying filters that run after authentication—look for route recalculation, method transformation, or header manipulation that could bypass earlier security checks [3df7f967773de9b8-webapp]
- Test x-http-method-override, X-HTTP-Method, and X-Method-Override headers on endpoints protected by method-specific authorization (e.g., JWT required only for POST)—send an unprotected method with the header set to a protected method [3df7f967773de9b8-webapp]
- On JWT-protected endpoints configured for specific HTTP methods, enumerate all other HTTP methods (PUT, PATCH, DELETE, OPTIONS) combined with method override headers to check if authentication is bypassed [3df7f967773de9b8-webapp]
- When reviewing authentication middleware source code, trace all code paths that call clearRouteCache(), recalculateRoute(), or similar functions—verify that authentication is re-evaluated after any routing changes [3df7f967773de9b8-webapp]
- For cloud API gateway penetration tests, check vendor documentation and open-source components (like ESPv2 for GCP) to understand the underlying proxy technology and its filter chain architecture [3df7f967773de9b8-webapp]
- In POC development for cloud vendors, demonstrate the full attack chain with infrastructure-as-code (Terraform) and complete reproduction steps including OpenAPI specifications—Google paid $4,133.70 for this level of detail [3df7f967773de9b8-webapp]
- Authentication bypass bugs in filter chains have high severity when they affect multiple authentication methods (Firebase, Auth0, Okta, Google ID tokens, Custom JWT)—enumerate all supported auth methods in the report [3df7f967773de9b8-webapp]

## Real-world cases

- Google Cloud API Gateway / ESPv2 (CVE-2023-30845): JWT Filter validated only configured HTTP methods (e.g., POST), then Service Control Filter processed x-http-method-override header and called clearRouteCache() to transform the method without re-invoking authentication. Sending PUT with `x-http-method-override: POST` header bypassed JWT validation. Affected Firebase, Auth0, Okta, Google ID tokens, Custom JWT, and Service-to-Service authentication. Vulnerability present from ESPv2 launch (Nov 2020) until March 2023. $4,133.70 bounty. [3df7f967773de9b8-webapp]

## Open questions

- Are there other Envoy-based API gateways (Kong, Ambassador, Gloo) with similar filter chain ordering vulnerabilities? [3df7f967773de9b8-webapp]
- What other request transformation operations (header normalization, path rewriting, protocol upgrades) might occur after authentication in common gateway products? [3df7f967773de9b8-webapp]
- Can this technique be combined with request smuggling to bypass both method restrictions and content-length validation simultaneously? [3df7f967773de9b8-webapp]
- How do AWS API Gateway and Azure API Management handle method override headers in their filter chains? [3df7f967773de9b8-webapp]

## Sources

- [3df7f967773de9b8-webapp](https://securingbits.com/bypassing-google-cloud-api-gateway)
