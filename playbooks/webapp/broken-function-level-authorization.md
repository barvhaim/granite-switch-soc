---
agent: webapp
version: 27
updated: '2026-12-15'
last_confirmed: '2026-12-15'
sources: 9
claims: 110
single_source_claims: 59
uncited_claims: 48
confidence: low
from_proposal: 20261212-081834.json
---

# Broken Function-Level Authorization (BFLA)

Low-privileged users can access admin-only functionality by crafting direct requests to specific endpoints, bypassing front-end authorization checks. Server fails to verify privilege level before executing privileged operations. Includes IDOR patterns where authorization checks project/tenant ID in URL path but not resource UUID ownership. Also covers cross-product chains where one service leaks identifiers that another service resolves to PII without authorization. Extends to multi-tenant platforms where display names and deprecated APIs enable tenant/organization spoofing. Includes microservice chains where downstream services trust tokens validated by upstream services without independent claim verification.

## When this applies

- Applications with role-based access control (admin/user/guest)
- REST APIs with privileged endpoints
- Admin panels and management interfaces
- Multi-tenant SaaS platforms
- Any application where UI hides admin features from low-privilege accounts
- APIs with resource paths like `/projects/{pid}/resources/{uuid}`
- Cross-product ecosystems where identifiers flow between services (Google products, AWS services, Azure)
- Cloud platform organization and tenant management features
- APIs with deprecated methods that may bypass current constraints
- Microservice architectures with multi-hop token flows
- OAuth transaction token implementations across service boundaries
- CMS portlets and administrative interfaces on content platforms
- Government and high-security portals with admin/backoffice interfaces

## Triage signals

- Admin or privileged endpoints visible in JavaScript files, API documentation, or network traces
- Different UI views for different user roles (admin dashboard vs user dashboard)
- HTTP 403 responses that change to 200 when using admin endpoints with user tokens
- API endpoints with names containing `admin`, `manage`, `delete`, `create`, `update`, `configure`, `backoffice`
- API endpoints with paths mixing tenant/project IDs with resource UUIDs
- APIs accepting obfuscated or internal identifiers (Gaia IDs, UUIDs, internal user IDs)
- Endpoints that resolve identifiers to contact information (emails, phone numbers, addresses)
- Organization/tenant display names that can be modified
- Deprecated API methods still accessible alongside current API versions
- UI forced-choice scenarios where users have access to only one organization/tenant
- Microservice endpoints exposed on different ports or paths that accept the same tokens as front services
- OAuth transaction tokens or JWT claims that include business-specific fields like 'purpose', 'requester', 'invoice'
- CMS portlet endpoints (Liferay com_liferay_journal_web_portlet_JournalPortlet) accessible with query parameters
- Admin login pages indexed by search engines (Bing query: "backoffice admin login")

## Investigation path

1. **Enumerate admin endpoints** → Extract privileged endpoint paths from JavaScript bundles, API docs, or network traces *(via browser DevTools, Burp Suite, or source code review)* → Collect URLs like `/api/admin/users`, `/v1/manage/settings` [c6d1d44af6acf67e, cd372df9000bd84b]
2. **Authenticate as low-privileged user** → Obtain valid session token or API key for standard user account *(via application login flow)* → Capture authentication token/cookie [c6d1d44af6acf67e]
3. **Replay requests to admin endpoints** → Send requests to privileged endpoints using low-privilege token *(via Burp Repeater, curl, or Postman)* → If operation succeeds or returns privileged data, authorization check is missing [c6d1d44af6acf67e, cd372df9000bd84b]
4. **Test without authentication** → Repeat same requests without any authentication *(via unauthenticated HTTP client)* → Some endpoints may be completely open [3690d355be126012]
5. **Check response data and behavior** → Compare privileged response to what low-privilege user should see *(via response analysis)* → Verify if sensitive data is disclosed or privileged operations executed [cd372df9000bd84b]
6. **Test project/resource ID mixing** → On APIs with paths like `/projects/{pid}/resources/{uuid}`, use your project ID but victim's resource UUID *(via parameter manipulation)* → If authorization checks the `pid` but not whether the `uuid` actually belongs to that `pid`, classic IDOR results [697eb7ce2807e1bb]
7. **Map identifier leakage across products** → When one product exposes internal IDs (Gaia IDs, UUIDs, tenant IDs), enumerate other products/services that might accept those IDs *(via API documentation, discovery documents, cross-product feature research)* → Look for sharing, notification, collaboration, or people-lookup endpoints [177a2abca017e913-webapp]
8. **Test identifier resolution endpoints** → Submit leaked IDs to endpoints that resolve them to emails, profiles, or contact info *(via API requests with captured IDs)* → If endpoint returns PII without verifying caller has permission to resolve that ID, it's BFLA [177a2abca017e913-webapp]
9. **Test notification bypass for silent exploitation** → If exploit triggers notifications to victims, test length limits on user-controlled fields that appear in notifications *(via excessive input to title/name/message fields)* → Extremely long values may break email rendering and prevent notification delivery [177a2abca017e913-webapp]
10. **Test deprecated API methods** → Enumerate deprecated API versions and methods alongside current APIs *(via API documentation, discovery documents, or version number fuzzing)* → Test if deprecated methods bypass constraints enforced in current versions, especially for fields documented as read-only [5f35bc83218a5741-webapp]
11. **Test organization/tenant display name manipulation** → On cloud platforms with organization or tenant concepts, attempt to modify display names via all available API methods *(via API requests to organization management endpoints)* → Check if display names can be changed to spoof legitimate organizations [5f35bc83218a5741-webapp]
12. **Test UI forced-choice with spoofed tenants** → If display name can be modified, create a spoofed organization/tenant and share it with target users *(via IAM/sharing features)* → Observe if UI forces users with access to only one organization to create resources within it, even if underlying API supports org-less resources [5f35bc83218a5741-webapp]
13. **Test downstream microservice validation** → On multi-service architectures, capture tokens that pass through front services *(via proxy interception)* → Send tokens directly to downstream service endpoints, bypassing the front service entirely [803374f4eae83214-webapp]
14. **Test claim-specific validation per service** → For tokens with multiple claims (purpose, requester, audience, amount), send tokens with individual claims removed to each service *(via token manipulation)* → Document which services refuse and which accept, revealing validation gaps [803374f4eae83214-webapp]
15. **Test parameter vs token consistency** → Change business logic values in request body (amounts, IDs, invoice numbers) while keeping token unchanged *(via request manipulation)* → Services returning 403/request_mismatch validate token-to-body consistency; those accepting may trust token blindly [803374f4eae83214-webapp]
16. **Enumerate CMS portlet endpoints** → On Liferay or similar CMS platforms, test direct access to portlet endpoints with query parameters *(via URL fuzzing and parameter testing)* → Look for endpoints like com_liferay_journal_web_portlet_JournalPortlet that expose admin interfaces [6c0286530b13b804-webapp]
17. **Search for indexed admin interfaces** → Use search engines with queries like "backoffice admin login", "admin portal login" site:target.com *(via Google, Bing, Shodan)* → Identify publicly indexed administrative interfaces that should be internal-only [50f4aacab0e1e96f-webapp]
18. **Test admin panel authentication bypass** → On discovered admin interfaces, test authentication by examining client-side code, manipulating login parameters, and attempting direct access to admin paths *(via authentication testing)* → Check if authentication logic is client-side or can be bypassed [50f4aacab0e1e96f-webapp]

## Related techniques

- IDOR/BOLA (tests object-level authorization, not function-level)
- Missing authentication (no auth required vs. wrong privilege level)
- Mass assignment combined with privilege escalation
- Cross-product privacy leaks
- Identifier enumeration and resolution
- Social engineering via UI spoofing and tenant impersonation
- Microservice authorization boundary bypass

## Detection ideas

**For defenders:**

```heuristic
Alert on HTTP requests to admin-privileged endpoints from accounts with low privilege levels. Compare session privilege level against endpoint required privilege. Flag direct requests to admin paths that bypass normal UI navigation flow.
```

```heuristic
Monitor for authenticated requests where project ID in path matches user's tenant but resource UUID belongs to different project. Alert on authorization passes for project ID but resource UUID belongs to different project.
```

```heuristic
Detect cross-product identifier resolution: alert when identifiers leaked by Product A are submitted to Product B's people/sharing/notification endpoints within short timeframes, especially if resolution returns PII.
```

```heuristic
Monitor for organization/tenant display name changes, especially to names matching other legitimate organizations. Cross-reference new display names against actual domain ownership to detect spoofing.
```

```heuristic
Alert on deprecated API method usage combined with IAM policy changes, especially when deprecated methods modify fields that current APIs mark as read-only.
```

```heuristic
Detect microservice boundary bypasses: alert when tokens reach downstream services without passing through expected front services, based on transaction IDs or correlation logs.
```

```heuristic
Monitor for tokens missing required business-specific claims (purpose, requester) that are accepted by downstream services even though front services would reject them.
```

```heuristic
Alert when request body parameters (amounts, invoice IDs) differ from corresponding token claims but are accepted by services.
```

```heuristic
Flag CMS portlet endpoint access (e.g., com_liferay_journal_web_portlet_JournalPortlet) without prior authentication to main application.
```

```heuristic
Alert when administrative or backoffice login pages are indexed by search engines (robots.txt violations, lack of noindex meta tags on sensitive paths).
```

**For testing:**

1. Map all endpoints during admin session (proxy/spider)
2. Replay each admin endpoint with user-level token
3. Document which endpoints return 200 instead of 403
4. Test mixed project/resource ID patterns
5. Enumerate identifier types across product ecosystem and test resolution endpoints
6. Enumerate deprecated API versions and test constraint bypasses
7. Test display name modification and sharing flows for spoofing potential
8. For microservices: map service topology, capture tokens, test each service independently
9. Enumerate CMS portlets and test direct access with query parameters
10. Use search engines to find indexed admin interfaces

## Pitfalls

- Some endpoints return 200 but with limited data for low-privilege users—this may be intended behavior, not BFLA
- Front-end access control is not a vulnerability; server-side enforcement is required
- Rate limiting or WAF may block automated testing; manual verification needed
- UUID extraction may require additional techniques (filter injection, binary search); pure brute-force is infeasible [697eb7ce2807e1bb]
- Cross-product chains require both services to be in scope; verify program boundaries
- Notification bypass techniques may not work across all email clients; test with target's actual infrastructure [177a2abca017e913-webapp]
- Deprecated API methods may be intentionally left functional for backward compatibility; demonstrate actual security impact beyond documentation mismatch [5f35bc83218a5741-webapp]
- Display name spoofing alone may not be high severity; chain with resource creation or IAM abuse to show impact [5f35bc83218a5741-webapp]
- Microservice testing: direct service access may require network position or exposed ports; verify what's in scope [803374f4eae83214-webapp]
- Service logs, not just HTTP status, reveal which hop validated which claims; request transaction IDs or correlation logs to tie decisions across hops [803374f4eae83214-webapp]
- CMS portlet parameters may require specific formats; examine existing application requests for structure [6c0286530b13b804-webapp]
- Publicly indexed admin panels: test only on systems within bug bounty scope; government systems may require coordinated disclosure [50f4aacab0e1e96f-webapp]

## Takeaways

- On applications with role-based access, enumerate admin endpoints from JavaScript files or network traces, then replay requests with low-privileged tokens to test for missing server-side authorization checks [c6d1d44af6acf67e, cd372df9000bd84b]
- When testing REST API endpoints, enumerate all user/admin information disclosure routes (`/api/users`, `/api/admin/users`, `/v1/users`, etc.) with low-privilege tokens—missing function-level authorization often allows mass user enumeration even when individual profile access is protected [cd372df9000bd84b]
- REST endpoints returning unpaginated lists without explicit authorization checks are high-value targets—if `/api/users` returns data for an authenticated non-admin, check response size and completeness to detect missing access control [cd372df9000bd84b]
- On IoT and home automation products, enumerate all network services and HTTP paths including common reverse proxy paths like `/nodered/`, `/admin/`, `/api/`. Check if authentication is enforced or merely optional [3690d355be126012]
- On APIs with resource paths like `/projects/{pid}/resources/{uuid}`, test if authorization checks the `pid` but not whether the `uuid` actually belongs to that `pid`—classic IDOR pattern in multi-tenant systems [697eb7ce2807e1bb]
- When you find an identifier leak in one product (YouTube Gaia IDs, AWS account IDs, tenant UUIDs), systematically test older/niche related products for endpoints that resolve those IDs to emails or other PII without authorization checks [177a2abca017e913-webapp]
- On protobuf-encoded API params (base64 in YouTube Innertube), always decode with protoc --decode_raw and test replacing IDs/references to see if server validates ownership before returning data [177a2abca017e913-webapp]
- If an exploit has a notification side-effect, test length limits on user-controlled fields (titles, names, messages) that appear in notifications—excessive length may break email rendering and achieve silent exploitation [177a2abca017e913-webapp]
- When an API discovery document or schema references cross-product features (blocklist sync, shared IDs), map where that data flows and test if authorization boundaries are enforced at each hop [177a2abca017e913-webapp]
- For privacy leaks, chain low-severity findings: ID exposure alone may be marked duplicate/low, but chaining with PII resolution qualifies as high-impact abuse methodology [177a2abca017e913-webapp]
- When testing cloud IAM and organization features, always check deprecated API methods—they may bypass constraints that current APIs enforce, especially for fields documented as read-only [5f35bc83218a5741-webapp]
- Test UI behavior when users have limited access (e.g., only one organization): forced-choice scenarios can combine with other bugs to create compelling attacks [5f35bc83218a5741-webapp]
- On multi-tenant platforms, check if display names and branding can be manipulated to spoof legitimate tenants; test sharing with domain: patterns to reach all users of a target organization [5f35bc83218a5741-webapp]
- Look for resource creation flows where the API and UI diverge—if UI forces selection of a tenant/org but API doesn't require it, that's a UX logic bug worth reporting [5f35bc83218a5741-webapp]
- For cloud platform bugs, consider impact on the provider's own internal organization (google.com, amazon.com, etc.) as a high-severity scenario to include in the report [5f35bc83218a5741-webapp]
- When testing microservice APIs, enumerate all service endpoints and test each one directly, not just through the designed front door. A front service's validation does not protect downstream services that accept the same token [803374f4eae83214-webapp]
- On systems using OAuth transaction tokens or similar multi-hop credentials, send tokens with individual claims removed (purpose, requester, audience) to each service endpoint and compare which ones refuse. The absence of a 403 from a downstream service reveals a validation gap [803374f4eae83214-webapp]
- Check service logs, not just HTTP status codes. A 200 from the front service does not prove all hops validated the same claims. Look for transaction IDs or correlation IDs that tie logs across hops to see which service made which decision [803374f4eae83214-webapp]
- Test parameter tampering independently at each hop: change amounts, invoice IDs, or other business logic values in the request body while keeping the token unchanged. Services that return request_mismatch are comparing token claims to request parameters; those that accept may trust the token blindly [803374f4eae83214-webapp]
- Audience and expiry claims are more likely to be validated consistently across services because they're standard OAuth properties. Business-specific claims like 'purpose' or 'requester' may only be checked at the first hop [803374f4eae83214-webapp]
- On bug bounty programs with microservice architectures, probe for internal service endpoints exposed on different ports, paths, or subdomains. Send tokens that passed one service directly to another to test for broken authorization between services [803374f4eae83214-webapp]
- On Liferay CMS targets, enumerate portlet endpoints like com_liferay_journal_web_portlet_JournalPortlet and test direct access without authentication using query parameters [6c0286530b13b804-webapp]
- When finding an exposed CMS interface, navigate to content creation or administrative panels (look for 'New' or similar options) to demonstrate full impact of privilege escalation [6c0286530b13b804-webapp]
- Access to draft, rejected, or unapproved content in CMS systems demonstrates business logic impact even if no content modification is performed [6c0286530b13b804-webapp]
- Search engines (Google, Bing, Shodan) with admin-focused queries like 'backoffice admin login', 'admin portal login', 'visa management system' can reveal internet-exposed administrative interfaces that should be internal-only [50f4aacab0e1e96f-webapp]
- When you find one vulnerable government or enterprise system built on a common platform or framework, search for similar implementations across other organizations—same vendor software often shares the same flaws [50f4aacab0e1e96f-webapp]
- On administrative portals, test authentication bypass by examining client-side code, manipulating login form parameters, and checking for direct access to admin paths without credentials (e.g., /admin/dashboard, /backoffice/home) [50f4aacab0e1e96f-webapp]

## Real-world cases

- ARKETEAM Protectel (CVE-2025-68392): Low-privileged users could access admin functionality by forging direct requests to specific endpoints, bypassing front-end authorization [c6d1d44af6acf67e]
- 4gaBoards (CVE-2026-53959): Any authenticated user could access `/api/users` REST endpoint without authorization, disclosing all users' email, phone, organization, and SSO addresses [cd372df9000bd84b]
- boneIO Black home automation: Management API shipped with authentication disabled by default, exposing full device control to unauthenticated network attackers [3690d355be126012]
- Google Application Integration IDOR (Google VRP): GetIntegrationVersion authorized on project ID in path but not UUID, allowing cross-tenant data access once UUIDs extracted via filter injection. Part of broader Google Cloud RCE chain. [697eb7ce2807e1bb]
- YouTube/Pixel Recorder Gaia ID Leak (Google VRP): YouTube live chat endpoint leaked obfuscated Gaia IDs for any channel; Pixel Recorder WriteShareList endpoint resolved arbitrary Gaia IDs to email addresses without authorization. Notification bypass via 2.5-million-character recording title prevented victim alerting. $10,000 bounty. [177a2abca017e913-webapp]
- GCP Organization Display Name Spoofing (Google VRP): Deprecated organizations.update API method allowed changing organization displayName despite documentation claiming read-only. Combined with UI forced-choice for users with access to only one org, enabled resource hijacking by spoofing legitimate companies. Could trick google.com employees into creating internal resources in attacker-controlled org. $7,500 bounty. [5f35bc83218a5741-webapp]
- OAuth Transaction Token Lab: Researcher lab with issuer, payments, and ledger services demonstrated that ledger accepted tokens missing purpose claim when called directly, bypassing payments service validation. Payments validated purpose but ledger only validated signature, audience, and requester. [803374f4eae83214-webapp]
- NASA globe.gov Liferay CMS: Unauthenticated access to com_liferay_journal_web_portlet_JournalPortlet exposed internal content management, user research reports including drafts/rejected submissions, and content creation panels. P2/High severity on NASA VDP. [6c0286530b13b804-webapp]
- Government Immigration Systems (Nigeria, Ethiopia, Fiji, Sri Lanka, Zambia, Ghana): Broken authentication on admin/backoffice portals discovered via Bing search exposed 830k-2.47M passport applications per country, visa approval/denial functions, border control data, and watchlists. Nigeria system allowed fee control and contained data for celebrities, politicians (Sam Altman, Bill Gates, Angelina Jolie, Prince Harry, Boris Johnson, Narendra Modi) and 1,200 North Koreans in Zambia's system. [50f4aacab0e1e96f-webapp]

## Sources

- [c6d1d44af6acf67e](https://cert.pl/en/posts/2026/10/CVE-2025-68391/)
- [cd372df9000bd84b](https://www.rapid7.com/blog/post/pt-metasploit-wrap-up-langflow-mongodb-and-more)
- [3690d355be126012](https://cert.pl/en/posts/2026/10/CVE-2026-77052/)
- [697eb7ce2807e1bb](https://www.landh.tech/blog/20240304-google-hack-50000/)
- [177a2abca017e913-webapp](https://brutecat.com/articles/leaking-youtube-emails)
- [5f35bc83218a5741-webapp](https://www.ezequiel.tech/2019/01/75k-google-cloud-platform-organization.html)
- [803374f4eae83214-webapp](https://hackernoon.com/a-ledger-that-trusted-the-token-its-neighbor-had-already-checked?source=rss)
- [6c0286530b13b804-webapp](https://bugcrowd.com/crowdstream#disclosures-2026-12-12-c8ded608)
- [50f4aacab0e1e96f-webapp](https://therecord.media/passport-systems-breached-hacked-researcher-eaton-zveare)