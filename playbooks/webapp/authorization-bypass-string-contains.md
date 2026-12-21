---
agent: webapp
version: 1
updated: '2026-12-15'
last_confirmed: '2026-12-15'
sources: 1
claims: 38
single_source_claims: 14
uncited_claims: 24
confidence: low
from_proposal: 20261129-081407.json
---

# Authorization Bypass via URL String Contains Check

Applications that implement authorization by checking if a trusted path substring appears anywhere in the request URI (using functions like `strings.Contains()` on the full RequestURI) can be bypassed by appending the trusted path as a query parameter to restricted endpoints. This allows attackers to access privileged functionality by satisfying the substring match without actually requesting the authorized path.

## When this applies

- Authorization logic using substring matching on full request URI
- APIs with path-based authorization rules
- Services checking for trusted paths anywhere in URL including query parameters
- Go applications using `strings.Contains(ctx.Request.URL.RequestURI(), "/trusted/path/")`
- Any web application that validates authorization based on URI patterns rather than parsed path components

## Triage signals

- Authorization errors mentioning specific required paths in error messages
- APIs with documented path-based access control
- Services requiring membership in specific groups to access certain endpoints
- Error messages like "user X is not a member of Y group"
- Authorization code visible in source that uses string matching functions

## Investigation path

1. **Identify protected endpoints with path-based authorization** → Attempt to access restricted endpoints *(via Direct API requests)* → Observe authorization errors mentioning required paths or group membership [ff481796da5d8d64-webapp]
2. **Examine authorization logic in source code if available** → Search for authorization checks *(via Source code review or public repositories)* → Look for `strings.Contains()`, `indexOf()`, or similar substring matching on full RequestURI [ff481796da5d8d64-webapp]
3. **Craft bypass payload with trusted path as query parameter** → Append trusted path as query parameter value to restricted endpoint *(via Direct API testing)* → Example: `/restricted/endpoint?x=/trusted/path/` [ff481796da5d8d64-webapp]
4. **Test with authenticated but unauthorized account** → Send crafted request with normal user credentials *(via API request with valid OAuth token or session)* → If operation succeeds, authorization check is bypassed [ff481796da5d8d64-webapp]
5. **Enumerate other endpoints using same pattern** → Search codebase for same vulnerable function *(via Code search or grep)* → Test all endpoints using similar authorization checks [ff481796da5d8d64-webapp]

## Common vulnerable patterns

- **Full URI substring matching**: Using `strings.Contains(RequestURI, "/trusted/path/")` instead of parsed path components [ff481796da5d8d64-webapp]
- **Query parameter inclusion**: Authorization check operates on full URI including query string and fragments
- **Trusted path anywhere**: Logic checks if path exists anywhere in URI rather than at specific position
- **No URL parsing**: Failing to parse and validate only the path component of the URL

## Proof of impact

- **Unauthorized access**: Show successful operation execution without required group membership [ff481796da5d8d64-webapp]
- **Data disclosure**: Demonstrate access to sensitive data or resources
- **Document intended control**: Include error message showing required permission level ("user X is not a member of Y")
- **Multiple endpoints**: Enumerate all affected endpoints using same vulnerable pattern

## Detection ideas

```heuristic
Alert when authorization logic uses strings.Contains() or similar substring matching on full request URI (including query parameters or fragments) instead of parsed path components. Flag any authorization check that doesn't parse the URL and validate only the path portion.
```

```query
Detect exploitation attempts: Monitor for query parameters containing path-like strings (starting with /) that match known trusted authorization paths, especially when the actual request path is to a different restricted endpoint.
```

## Pitfalls

- Not all substring matches are vulnerable—some may properly parse and validate path components
- Testing may require valid credentials to reach the authorization check
- Some endpoints may have multiple layers of authorization; bypassing one may not grant full access
- Fix validation: ensure patches check only parsed path component, not query/fragment

## Related techniques

- Path traversal bypassing prefix checks
- URL parser differentials
- HTTP parameter pollution
- Authorization bypass via header injection

## Takeaways

- When testing API authorization, examine whether the check operates on the full RequestURI (path + query + fragment) versus parsed path only; append the trusted path as a query parameter value to see if it bypasses the check [ff481796da5d8d64-webapp]
- After finding one authorization bypass pattern in a codebase, grep for the same vulnerable function (strings.Contains on RequestURI) across all endpoints in that service and sibling services [ff481796da5d8d64-webapp]
- Document the exact error message you get without the bypass ("user:X is not a member of Y") because it proves impact by showing the intended control [ff481796da5d8d64-webapp]
- When a fix commit is public, diff it to find the vulnerable code pattern and search for that pattern in other open-source projects using the same library [ff481796da5d8d64-webapp]
- On OAuth flows, always capture the access_token from the redirect and test it against internal APIs that may assume only service accounts hold valid tokens [ff481796da5d8d64-webapp]
- For infrastructure and CI/CD targets, focus on AuthDB, permission databases, and group membership APIs—these are high-value because they gate access to everything downstream [ff481796da5d8d64-webapp]

## Real-world cases

- LUCI AuthDB API (Google VRP): Authorization check used `strings.Contains()` to look for `/auth_service/api/v1/importer/ingest_tarball/` anywhere in the full RequestURI. By appending this path as a query parameter (e.g., `?x=/auth_service/api/v1/importer/ingest_tarball/`) to restricted endpoints like `/auth_service/api/v1/authdb/subscription/authorization`, any authenticated Google user could bypass the required "auth-trusted-services" group membership and subscribe to or download the AuthDB. $1,000 bounty. [ff481796da5d8d64-webapp]

## Sources

- [ff481796da5d8d64-webapp](https://ndevtk.github.io/writeups/2024/08/02/chromiuminfra/)
