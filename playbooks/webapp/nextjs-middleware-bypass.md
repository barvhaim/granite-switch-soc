---
agent: webapp
version: 1
updated: '2026-12-15'
last_confirmed: '2026-12-15'
sources: 1
claims: 45
single_source_claims: 16
uncited_claims: 29
confidence: low
from_proposal: 20261214-081417.json
---

# Next.js Middleware Authorization Bypass (CVE-2025-29927)

Next.js applications with middleware-based authentication can be bypassed by injecting the `x-middleware-subrequest` header with repeated pattern values. This header is improperly handled by Next.js middleware, causing the authorization checks to be skipped and granting unauthenticated access to protected routes including admin panels and backend functionality.

## When this applies

- Applications built with Next.js (vulnerable versions)
- Protected routes using Next.js middleware for authentication/authorization
- Admin panels, backend dashboards, or API routes behind middleware guards
- Applications with authentication redirects (302 to /auth/signin, /login, etc.)

## Triage signals

- Build artifacts indicating Next.js: `_next/`, `_app.js`, `page.js` bundles
- Protected routes returning 302 redirects to authentication endpoints
- Directory paths like `/backend`, `/admin`, `/dashboard` requiring authentication
- Authentication middleware redirects rather than 401/403 responses

## Investigation path

1. **Identify Next.js application** → Check page source, HTTP headers, or JavaScript bundles for Next.js markers *(via browser DevTools or curl)* → Look for `_next/static/` paths, Next.js build IDs, or framework signatures [402d2a2eb9e2f196-webapp]
2. **Enumerate protected directories** → Fuzz for common admin/backend paths *(via ffuf, dirsearch, or raft-medium-directories wordlist)* → Target paths like `/backend`, `/admin`, `/dashboard`, `/api/admin` that return 302 redirects to authentication [402d2a2eb9e2f196-webapp]
3. **Test middleware bypass with header injection** → Send request to protected route with custom header *(via Burp Suite, curl, or HTTP client)* → Add header: `x-middleware-subrequest: middleware:middleware:middleware:middleware:middleware` [402d2a2eb9e2f196-webapp]
4. **Verify bypass success** → Compare response with and without header *(via HTTP response analysis)* → If response changes from 302/401/403 to 200 OK with protected content, middleware bypass is confirmed [402d2a2eb9e2f196-webapp]
5. **Test various header patterns** → Try different repetition counts and separators *(via parameter manipulation)* → Test variations: `middleware:middleware`, `middleware:middleware:middleware:middleware:middleware`, or other patterns documented for CVE-2025-29927
6. **Enumerate accessible functionality** → Map all endpoints accessible via bypass *(via manual navigation or automated spidering with header injection)* → Document admin functions, API endpoints, data access, and privilege escalation opportunities

## Common vulnerable patterns

- **Middleware-only authentication**: Applications relying solely on Next.js middleware for access control without additional server-side validation [402d2a2eb9e2f196-webapp]
- **Header trust**: Middleware trusting or improperly validating `x-middleware-subrequest` header values
- **Pattern matching failure**: Middleware failing to properly parse or validate repeated colon-separated values in header

## Proof of impact

- **Authentication bypass**: Show access to protected admin panel or backend without credentials
- **Privileged functionality access**: Demonstrate ability to perform administrative actions (user management, configuration changes, data access)
- **Data exposure**: Show access to sensitive data that should require authentication
- **API access**: Prove API endpoints normally requiring authentication are accessible with header injection

## Detection ideas

**For defenders:**

- Monitor for HTTP requests containing `x-middleware-subrequest` header with repeated pattern values
- Alert on successful 200 responses to protected routes when request includes unusual middleware-related headers
- Flag requests to admin/backend paths that bypass normal authentication flow
- Log all requests with non-standard headers to protected resources

**For testing:**

```bash
# Test protected endpoint with bypass header
curl -H "x-middleware-subrequest: middleware:middleware:middleware:middleware:middleware" https://target.com/backend

# Compare baseline (should redirect or deny)
curl https://target.com/backend
```

## Pitfalls

- Not all Next.js versions are vulnerable; verify version if possible before extensive testing
- Some applications may have additional authorization layers beyond middleware that this bypass doesn't defeat
- Rate limiting or WAF may detect repeated requests with unusual headers; use throttling
- Testing on production systems may trigger security alerts; coordinate with program guidelines
- Different Next.js configurations may require different header patterns; test variations if initial attempts fail

## Related techniques

- HTTP header injection for authentication bypass
- Middleware validation bypasses in other frameworks
- Path normalization bypasses
- Host header authentication bypass (see host-header-authentication-bypass.md playbook)

## Takeaways

- On Next.js applications, after finding protected /backend or /admin routes that redirect to login, test for CVE-2025-29927 by adding header 'x-middleware-subrequest: middleware:middleware:middleware:middleware:middleware' to bypass middleware authorization [402d2a2eb9e2f196-webapp]
- When fuzzing for directories, pay special attention to paths that return 302 redirects to authentication endpoints - these indicate protected admin areas worth testing for authentication bypasses [402d2a2eb9e2f196-webapp]
- During initial recon, identify the web framework (Next.js, React, etc.) because known CVE patterns can directly apply; maintain a checklist of framework-specific vulnerabilities to test [402d2a2eb9e2f196-webapp]
- Use rate-limited fuzzing (2 threads, 5 req/s as example) on government or sensitive targets to avoid triggering WAF or rate-limiting defenses while still discovering hidden endpoints [402d2a2eb9e2f196-webapp]
- After identifying a framework, search for recent CVEs affecting that framework's authentication/authorization middleware before attempting complex bypass chains [402d2a2eb9e2f196-webapp]
- Directory fuzzing with raft-medium-directories wordlist to discover hidden /backend directory is an effective first step before testing specific CVE patterns [402d2a2eb9e2f196-webapp]

## Real-world cases

- KOMDIGI Subdomain (CVE-2025-29927): Directory fuzzing discovered hidden /backend endpoint returning 302 to /auth/signin. Injection of x-middleware-subrequest header with repeated 'middleware' values bypassed Next.js middleware authorization, granting unauthenticated access to administrative control panel. [402d2a2eb9e2f196-webapp]

## Open questions

- What specific Next.js version range is vulnerable to CVE-2025-29927? [402d2a2eb9e2f196-webapp]
- Are there other header patterns beyond the documented 'middleware:middleware:...' repetition that trigger the bypass? [402d2a2eb9e2f196-webapp]
- What is the root cause in Next.js middleware code that allows this header to skip authorization checks? [402d2a2eb9e2f196-webapp]
- Do Next.js API routes exhibit the same vulnerability, or only page routes with middleware? [402d2a2eb9e2f196-webapp]

## Sources

- [402d2a2eb9e2f196-webapp](https://infosecwriteups.com/cve-2025-29927-authentication-bypass-on-komdigi-subdomain-3a640a3fedfc?source=rss----7b722bfd1b8d---4)
