---
agent: webapp
version: 1
updated: '2026-12-15'
last_confirmed: '2026-12-15'
sources: 1
claims: 53
single_source_claims: 22
uncited_claims: 31
confidence: low
from_proposal: 20261130-101134.json
---

# Session Tokens in URL Query Parameters (CWE-598)

Authentication tokens, session IDs, and API keys transmitted as query parameters in GET requests are exposed to server logs, proxy logs, referrer headers, browser history, and shared device access. This violates CWE-598 and enables session hijacking when attackers obtain tokens from these leakage points.

## When this applies

- Web applications with authentication
- Enterprise software (monitoring tools, admin panels, SaaS dashboards)
- APIs using token-based authentication
- Applications with legacy or custom authentication implementations
- Any system where session management was implemented without security review

## Triage signals

- URL parameters named `token`, `auth`, `key`, `session`, `sid`, `api_key`, `access_token`
- GET requests that change authenticated state or return user-specific data
- Authentication flows that redirect with tokens in URL
- Login success followed by redirect with query parameters
- Tokens visible in browser address bar during authenticated sessions

## Investigation path

1. **Intercept authenticated HTTP requests** → Capture all requests during and after authentication *(via HTTP proxy like Burp Suite, OWASP ZAP, or browser developer tools Network tab)* → Look for GET requests with query parameters that appear to be tokens (long random strings, base64-encoded values, UUIDs) [6a6fa2ec47d1202b-webapp]
2. **Identify token parameters in URLs** → Examine query strings for authentication-related parameter names *(via URL inspection in proxy history)* → Common patterns: `?token=...`, `?auth=...`, `?key=...`, `?session_id=...`, `?api_token=...` [6a6fa2ec47d1202b-webapp]
3. **Test session hijacking via token replay** → Copy the full URL with token to an incognito/private browser window without logging in *(via different browser or incognito mode)* → If the token grants access to authenticated content, session hijacking is confirmed [6a6fa2ec47d1202b-webapp]
4. **Alternative session hijacking test** → Extract token from URL and replay it in custom HTTP request with appropriate headers *(via curl, Burp Repeater, or similar HTTP client)* → Verify that token alone is sufficient for authentication without cookies or other context
5. **Test token leakage via Referer header** → While authenticated with token in URL, navigate to external links (help documentation, analytics domains, third-party resources) *(via clicking outbound links from authenticated pages)* → Capture Referer headers sent to third parties to verify they contain the full URL with token [6a6fa2ec47d1202b-webapp]
6. **Check browser history exposure** → After authenticated session, examine browser history *(via browser history UI or sqlite history database inspection)* → Verify tokens are stored in plaintext in history records accessible on shared machines [6a6fa2ec47d1202b-webapp]
7. **Test token lifespan and rotation** → Determine if tokens are single-use, time-limited, or long-lived *(via repeated replay of same token over time)* → Long-lived tokens in URLs are higher severity
8. **Check server logs if available** → If you have access to application logs during testing, verify tokens appear in access logs *(via log inspection)* → This demonstrates realistic attacker scenario (compromised log storage, insider access)

## Common vulnerable patterns

- **Authentication tokens in GET parameters**: Session IDs, auth tokens, or API keys passed as query string values [6a6fa2ec47d1202b-webapp]
- **Post-login redirects with tokens**: Application redirects to authenticated page with token in URL after successful login
- **API keys in GET requests**: REST APIs accepting authentication via query parameters instead of headers
- **Long-lived tokens without rotation**: Tokens that remain valid indefinitely or for extended periods

## Proof of impact

- **Session hijacking demonstration**: Show successful authentication using only the token copied from URL, without original session context [6a6fa2ec47d1202b-webapp]
- **Referer leakage**: Document tokens sent to third-party domains via Referer header when following outbound links [6a6fa2ec47d1202b-webapp]
- **Log exposure scenario**: Explain how tokens appear in server logs, proxy logs, CDN logs accessible to attackers [6a6fa2ec47d1202b-webapp]
- **Browser history on shared machines**: Show tokens persisting in browser history after logout [6a6fa2ec47d1202b-webapp]
- **Token lifespan**: Document how long tokens remain valid, increasing window for exploitation

## Detection ideas

- Monitor for HTTP requests containing token-like patterns in query parameters: `?token=`, `?auth=`, `?key=`, `?session=`
- Alert on successful authenticated responses where the request URL contained long random strings in query parameters
- Grep server logs for access log entries with authentication-related query parameters
- Flag Referer headers sent to third-party domains that contain query parameters matching token patterns
- Detect authenticated sessions established without corresponding cookie-based session

## Pitfalls

- Not all query parameters are sensitive; focus on those that grant authentication or authorization
- Some APIs intentionally use short-lived signed URLs for specific resources (file downloads, CDN access); distinguish from session tokens
- Testing with real user accounts may expose tokens in shared logs; use dedicated test accounts
- Programs may downgrade severity if tokens are time-limited or single-use; document actual lifespan in report
- Some programs consider this "informational" without clear attack scenario; emphasize realistic exposure vectors (log access, Referer leakage, shared machines) [6a6fa2ec47d1202b-webapp]

## Related techniques

- Session fixation
- Cookie theft and replay
- Cross-Site Request Forgery (CSRF)
- Authorization header manipulation

## Takeaways

- On every authenticated web app, intercept requests and check if any sensitive tokens (session IDs, API keys, auth tokens) appear in GET query parameters instead of headers or POST bodies—this is CWE-598 and often pays on enterprise software bounties [6a6fa2ec47d1202b-webapp]
- If you find a token in a URL, verify session hijacking impact by copying the full URL with token to an incognito window or different browser and confirming unauthorized access [6a6fa2ec47d1202b-webapp]
- Check for token leakage vectors beyond just the URL itself: examine server logs if you have access, look at Referer headers when navigating to external links, and test if tokens persist in browser history [6a6fa2ec47d1202b-webapp]
- On enterprise web applications (monitoring tools, admin panels, SaaS dashboards), prioritize testing authentication flows—vendors often miss security fundamentals like token placement [6a6fa2ec47d1202b-webapp]
- When reporting token-in-URL issues, demonstrate the realistic attack scenario (log access, referrer leakage to third-party analytics, or shared machine browser history) to justify severity; programs may downgrade it to info without clear impact [6a6fa2ec47d1202b-webapp]
- Test Referer leakage by following outbound links from authenticated pages—if the authenticated app links to external resources (analytics, CDN, help docs), the token in the URL leaks via Referer to those third parties [6a6fa2ec47d1202b-webapp]
- Grep for query parameter patterns like `?token=`, `?auth=`, `?key=` in both source code and captured traffic as a quick passive detection method during reconnaissance

## Real-world cases

- Axence nVision CVE-2026-87850: All versions before 18 sent authentication tokens as query parameters in GET requests. Tokens were exposed in server logs, referrer headers, and browser history. Session hijacking was possible by replaying URLs containing valid tokens. Fixed in version 18. [6a6fa2ec47d1202b-webapp]

## Open questions

- What was the exact token parameter name and endpoint pattern in nVision (e.g., `/api/endpoint?token=...`)? [6a6fa2ec47d1202b-webapp]
- Were tokens single-use, time-limited, or long-lived, and did rotation exist? [6a6fa2ec47d1202b-webapp]
- What exposure vectors were most realistic in nVision deployments: server logs, CDN logs, referrer leakage to third-party analytics, or browser history on shared machines? [6a6fa2ec47d1202b-webapp]
- Did the vendor provide detection guidance for organizations to identify if tokens were compromised from logs before the patch? [6a6fa2ec47d1202b-webapp]

## Sources

- [6a6fa2ec47d1202b-webapp](https://cert.pl/en/posts/2026/11/CVE-2026-87850/)