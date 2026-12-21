---
agent: webapp
version: 3
updated: '2026-12-15'
last_confirmed: '2026-12-15'
sources: 2
claims: 74
single_source_claims: 45
uncited_claims: 29
confidence: medium
from_proposal: 20261214-081417.json
---

# Host Header Manipulation to Bypass Proxy Authentication

Authentication proxies that protect internal applications may route requests based on the Host header without validating that the header matches the actual destination. By sending HTTPS requests directly to backend infrastructure (App Engine, cloud functions, internal IPs) with a Host header set to an internal domain, attackers can bypass proxy authentication layers that would normally require corporate credentials. This works when the proxy validates the destination but the backend routes based on the untrusted Host header.

Host header manipulation also applies to OAuth flows where X-Forwarded-Host or similar headers are trusted to construct redirect_uri parameters, enabling authorization code interception.

## When this applies

- Internal applications protected by authentication proxies (ÜberProxy, MOMA, corporate SSO gateways)
- Cloud platform backends (App Engine, Lambda, Cloud Functions, Azure App Service)
- Applications where proxy authentication is separate from application-level authorization
- Infrastructure where backend routing relies on Host header rather than actual connection destination
- OAuth/OIDC flows constructing redirect_uri from forwarding headers
- Applications behind reverse proxies (CDNs, load balancers) trusting forwarding headers

## Triage signals

- Internal domains (*.internal, *.corp, *.googleplex.com) that redirect to authentication pages
- Public cloud infrastructure domains (*.appspot.com, *.azurewebsites.net, *.cloudfunctions.net) for the same organization
- Authentication proxies mentioned in error messages or documentation (ÜberProxy, MOMA, reverse proxy names)
- Long response times or different error messages when testing Host header manipulation vs normal access
- Applications where authentication is described as "network-level" or "proxy-based" rather than application-integrated
- OAuth initiation endpoints (patterns like /auth/<provider>, /user/auth/<provider>)
- Applications behind CDNs or load balancers using X-Forwarded-Host, X-Forwarded-Server headers

## Investigation path

### Test Host header bypass for internal access

1. **Identify internal domain requiring authentication** → Attempt to access internal application domain *(via Browser or curl)* → Note redirect to authentication page or 401/403 error [dc745c0edc3e1605-webapp]
2. **Enumerate public cloud infrastructure for same organization** → Search for organization's presence on cloud platforms *(via DNS enumeration, certificate transparency, public documentation)* → Identify domains like *.appspot.com, *.cloudfunctions.net associated with the organization [dc745c0edc3e1605-webapp]
3. **Test Host header manipulation to internal domain** → Send HTTPS request to public cloud domain with Host header set to internal domain *(via curl, Burp Suite, or direct HTTPS request)* → Example: `curl -k https://www.appspot.com:443 -H "Host: internal.googleplex.com"` [dc745c0edc3e1605-webapp]
4. **Observe response behavior** → Compare responses: 404/403, authentication challenges, or successful content retrieval *(via HTTP response analysis)* → Most attempts fail; look for cases where backend routes successfully based on Host header without proxy authentication [dc745c0edc3e1605-webapp]
5. **Confirm unauthorized access** → If response returns application content, verify it contains internal/confidential markers *(via response content inspection)* → Look for "Internal Only", "Confidential", employee-only content, or restricted data [dc745c0edc3e1605-webapp]
6. **Enumerate adjacent internal domains** → Test other internal domain patterns through same technique *(via systematic Host header fuzzing)* → Try variations: *.internal, *.corp, specific application subdomains [dc745c0edc3e1605-webapp]

### Test X-Forwarded-Host injection in OAuth flows

1. **Map OAuth authentication flow** → Identify OAuth initiation endpoint (commonly /auth/<provider>, /user/auth/<provider>) *(via traffic inspection or application navigation)* → Capture legitimate OAuth authorization request including redirect_uri parameter [3b897c8f07a1e8e4-webapp]
2. **Establish baseline redirect_uri** → Send OAuth initiation request without modifications *(via HTTP proxy/interceptor)* → Document expected redirect_uri value (e.g., https://target.com/user/auth/azure_activedirectory_v2/callback) [3b897c8f07a1e8e4-webapp]
3. **Test X-Forwarded-Host injection** → Replay OAuth initiation request with X-Forwarded-Host header set to attacker domain *(via Burp Suite or curl)* → Example: `X-Forwarded-Host: evil.example` [3b897c8f07a1e8e4-webapp]
4. **Compare redirect_uri values** → Check if redirect_uri in OAuth authorization URL changed to attacker-controlled hostname *(via HTTP response inspection)* → Success if redirect_uri becomes https://evil.example/user/auth/<provider>/callback [3b897c8f07a1e8e4-webapp]
5. **Test related forwarding headers** → Try variations: X-Forwarded-Server, X-Original-Host, X-Host *(via header manipulation)* → Some applications trust different forwarding headers
6. **Assess exploitability** → Check if OAuth provider's redirect_uri whitelist would block the manipulation *(via OAuth provider configuration research)* → Note that parameter manipulation alone may not equal full exploit if provider validates redirect_uri [3b897c8f07a1e8e4-webapp]

## Common vulnerable patterns

- **Proxy validation mismatch**: Proxy checks destination server but backend routes on Host header, creating gap where direct backend access with spoofed Host bypasses authentication [dc745c0edc3e1605-webapp]
- **Shared infrastructure**: Multiple applications (internal and public) hosted on same backend infrastructure without proper Host validation [dc745c0edc3e1605-webapp]
- **Host-based routing**: Backend uses Host header for application routing without verifying requester passed through authentication proxy [dc745c0edc3e1605-webapp]
- **Forwarding header trust**: OAuth or security-sensitive URL construction trusts X-Forwarded-Host/X-Forwarded-Server without validation [3b897c8f07a1e8e4-webapp]
- **Missing origin validation**: Application behind reverse proxy trusts forwarding headers as if they came from the proxy rather than client

## Proof of impact

- **Authentication bypass**: Show access to internal application without corporate credentials or proxy authentication
- **Confidential data access**: Demonstrate retrieval of content marked "Internal Only", "Confidential", or "Employee Only"
- **Scope of access**: Document which pages/functionality are accessible; navigation may be limited but initial access proves bypass
- **Multiple vulnerable applications**: Enumerate how many internal applications are accessible via same technique [dc745c0edc3e1605-webapp]
- **OAuth authorization code interception potential**: Show redirect_uri manipulation; note if OAuth provider's whitelist blocks full exploitation [3b897c8f07a1e8e4-webapp]

## Detection ideas

- Monitor for requests to internal application backends (e.g., App Engine, cloud functions) where the Host header contains internal-only domains (*.googleplex.com, *.internal, etc.) but the connection originates from public IP addresses or unauthenticated sessions [dc745c0edc3e1605-webapp]
- Alert when Host header domain does not match the destination domain in the TLS SNI or connection target [dc745c0edc3e1605-webapp]
- Flag successful HTTP 200/302 responses from internal applications when the request lacks required authentication tokens or cookies, particularly when the Host header differs from the actual server hostname being connected to [dc745c0edc3e1605-webapp]
- Log mismatches between expected authentication proxy path and direct backend access patterns
- Monitor OAuth redirect_uri parameters where the hostname differs from the application's legitimate domains, especially when correlated with presence of X-Forwarded-Host, X-Forwarded-Server, or similar forwarding headers in the initiating request [3b897c8f07a1e8e4-webapp]
- Alert on OAuth initiation requests containing forwarding headers with values not matching known proxy infrastructure

## Pitfalls

- Most Host header manipulation attempts will return 404 or authentication challenges—systematic testing required to find vulnerable applications
- Some applications may return content but still enforce authorization at deeper layers; verify access to actual restricted functionality, not just landing pages
- Testing may require trying multiple backend infrastructure types (App Engine, Lambda, internal IPs) for same organization
- Response time differences can indicate network-level blocking vs application-level rejection; long timeouts (30+ seconds) suggest network blocks
- PoC should use clean command-line examples (curl with --resolve) rather than just Burp screenshots for report quality [dc745c0edc3e1605-webapp]
- For OAuth redirect_uri manipulation, parameter change alone may not be exploitable if OAuth provider validates redirect_uri against a whitelist [3b897c8f07a1e8e4-webapp]
- Authorization code interception requires controlling the callback domain and capturing the code parameter; proof may require demonstrating this full chain [3b897c8f07a1e8e4-webapp]

## Related techniques

- Host header injection for cache poisoning
- Host header validation bypass for SSRF
- SNI routing manipulation
- Proxy bypass via X-Forwarded-Host header manipulation
- OAuth redirect_uri manipulation via other methods

## Takeaways

- On cloud platform backends (App Engine, Lambda, Cloud Functions), always test Host header manipulation to target internal domains, especially when the service uses a proxy for authentication. Send requests to public endpoints (*.appspot.com, *.azurewebsites.net, etc.) with Host headers set to suspected internal domains [dc745c0edc3e1605-webapp]
- When testing Host header bypasses, look for authentication proxies that might be circumvented by connecting directly to the backend infrastructure. The pattern is: public request → backend infrastructure → Host header routing → bypasses proxy authentication layer [dc745c0edc3e1605-webapp]
- Enumerate internal domain patterns (*.googleplex.com, *.internal, *.corp) and test them systematically through public-facing cloud infrastructure. Most attempts will fail with 404 or authentication checks, but finding one success is high-value [dc745c0edc3e1605-webapp]
- When you find 'Google Confidential' or similar markings, stop testing immediately and report—the initial access demonstration is sufficient PoC. Programs value responsible disclosure over thorough impact demonstration on sensitive internal resources [dc745c0edc3e1605-webapp]
- Alternative PoC methods matter for report quality: 'curl -k https://internal.domain --resolve internal.domain:443:IP' is cleaner than Burp screenshots for demonstrating Host header issues [dc745c0edc3e1605-webapp]
- Large bounties for seemingly simple bugs often indicate the program found variants or broader impact during their investigation. The reported bug class (Host header bypass) enabled discovering additional vulnerable applications [dc745c0edc3e1605-webapp]
- Check footer text and page metadata for sensitivity indicators (Confidential, Internal Only, etc.) as they signal when you've crossed a significant security boundary worth immediate reporting [dc745c0edc3e1605-webapp]
- On OAuth/OIDC initiation endpoints, inject X-Forwarded-Host, X-Forwarded-Server, and X-Original-Host headers with a unique hostname and check if the redirect_uri in the authorization URL reflects your value [3b897c8f07a1e8e4-webapp]
- Establish a clean baseline first by capturing the legitimate OAuth flow, then replay with only the forwarding header changed while keeping session/CSRF tokens identical to prove causation [3b897c8f07a1e8e4-webapp]
- The OAuth initiation endpoint pattern is often /auth/<provider> or /user/auth/<provider> - test POST and GET methods on these paths [3b897c8f07a1e8e4-webapp]
- For proof of impact on OAuth bugs, programs may require demonstrating authorization code interception (by controlling the callback domain and capturing the code parameter), not just parameter manipulation [3b897c8f07a1e8e4-webapp]

## Real-world cases

- Google YAQS internal application (2019): Researcher bypassed ÜberProxy authentication by sending HTTPS requests to www.appspot.com:443 with Host: yaqs.googleplex.com, accessing Google Confidential internal documentation without Googler credentials. Google discovered additional variants allowing access to sensitive data. $10,000 bounty. [dc745c0edc3e1605-webapp]
- Azure AD OAuth integration: During authorized penetration test, researcher modified X-Forwarded-Host header on POST /user/auth/azure_activedirectory_v2 endpoint. The redirect_uri parameter in OAuth authorization request changed from https://target.com/user/auth/azure_activedirectory_v2/callback to https://evil.example/user/auth/azure_activedirectory_v2/callback, demonstrating insecure trust of client-supplied forwarding header. [3b897c8f07a1e8e4-webapp]

## Open questions

- What specific variants did Google discover that allowed access to sensitive data beyond the homepage? [dc745c0edc3e1605-webapp]
- Were other internal Google applications (*.googleplex.com) vulnerable to the same Host header bypass technique? [dc745c0edc3e1605-webapp]
- What was the root cause—did App Engine routing trust the Host header without validating it against allowed domains for the application? [dc745c0edc3e1605-webapp]
- Did the fix involve App Engine infrastructure changes or application-level authentication improvements? [dc745c0edc3e1605-webapp]
- How common is this pattern in other organizations using similar proxy-based authentication for internal apps? [dc745c0edc3e1605-webapp]
- Was the authorization code actually interceptable at the attacker domain in the Azure AD case, or did Azure AD's redirect URI whitelist prevent completion? [3b897c8f07a1e8e4-webapp]
- What other OAuth/SAML implementations trust forwarding headers in similar ways? [3b897c8f07a1e8e4-webapp]
- What related headers (X-Forwarded-Server, Host header override) also influence OAuth redirect_uri construction? [3b897c8f07a1e8e4-webapp]

## Sources

- [dc745c0edc3e1605-webapp](https://www.ezequiel.tech/p/10k-host-header.html)
- [3b897c8f07a1e8e4-webapp](https://infosecwriteups.com/oauth-redirect-uri-manipulation-via-x-forwarded-host-injection-8900a5cc1522?source=rss----7b722bfd1b8d---4)
