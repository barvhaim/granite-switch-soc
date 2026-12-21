---
agent: vuln
version: 3
updated: '2026-12-15'
last_confirmed: '2026-12-15'
sources: 3
claims: 45
single_source_claims: 14
uncited_claims: 30
confidence: low
from_proposal: 20261205-165950.json
---

# Client-side authentication bypass and frontend-only security controls

## When it applies
- Auditing enterprise desktop applications, VPN clients, or thick clients that connect to backend servers.
- Investigating authentication mechanisms in legacy software or applications migrated from standalone to client-server architecture.
- Hunting trust-boundary vulnerabilities where the client makes security decisions.
- A web app's feature flag (e.g. `enabled=false`) hides a feature in the UI, but the backend route may still serve it. [6db06c76b9648027]

## Root cause pattern
Authentication verification happens client-side: the client validates credentials locally and then asserts to the server that the user is authenticated. The server trusts this assertion without independently verifying credentials. An attacker with access to any application instance can bypass the client check and authenticate as an arbitrary user. [afd254a75e449763]

This is distinct from:
- **Missing authentication**: no check at all (server accepts unauthenticated requests).
- **Broken authentication**: server checks credentials but the check is flawed (SQL injection in login, weak password reset).

Client-side authentication bypass means the server check exists but is delegated to the client.

The same anti-pattern applies to feature controls. In Chainlit 2.10.0 and 2.12.0 (CVE-2026-110699), setting `spontaneous_file_upload` to `enabled=false` only hid the UI. The backend upload endpoints still accepted files from any valid session and issued retrieval URLs that needed no authentication. [6db06c76b9648027]

## Investigation path
1. **Trace the authentication flow** from UI to server:
   - Identify where credentials are entered (login form, config file, command-line args).
   - Follow the code path: is there a local validation step before the server call?
   - Check the server request: does it send a password/token, or an assertion like `authenticated=true`, `user_id=X`, session cookie set client-side? [afd254a75e449763]
2. **Identify where the authentication decision is made**:
   - Client-side indicators: JavaScript validation, local config check, client binary checking password against stored hash before allowing server connection.
   - Server-side indicators: server validates credentials against database, LDAP, SSO, or cryptographic signature.
   - If the decision is client-side, test bypassing it. [afd254a75e449763]
3. **Test client-side bypass techniques**:
   - **Modify client state**: Change cookies, localStorage, session files, or config files to assert authentication without providing valid credentials.
   - **Intercept and modify requests**: Capture the authentication request (via proxy like Burp, mitmproxy) and change `user=attacker` to `user=victim` or add `authenticated=true` parameter.
   - **Binary patching**: If it's a compiled client, patch the authentication check to always return true.
   - **Replay attacks**: Capture a legitimate user's authenticated session and replay it for a different user. [afd254a75e449763]
4. **Confirm server trust**: If the server accepts the modified request without re-validating credentials, the vulnerability is confirmed. Check what privileges the impersonated user gains. [afd254a75e449763]
5. **Map the attack surface**: What access is required to exploit this?
   - Local access to the application instance (installed software).
   - Network access to intercept/modify requests (MITM position).
   - Access to any connected client (e.g., multi-user system where attacker has access to one legitimate account). [afd254a75e449763]

### Frontend-only feature toggles (Chainlit pattern)
6. **Map the endpoints first.** With the feature turned on, capture all backend requests through a proxy to build the endpoint map. Then turn the feature off and replay those requests directly with a valid session ID. [6db06c76b9648027]
7. **Grep for the flag.** Find feature flags (`enabled`, `disabled`, `allow_upload`) referenced only in frontend code. For each one, check whether the backend route, decorator or middleware reads the same flag. [6db06c76b9648027]
8. **Prove impact end to end.**
   - Upload an arbitrary file type.
   - Generate the retrieval URL.
   - Fetch it from an unauthenticated client to confirm it is public.
   - Upload a fake login page to show phishing from the trusted domain.
   - Record Content-Type and Content-Disposition. HTML forced to download or served as text/plain weakens the phishing claim. [6db06c76b9648027]

## Variant hypotheses
- Legacy enterprise software often has client-side authentication if it was originally standalone (credentials checked locally) and later extended with server components without refactoring authentication. [afd254a75e449763]
- When one client-side auth bypass is found in a product, check related applications from the same vendor or codebase; trust-boundary bugs often cluster. [afd254a75e449763, 86776afe0b0cd739]
- Mobile apps (especially hybrid or web-view based) that validate credentials in JavaScript before calling backend APIs.
- IoT devices or embedded systems where local UI or CLI validates credentials before sending commands to a networked controller.
- Any setup where uploads require a session but downloads are public. That combination is a phishing and content-hosting primitive even without RCE. Check other LLM chat frameworks with toggleable upload features. [6db06c76b9648027]

## Detection ideas
- Monitor authentication flows for requests that don't contain credential material (passwords, tokens, signatures) but assert authenticated identity (user_id, role, session_id set client-side).
- Flag authentication requests where the user identifier changes between the initial login and subsequent API calls without a server-side re-authentication step.
- Log all privileged actions with the authentication method used; alert on 'inherited' or 'delegated' authentication without a fresh credential check.
- Alert on requests to upload endpoints when the feature is configured as disabled, especially HTML uploads. [6db06c76b9648027]

## Pitfalls
- Client-side authentication is sometimes confused with missing authentication. The key difference: does the server have authentication logic at all? If yes but it trusts client assertions, it's client-side auth bypass. If no, it's missing auth.
- Access requirements matter for impact scoring. If exploitation requires local admin access, it's less severe than if any user with network access can exploit it. [afd254a75e449763]
- Don't assume patching is easy. Fixing client-side authentication requires refactoring the entire authentication flow to move validation server-side, which is a breaking change.
- Chainlit's affected versions are given as 2.10.0 and 2.12.0. Check whether the versions in between and later are also affected. [6db06c76b9648027]

## Sources
- afd254a75e449763: https://cert.pl/en/posts/2026/10/CVE-2026-110972/
- 6db06c76b9648027: https://cert.pl/en/posts/2026/11/CVE-2026-110699/
