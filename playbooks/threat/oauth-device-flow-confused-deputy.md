---
agent: threat
version: 1
updated: '2026-12-15'
last_confirmed: '2026-12-15'
sources: 1
claims: 75
single_source_claims: 18
uncited_claims: 57
confidence: low
from_proposal: 20261118-164257.json
---

# OAuth device flow confused deputy attacks: session transfer and parameter substitution

## When it applies
- OAuth device authorization grant (RFC 8628) investigations where authentication occurred on a different device than expected.
- Account takeover incidents involving "Sign in with Google" or similar IdP flows with minimal user interaction.
- OAuth grants where audit logs show client_id mismatches against scopes granted (e.g., YouTube TV app with cloud-platform scopes).
- Silent authentication bypasses where users report no consent screen despite new application access.
- Email/cloud service compromise via IMAP, SMTP, or legacy protocol endpoints despite project-level API restrictions.

## Triage signals
- OAuth grants in audit logs where client_id recorded doesn't match the scopes granted (e.g., TV streaming app with enterprise admin scopes). [9d3abd83282687b8]
- Device authorization flows where authentication URL (challenge link) was accessed from different browser, IP, or device than the one that initiated the flow. [9d3abd83282687b8]
- OAuth token usage via legacy protocol endpoints (IMAP, SMTP, SOAP/XML) immediately after REST API rejection with project permission errors. [9d3abd83282687b8]
- Silent OAuth grants (no consent screen, no credential entry) to applications the user doesn't recall authorizing, especially for openid/email/profile scopes. [9d3abd83282687b8]
- High-privilege OAuth scopes (accounts.reauth, cloud-platform, mail.google.com) granted to low-trust applications (mobile apps, TV apps, IoT devices). [9d3abd83282687b8]

## Investigation path
1. **When analyzing OAuth device flow compromise, reconstruct the authentication chain across devices.** Pull device flow telemetry: device_code issuance (POST to /device/code with client_id, scope), challenge URL generation, challenge URL access (browser fingerprint, IP, timestamp), and token poll completion. The signal is the gap between the device that requested the code and the device that completed authentication. [9d3abd83282687b8]

2. **Test for transferable session state in OAuth challenge URLs.** In device flows, the authentication challenge URL often contains encrypted session parameters (e.g., Google's TL parameter). Check if:
   - Copying the challenge URL to a different browser session completes authentication for the original device
   - The challenge URL can be sent via phishing/messaging and authentication on victim's browser satisfies attacker's device poll
   - Session state persists beyond expected timeout windows
   [9d3abd83282687b8]

3. **Validate server-side binding between device_code and client_id/scope parameters.** For each device flow grant:
   - Compare client_id and scope at device_code issuance (initial /device/code POST) against client_id and scope at token issuance (final grant)
   - Check if authorization server validates that parameters in the challenge URL match the originally issued device_code
   - Test whether substituting client_id or scope in the challenge URL (while preserving session state like TL parameter) results in token issuance under different client identity
   [9d3abd83282687b8]

4. **Hunt for consent bypass via prompt=none exploitation.** When investigating silent account takeover:
   - Check victim's OAuth grant history for any prior grants of openid/email/profile scopes to any application
   - Test whether adding prompt=none to authorization URL with a different client_id (especially popular third-party apps like Facebook, GitHub) bypasses consent screen entirely
   - Look for weaponized links combining: transferable session state + substituted client_id + prompt=none
   [9d3abd83282687b8]

5. **Pivot from REST API rejection to legacy protocol endpoints.** When investigating OAuth token abuse:
   - If REST API access logs show token rejection due to project-level gates (e.g., Gmail API disabled for project), immediately check legacy protocol endpoints
   - For Gmail: test token against IMAP (imap.gmail.com:993 with XOAUTH2 SASL mechanism)
   - For other services: enumerate SMTP, SOAP/XML, mobile-specific APIs, and legacy authentication endpoints that may accept OAuth tokens without checking project configuration
   [9d3abd83282687b8]

6. **Analyze OAuth audit trail gaps and contradictions.** Correlate multiple audit sources:
   - IdP account security dashboard (e.g., myaccount.google.com/connections) shows which client_id user believes they authorized
   - Token issuance logs show actual client_id and scope granted
   - Application-side logs show which client_id made API calls
   - Gaps indicate confused deputy: authorization server issued token to Client B while user thought they authorized Client A
   [9d3abd83282687b8]

7. **Assess persistence mechanisms from OAuth grant types.** When specific scopes are involved:
   - accounts.reauth or offline_access: enables indefinite refresh without user interaction
   - cloud-platform/compute/appengine.admin: enables infrastructure manipulation
   - mail.google.com with IMAP access: enables full mailbox exfiltration
   - Track token lifetimes, refresh token usage, and whether revocation requires both token revocation AND password reset
   [9d3abd83282687b8]

8. **Map the attack chain for weaponized links.** Reconstruct exploitation flow:
   - Attacker initiates device flow with benign client (e.g., YouTube TV app)
   - Attacker extracts challenge URL with session state parameter (TL, state, etc.)
   - Attacker modifies URL: substitutes client_id (e.g., Google Cloud SDK, iOS Mail), adds prompt=none, keeps session parameter
   - Attacker sends link via phishing, messaging, or social engineering
   - Victim opens link; if victim has prior OIDC grants, no consent screen appears
   - Attacker's device poll receives token for substituted client_id with elevated scopes
   - Attacker uses token against legacy endpoints (IMAP) to bypass project gates
   [9d3abd83282687b8]

9. **Check for 2FA bypass patterns.** In device flow confused deputy attacks:
   - 2FA is satisfied at initial authentication, not at OAuth grant
   - Subsequent parameter substitution inherits the authenticated session
   - OAuth grants may not trigger high-risk challenges even when scopes are escalated
   - This means 2FA alone does not protect against confused deputy when session state is transferable
   [9d3abd83282687b8]

## Detection ideas
- Alert when OAuth device_code flow shows client_id or scope in final grant that differs from client_id/scope at device_code issuance. Requires server-side logging of original device_code parameters vs. final grant parameters. [9d3abd83282687b8]
- Flag OAuth grants where prompt=none is used with device authorization grant flow, especially when combined with external URL referrers. Device flows are designed for new device setup and shouldn't need silent authentication. [9d3abd83282687b8]
- Alert when OAuth token with mail/cloud scopes is used via legacy protocol endpoints (IMAP, SMTP, SOAP) but the originating project has corresponding REST API disabled. Indicates potential bypass of project-level API gates. [9d3abd83282687b8]
- Detect OAuth grants where challenge URL was accessed from different IP/ASN/country/browser fingerprint than the device that initiated the flow, especially when time gap is >5 minutes. [9d3abd83282687b8]
- Flag OAuth audit trail discrepancies where client_id in user-facing audit logs (account security dashboard) doesn't match client_id in token issuance logs, especially when scope/client combinations are unusual (TV app with cloud-platform, mobile app with admin scopes). [9d3abd83282687b8]

## Response checks
- Revoke all OAuth tokens issued via device flows during the incident window, especially those showing client_id/scope mismatches in audit logs.
- Reset passwords for affected accounts AND revoke all active OAuth grants, because OAuth revocation alone may not terminate all sessions depending on token type.
- Audit all applications with openid/email/profile grants in your user population—these are the prerequisites for prompt=none consent bypass. Consider reducing scope of these grants or requiring periodic re-consent.
- Review and restrict legacy protocol endpoint access (IMAP, SMTP, SOAP/XML) independently of REST API project gates. Implement OAuth scope validation at protocol level, not just project level.
- When OAuth grants show suspicious client_id substitution, enumerate all API calls made by that token across all services (REST APIs, legacy protocols, mobile endpoints) to assess full impact.
- For organizations using device flow: implement server-side binding validation that ties device_code to immutable client_id/scope. Challenge URLs should contain signed session state that cannot be replayed with modified parameters.

## Pitfalls
- OAuth audit trails may log the wrong client_id in confused deputy scenarios—the user-facing dashboard shows what the user authorized, but token issuance logs show what the server actually granted. Always correlate both. [9d3abd83282687b8]
- Project-level API gates ("Gmail API disabled for this project") are not token-level controls. A token rejected by REST API may work via IMAP, SMTP, or other legacy endpoints that don't check project configuration. [9d3abd83282687b8]
- 2FA protects the initial authentication but not the OAuth grant in device flows. Once session is authenticated, parameter substitution inherits that authentication without re-triggering 2FA challenges. [9d3abd83282687b8]
- prompt=none only bypasses consent when the user has *previously* granted the specific scopes (openid/email/profile) to *any* application. Without prior grants, prompt=none fails. Check grant history before assessing exploitability. [9d3abd83282687b8]
- OAuth token revocation may not terminate already-issued access tokens or service tickets depending on implementation. Reset passwords to force full session termination. [9d3abd83282687b8]
- Device flow session state parameters (TL, state, etc.) are often encrypted or signed, but the vulnerability is not in breaking the encryption—it's in the session being transferable by URL and the server not validating that substituted parameters match the original device_code. [9d3abd83282687b8]
- The window for exploitation is narrow (typically <15 minutes between device_code issuance and token poll completion), but that's sufficient for phishing links sent via messaging apps. [9d3abd83282687b8]

## Open questions
- What percentage of OAuth users have granted openid/email/profile to at least one third-party app, making them vulnerable to prompt=none bypass?
- Are other OAuth providers (Microsoft, GitHub, Facebook as IdP) vulnerable to similar device-code session transfer or parameter substitution?
- What is the actual structure and encryption of session state parameters (TL, state) in device flows? Is it only device_code binding or does it include other validation data?
- Can accounts.reauth or offline_access scopes be combined with other privilege escalation chains for persistent access beyond initial token lifetime?
- Do other OAuth flows beyond device authorization (PKCE, authorization code, implicit) have similar missing server-side validation of client_id/scope binding?
- Was this technique (transferable session + parameter substitution + prompt=none) used in the wild before disclosure, and are there forensic indicators in historical OAuth audit logs?
- What proportion of legacy protocol endpoints (IMAP, SMTP, SOAP) perform OAuth scope validation vs. accepting any valid token regardless of project-level API gates?

## Sources
- 9d3abd83282687b8-threat: https://weirdmachine64.github.io/research/google-oauth-device-code-hijacking.html
