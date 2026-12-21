---
agent: webapp
version: 1
updated: '2026-11-05'
last_confirmed: '2026-11-05'
sources: 1
claims: 93
single_source_claims: 44
uncited_claims: 49
confidence: low
from_proposal: 20261105-112626.json
---

# OAuth Device Authorization Grant Session Hijacking and Client Confusion

OAuth device authorization grant flows (RFC 8628) separate the device requesting access from the browser performing authentication. When session state parameters in verification URLs are transferable and the authorization server doesn't validate that client_id and scope match the original device_code issuance, attackers can hijack victim authentication sessions and receive tokens for arbitrary OAuth clients with arbitrary scopes—creating a confused deputy that silently compromises any application using that IdP.

## When this applies

- OAuth providers implementing device authorization grant flow (RFC 8628)
- "Sign in with Google/Microsoft/GitHub" on third-party applications
- Smart TV apps, CLI tools, IoT devices using device code flow
- Authorization servers with transferable session tokens in verification URLs
- OAuth flows with client_id and scope as URL parameters rather than server-side bound to session
- Features supporting prompt=none for consent bypass

## Triage signals

- Device code flow verification URLs containing session tokens (TL, state, session_id parameters)
- OAuth authorization URLs with client_id and scope as query parameters
- Support for prompt=none parameter in authorization requests
- Consent screens that can be bypassed for commonly-granted scopes (openid, email, profile)
- Authorization server doesn't return error when client_id in URL differs from device_code issuance
- Session parameters that work when copied to different browser or device

## Investigation path

### Test session token transferability

1. Initiate device code flow and obtain verification URL [9d3abd83282687b8]:
   ```
   POST /device/code
   client_id=...
   scope=...
   ```
2. Note the verification URL returned (google.com/device, accounts.google.com/v3/signin/challenge/...)
3. Copy the full verification URL to a different browser or incognito session [9d3abd83282687b8]
4. Attempt to complete authentication in the second browser
5. Check if the original device receives tokens from the second browser's session
6. If tokens are issued, the session token (TL parameter or similar) is transferable [9d3abd83282687b8]

### Test client_id substitution

1. Capture a device code flow verification URL with session token intact [9d3abd83282687b8]
2. Identify client_id parameter in the URL (or in POST body if form-based)
3. Substitute client_id with a different registered OAuth client:
   ```
   Original: ...?client_id=youtube-tv&TL=APouJz6T...
   Modified: ...?client_id=google-cloud-sdk&TL=APouJz6T...
   ```
4. Complete authentication with the modified URL
5. Poll the original device_code endpoint for tokens [9d3abd83282687b8]
6. If tokens are issued for the substituted client_id, server doesn't validate client binding

### Test scope escalation

1. After confirming client_id substitution works, modify scope parameter [9d3abd83282687b8]:
   ```
   Original: scope=youtube-readonly
   Modified: scope=cloud-platform compute appengine.admin
   ```
2. Complete consent screen (if shown) with escalated scopes
3. Verify that tokens received have the escalated scopes, not original scopes [9d3abd83282687b8]
4. Test if scope can be escalated beyond what the original client_id was authorized to request

### Test consent bypass with prompt=none

1. Build exploit URL with commonly-granted scopes and prompt=none [9d3abd83282687b8]:
   ```
   accounts.google.com/v3/signin/challenge/...
   ?client_id=facebook-app
   &scope=openid email profile
   &prompt=none
   &TL=APouJz6T...
   ```
2. Have victim open the link
3. Check if consent screen appears or if flow completes silently [9d3abd83282687b8]
4. If silent, verify that device_code receives id_token for the third-party application
5. Replay id_token against that application's "Sign in with Google" endpoint to demonstrate account takeover

### Test visibility to victim

1. After successful silent exploit, check victim's connected apps page [9d3abd83282687b8]:
   ```
   myaccount.google.com/connections
   ```
2. Verify which client_id is logged (original vs substituted)
3. Check for 2FA prompts during victim's authentication
4. Monitor for login alerts or security notifications
5. Document whether attack is detectable by victim [9d3abd83282687b8]

### Test persistence with refresh tokens

1. Add accounts.reauth scope (or equivalent refresh capability) to substitution [9d3abd83282687b8]
2. Verify that resulting grant includes refresh_token
3. Test token refresh without further victim interaction
4. Document persistence duration and refresh capabilities

### Test alternative access methods for project-level gate bypass

1. If REST API access is denied with project-level error ("API has not been used in project X") [9d3abd83282687b8]
2. Enumerate alternative access methods for the same resource:
   - IMAP/SMTP for Gmail (imap.gmail.com:993, smtp.gmail.com:587)
   - Mobile-specific API endpoints
   - Older API versions
   - Protocol-specific access (CalDAV, CardDAV)
3. Test hijacked token against alternative methods [9d3abd83282687b8]
4. Gmail IMAP accepts tokens via XOAUTH2 SASL even when REST API rejects them [9d3abd83282687b8]

## Common vulnerable patterns

- **Transferable session tokens**: TL, state, or session_id parameters that work across browsers/devices [9d3abd83282687b8]
- **Missing client_id binding**: Authorization server issues tokens without validating client_id matches device_code [9d3abd83282687b8]
- **Missing scope validation**: Accepted scope in URL not validated against device_code issuance [9d3abd83282687b8]
- **Consent bypass**: prompt=none with pre-consented scopes allows silent exploitation [9d3abd83282687b8]
- **Confused deputy**: IdP issues tokens for arbitrary client using session from different client [9d3abd83282687b8]
- **Invisible logging**: Connected apps show original client, not substituted client [9d3abd83282687b8]
- **Project-level gates**: REST API restrictions don't apply to alternative protocols [9d3abd83282687b8]

## Proof of impact

- **Silent account takeover**: Demonstrate one-click compromise with prompt=none and commonly-granted scopes [9d3abd83282687b8]
- **Scope escalation**: Show tokens with elevated permissions beyond victim's intended grant
- **Cross-application compromise**: Prove tokens work for substituted client_id against that application
- **Persistence**: Document refresh token validity and long-term access
- **Invisibility**: Show attack doesn't appear in victim's connected apps or security logs [9d3abd83282687b8]
- **Real data access**: Access victim's Gmail via IMAP or other resources to demonstrate impact [9d3abd83282687b8]

## Detection ideas

- Monitor for device_code polling that receives tokens for client_id different from issuance
- Flag authorization requests where client_id or scope in URL doesn't match server-side session state
- Alert on prompt=none requests with session tokens originated from different client_id
- Detect device code flows where verification URL is accessed from multiple distinct browser sessions
- Log all scope grants and alert when issued scopes exceed what client_id is authorized to request
- Monitor for IMAP/SMTP authentication with OAuth tokens from unexpected client projects [9d3abd83282687b8]

## Pitfalls

- RFC 8628 explicitly states session shouldn't be transferable, but implementation bugs violate spec [9d3abd83282687b8]
- Programs may initially reject as "social engineering" if consent screen shown—build prompt=none PoC to counter [9d3abd83282687b8]
- Session transferability may only work for specific URL patterns (challenge URLs vs initial device URLs) [9d3abd83282687b8]
- Client_id substitution may be limited to clients registered under same organization or project
- Some scopes may trigger consent even with prompt=none—test with commonly pre-consented scopes [9d3abd83282687b8]
- 2FA prompts depend on victim's normal sign-in, not the token handoff—attack timing matters [9d3abd83282687b8]
- Project-level API gates may block some but not all access methods—enumerate alternatives [9d3abd83282687b8]

## Related techniques

- OAuth authorization code interception
- CSRF on OAuth callback endpoints
- OAuth redirect_uri manipulation
- Token theft via XSS or malicious apps

## Real-world cases

- Google OAuth Device Code Hijacking: TL parameter in accounts.google.com/v3/signin/challenge URLs was transferable across browsers; authorization server never validated client_id/scope against device_code issuance; prompt=none with openid/email/profile bypassed consent; enabled silent one-click account takeover on any "Sign in with Google" application; Gmail IMAP accepted tokens rejected by REST API due to project-level gates; attack invisible in myaccount.google.com/connections; bounty amount and fix timeline not disclosed [9d3abd83282687b8]

## Open questions

- What specific client_ids are most commonly allowed to request high-value scopes like https://mail.google.com? [9d3abd83282687b8]
- Are there other Google services with alternative access methods that bypass project-level API gates? [9d3abd83282687b8]
- How many third-party applications using Sign in with Google would be vulnerable to prompt=none bypass? [9d3abd83282687b8]
- Does the TL parameter encryption include any device or session binding that could be fingerprinted? [9d3abd83282687b8]
- Are there other OAuth providers implementing RFC 8628 with similar session transferability issues?

## Takeaways

- On OAuth device authorization grant flows, test whether the session token/parameter in verification URLs (like Google's TL parameter) is transferable by copying the URL to a different browser. RFC 8628 says this shouldn't work, but implementation bugs allow session hijacking [9d3abd83282687b8]
- When an OAuth authorization URL contains client_id and scope as query parameters alongside a session token, test parameter substitution: keep the session token, swap client_id to a different registered client, and change scope. If the server issues tokens matching the substituted values, client_id/scope aren't bound server-side to the original grant request [9d3abd83282687b8]
- On OAuth flows showing a consent screen, test adding prompt=none with commonly-granted scopes (openid, email, profile). Most users have already consented these to dozens of apps, turning a social-engineering-gated exploit into a silent one-click compromise [9d3abd83282687b8]
- When API access is denied due to project-level gates (e.g., 'API has not been used in project X'), enumerate alternative access methods for the same resource—IMAP for Gmail, different API versions, mobile-only endpoints. Project-level gates often don't apply uniformly across all access paths [9d3abd83282687b8]
- OAuth account takeover visibility: check myaccount.google.com/connections or equivalent to see which client_id is logged. If session substitution occurred, the logged client might be the original, not the one that received tokens, hiding the attack from victims [9d3abd83282687b8]
- Device authorization grant flows (RFC 8628) are interesting because they explicitly separate the device requesting access from the browser performing authentication. Test all parameters in the verification URL for binding to the original device_code request [9d3abd83282687b8]
- For OAuth bugs, bounty programs may initially reject as 'social engineering' if a consent screen is shown, even if the victim has no way to recognize the request as malicious. Build a prompt=none PoC or demonstrate other ways the UI misleads users to counter this rejection reason [9d3abd83282687b8]

## Sources

- [9d3abd83282687b8](https://weirdmachine64.github.io/research/google-oauth-device-code-hijacking.html)