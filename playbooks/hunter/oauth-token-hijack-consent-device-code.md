---
agent: hunter
version: 1
updated: '2026-12-15'
last_confirmed: '2026-12-15'
sources: 2
claims: 28
single_source_claims: 24
uncited_claims: 3
confidence: medium
from_proposal: 20261129-125421.json
---

# OAuth token hijacking: device-code abuse, authorization-code theft, consent phishing, malicious redirects

## When it applies
- Accounts in MFA-protected environments taken over without a password. The victim completes MFA inside a legitimate OAuth flow, and the resulting token survives a password reset [c59df92f9aff8257].
- Sort by outcome first:
  - (1) Account hijacking: full identity, via device-code abuse or authorization-code theft.
  - (2) Permission hijacking: scoped access through consent to a malicious app.
  - (3) Malicious redirect: the OAuth flow used to deliver malware or phishing. [c59df92f9aff8257]
- ClickFix-style lures that end in OAuth consent ("ConsentFix", seen in Amatera campaigns) belong here too [b4ee93999dd0655a].

## Triage signals
- A device-code login (microsoft.com/devicelogin, google.com/device) by a user who never uses devices that need it. A code pasted from email or chat [c59df92f9aff8257].
- Authorization-code theft through a legitimate app: the victim is talked into copying the short-lived `code=` from a benign app's redirect URI [c59df92f9aff8257].
- User consent to apps with vague names ("Privacy Policy Extension", "Security App") or a brand display name whose publisher domain doesn't match [c59df92f9aff8257].
- Authorization requests deliberately built to fail, e.g. `prompt=none` combined with parameters that need user interaction, so the IdP auto-redirects to an attacker's redirect_uri. Also: lax IdPs that skip client_id or redirect_uri validation [c59df92f9aff8257].
- Consent grants to infrastructure OAuth apps (Cloudflare, DNS, edge compute). These carry a bigger blast radius than ordinary SaaS consents [c59df92f9aff8257].

## Investigation path
1. Classify each campaign by outcome category (above) before tuning detections. Each category lives in a different log: sign-in/device-code logs, consent audit logs, or redirect/IdP error logs [c59df92f9aff8257].
2. Account hijacking: query device-code flows and authorization-code redemptions. Look for a token issued to a session started from a different IP or user agent than the one that authenticated (cross-user session fixation, COSF) [c59df92f9aff8257].
3. Permission hijacking: inventory consented apps (name, publisher, scopes, consent type), then check display name against verified publisher [c59df92f9aff8257].
4. Redirects: audit every registered redirect_uri against approved domains and domain age (under 90 days). Look at OAuth errors (interaction_required, access_denied) that redirect to non-org domains [c59df92f9aff8257].
5. Phishing page: get the page into a sandbox and take apart its runtime defences. These include AES-GCM blobs (served via Cloudflare Workers) that crypto.subtle decrypts in the browser, environment fingerprinting for devtools, sandboxes and headless browsers, and endless `debugger` loops or a redirect to a legitimate site when analysis is detected. Static fetches won't see the payload [c59df92f9aff8257].
6. Group campaigns by PhaaS artifacts. The same anti-bot tokens and Cloudflare RUM tokens appeared across campaigns impersonating different brands, which points to shared PhaaS templates rented to affiliates [c59df92f9aff8257].
7. Note signs of LLM-generated pages (code structure, natural localised phrasing). Low-confidence; use it for clustering only [c59df92f9aff8257].
8. OAuth-as-a-Service and shared token vaults: look for a client_id that differs between the authorization request and the token exchange (cross-tenant client_id confusion), or a session mapped to an unexpected connector [c59df92f9aff8257].

## Detection ideas (reconstructed)
- Endpoint/clipboard: a code in the format `[A-Z0-9]{8,12}` copied from mail or chat and pasted into an IdP device-login page. Breaks if the victim types the code or a QR code is used. FP: smart TVs, CLIs [c59df92f9aff8257].
- Entra AuditLogs "Consent to application" where the display name matches a big brand and the publisher domain is not on the verified list [c59df92f9aff8257].
```kql
AuditLogs | where OperationName == 'Consent to application'
| extend AppDisplayName = tostring(TargetResources[0].displayName)
| where AppDisplayName matches regex '(?i)(microsoft|google|adobe|docusign|dropbox|slack|zoom|salesforce)'
```
- Redirect URI audit: app reply URLs on domains registered in the last 90 days or not on the approved list [c59df92f9aff8257].
- Proxy: `code=` + `state=` in a URL without a trusted IdP referer. Low-confidence lead [c59df92f9aff8257].
- YARA on captured page HTML/JS: AES-GCM/crypto.subtle.decrypt + debugger loop + OAuth parameters (client_id, redirect_uri). Breaks if the cipher changes [c59df92f9aff8257].
- Prevention: admin-only consent workflow; block user consent [c59df92f9aff8257].

## Pitfalls
- Device-code baselines are essential. Legitimate CLIs and TVs use the flow [c59df92f9aff8257].
- Error-triggered redirects never show the user an error page, so the IdP log is the only trace [c59df92f9aff8257].
- One survey-style source for most claims. The ConsentFix mention comes from a second card [c59df92f9aff8257, b4ee93999dd0655a].

## Sources
- c59df92f9aff8257-hunter: https://unit42.paloaltonetworks.com/current-landscape-oauth-attacks/
- b4ee93999dd0655a-hunter: https://www.welivesecurity.com/en/malware/amatera-how-prolific-infostealer-works-spreads/
