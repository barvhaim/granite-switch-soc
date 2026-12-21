---
agent: cloud
version: 1
updated: '2026-12-15'
last_confirmed: '2026-12-15'
sources: 1
claims: 32
single_source_claims: 30
uncited_claims: 2
confidence: low
from_proposal: 20261129-132113.json
---

# OAuth device-code flow abuse (RFC 8628): session transfer, client/scope substitution, silent grants

## When it applies
- Assessing any IdP's device authorization grant (TV or console sign-in, CLI login), or investigating a takeover where the victim only "opened a link" or entered a code. [9d3abd83282687b8-cloud]
- Tokens show up for an app the victim doesn't recognise, or a victim's mailbox or cloud project is accessed while the connected-apps page shows only a harmless TV or device client. [9d3abd83282687b8-cloud]
- Evidence base: one researcher's Google VRP write-up. Treat these as leads to test on other IdPs, not established facts about them. [9d3abd83282687b8-cloud]

## The chain (Google, fixed)
1. **Session transferability:** the device-flow challenge URL (`accounts.google.com/v3/signin/challenge…`) carried an encrypted session anchor (`TL` parameter). Completing sign-in with that URL in a *different* browser fed the token to the original device poll. RFC 8628 §5.4 forbids this. [9d3abd83282687b8-cloud]
2. **Unbound client_id/scope:** keeping `TL` but swapping `client_id` (YouTube TV changed to Google Cloud SDK) and `scope` (`cloud-platform`, `compute`, `appengine.admin`) returned tokens under the new client with the new scopes. The server never checked them against the issued device_code. [9d3abd83282687b8-cloud]
3. **prompt=none:** adding `prompt=none` with a client the victim had already authorised (Facebook's Sign-in-with-Google client, `openid email profile`) removed the consent screen. Opening the link was enough to mint ID or access tokens replayable against the third-party app. [9d3abd83282687b8-cloud]
4. **MFA bypass by order of operations:** the victim's normal sign-in had already satisfied 2FA, and the grant handed over through the device poll raised no further challenge. [9d3abd83282687b8-cloud]
5. **Audit pollution:** myaccount.google.com/connections listed only the original client (YouTube TV), never the substituted one. A victim needed about five deliberate clicks to see the real scopes. [9d3abd83282687b8-cloud]
6. **Protocol gate bypass:** a token with the `https://mail.google.com/` scope was refused by the Gmail REST API because of a project-level gate. imap.gmail.com:993 accepted the same token through XOAUTH2 SASL and gave full mailbox access. [9d3abd83282687b8-cloud]
7. **Persistence:** an `accounts.reauth` scope grant allows indefinite refresh and is a high-value persistence primitive. [9d3abd83282687b8-cloud]

## Assessment path (test a device flow)
1. Walk the flow in DevTools: device/code issuance (`oauth2.googleapis.com/device/code`), the verification page, the challenge URL, and the token poll (`oauth2.googleapis.com/token`). Find the parameter that anchors the poll. [9d3abd83282687b8-cloud]
2. Copy the challenge URL into a second, clean browser and finish sign-in. Does the original device poll receive the token? [9d3abd83282687b8-cloud]
3. Keep the anchor and swap client_id and scope. Does the consent screen or the token change? [9d3abd83282687b8-cloud]
4. Add `prompt=none` with a client the account has already authorised. [9d3abd83282687b8-cloud]
5. List first-party clients that hold high-privilege scope allowlists; these are the substitution targets. Google Cloud SDK can request `cloud-platform`, and the iOS Mail client can request `mail.google.com`. [9d3abd83282687b8-cloud]
6. When REST refuses a token, retry it on legacy protocols (IMAP/SMTP/CalDAV/CardDAV). [9d3abd83282687b8-cloud]

## Investigation path (suspected victim)
1. Don't trust the connected-apps UI. Drill into the scopes granted to each listed client, and expect the displayed client name to be the *original* device client. [9d3abd83282687b8-cloud]
2. Pull IdP token-issuance records and compare client_id and scope at device_code issuance against client_id and scope at the token grant. A mismatch is the core signal. [9d3abd83282687b8-cloud]
3. Compare the IP and user agent of the browser that completed verification with the device or IP that started the flow and polled for the token. [9d3abd83282687b8-cloud]
4. Check downstream use of each scope. For mail scopes, look at IMAP XOAUTH2 logins from a client_id that has never used IMAP. For `cloud-platform`, look at GCP audit logs for the victim identity making admin calls from new IPs (exact events not given by the source). For Sign-in-with-Google apps, check those apps' login logs. [9d3abd83282687b8-cloud]
5. Revoke all grants and refresh tokens (especially `accounts.reauth`) and re-verify the connections list.

## Detection ideas (reconstructed)
- A device_code issued to client A with limited scopes ends in a token for client B or with escalated scopes (`cloud-platform`, `compute`, `appengine.admin`, `mail.google.com`). [9d3abd83282687b8-cloud]
- `prompt=none` grants whose IP, user agent or session context differs from the user's recent baseline, especially alongside device-flow URLs. [9d3abd83282687b8-cloud]
- The device-flow session anchor consumed by a different browser fingerprint or IP than the one that started the flow. [9d3abd83282687b8-cloud]
- IMAP XOAUTH2 use by a client_id whose project has never used IMAP or the Gmail API. [9d3abd83282687b8-cloud]
- `accounts.reauth` granted through the device flow. [9d3abd83282687b8-cloud]

## Pitfalls
- A successful MFA on the victim's sign-in does not mean the grant was legitimate. [9d3abd83282687b8-cloud]
- A REST API rejection does not mean the token is harmless. Check legacy protocols. [9d3abd83282687b8-cloud]
- This is related to, but different from, classic device-code phishing (where the attacker starts the flow and the victim enters a code). Here the victim opens a crafted URL and parameters are substituted after issuance.

## Open questions
- Which GCP or Workspace audit events show the first high-privilege call made with a token minted this way? [9d3abd83282687b8-cloud]
- Do other IdPs (Entra, Okta) bind client_id and scope to device_code at consent? [9d3abd83282687b8-cloud]
- How long are device codes valid, and how quickly are they normally consumed? [9d3abd83282687b8-cloud]

## Sources
- 9d3abd83282687b8-cloud: https://weirdmachine64.github.io/research/google-oauth-device-code-hijacking.html
