---
agent: threat
version: 1
updated: '2026-12-15'
last_confirmed: '2026-12-15'
sources: 2
claims: 23
single_source_claims: 20
uncited_claims: 0
confidence: medium
from_proposal: 20261206-082533.json
---

# SaaS session token theft: vishing to an AiTM SSO portal, stolen browser cookies, token replay through implants, and SaaS-vendor token pivots

## When it applies
- A SaaS account compromise (M365, SharePoint, Google Workspace, SSO-connected apps) where MFA was in place but bypassed. [88c9bd6543f334d8]
- Reports of fake IT-support calls sending staff to an SSO page. Vishing was the #2 initial vector at 11% in Mandiant's 2025 IR data. [88c9bd6543f334d8, 7c2aeb4fd19cb486]
- A breach at a third-party SaaS vendor whose integrations hold long-lived OAuth tokens or API keys into your tenant. [7c2aeb4fd19cb486]

## Triage signals
- A new MFA device registered within minutes of an SSO login from a new location. SNARKY SPIDER registered **Android emulators** on accounts normally used from desktops. WARP PANDA also added MFA devices. [88c9bd6543f334d8]
- Inbox rules that delete or move security, MFA or device-added notifications, created shortly after a suspicious login. [88c9bd6543f334d8]
- Bulk access to SharePoint/OneDrive for contracts, credentials, network engineering and IR documents within minutes of a session starting. SNARKY SPIDER went from account takeover to data theft in under 5 minutes. [88c9bd6543f334d8]
- A session whose user agent, IP, geolocation or TLS fingerprint differs from the authentication event that minted it (replayed token). [88c9bd6543f334d8]
- OAuth tokens or API keys still in use after logout or MFA reset, or coming from vendor IP space. [7c2aeb4fd19cb486]

## Investigation path
1. **Tie the call to the login.** Correlate help-desk tickets, call logs and MFA-reset requests with the first suspicious authentication. CrowdStrike linked vishing lures to the authentication anomalies this way and attributed them to CORDIAL SPIDER and SNARKY SPIDER (April 2026). Ask the vendor which artifacts separate the two actors; the post does not say. [88c9bd6543f334d8, 7c2aeb4fd19cb486]
2. **Find the AiTM page.** Look for credential submissions to lookalike SSO domains whose certificates resemble the real IdP but do not match (browser-specialist note). Tycoon2FA-style kits target both M365 and Google. [88c9bd6543f334d8]
3. **Pull the post-auth timeline at minute resolution:** MFA device registration (device type/emulator), mailbox rules (Exchange `New-InboxRule`/`Set-InboxRule` with DeleteMessage, cloud-specialist note), then file access in connected SaaS apps. Treat every SSO-connected app as in scope. [88c9bd6543f334d8]
4. **If there was no lure, check the endpoint.** WARP PANDA likely took tokens from stolen browser files and replayed them through BRICKSTORM implants (protocol tunneling). Check for access to browser profile stores (Cookies DBs, Login Data) by non-browser processes, and for SaaS logins whose egress IP is one of your own compromised hosts or edge devices. [88c9bd6543f334d8]
5. **Check edge devices for BRICKSTORM-class implants.** These run in memory on appliances without EDR (average dwell 393 days) and abuse native packet capture to pull cleartext credentials. Capture memory before reboot and check whether log retention covers the dwell time. [7c2aeb4fd19cb486]
6. **Look for SaaS-vendor pivots.** List OAuth grants and integration secrets from the breached vendor. Cross-reference IdP sign-in logs with app audit logs: a token in use with no matching active session points to theft (cloud-specialist note). [7c2aeb4fd19cb486]
7. **Expect PhaaS to come back.** After Europol seized 330 Tycoon2FA domains (4 March 2026), CrowdStrike still saw 30+ suspected incidents in the next two days, and activity returned to pre-disruption levels. Keep hunting after takedowns. [88c9bd6543f334d8]

## Detection ideas
- MFA registration within 15 minutes of an SSO login from a non-corporate IP, or of an emulator or Android device on a desktop-only account. [88c9bd6543f334d8]
- Inbox rules matching security/MFA/verification/device keywords with delete or move actions, within 30 minutes of a new-device login. [88c9bd6543f334d8]
- Sensitive SharePoint/OneDrive downloads within 10 minutes of a session start, or right after an MFA registration. [88c9bd6543f334d8]
- Fingerprint drift within a token's lifetime (UA/IP/geo/TLS) for the same session ID. [88c9bd6543f334d8]
- Long-lived OAuth/API token use after logout or MFA reset, or from vendor IP ranges. [7c2aeb4fd19cb486]

## Pitfalls
- Password resets do not kill stolen sessions or OAuth tokens. Revoke sessions and refresh tokens, and remove attacker-registered MFA devices. [88c9bd6543f334d8, 7c2aeb4fd19cb486]
- The actor names come from CrowdStrike, and the attribution criteria are not published. Treat CORDIAL/SNARKY SPIDER labels as vendor claims (see attribution-evidence-grading.md). [88c9bd6543f334d8]
- Short correlation windows matter: with sub-5-minute exfiltration, hourly log batching misses the sequence. [88c9bd6543f334d8]

## Sources
- 88c9bd6543f334d8-threat: https://www.crowdstrike.com/en-us/blog/how-session-token-theft-works-how-crowdstrike-stops-it/
- 7c2aeb4fd19cb486-threat: https://cloud.google.com/security/resources/m-trends-executive-edition
