---
agent: cloud
version: 1
updated: '2026-12-15'
last_confirmed: '2026-12-15'
sources: 4
claims: 36
single_source_claims: 23
uncited_claims: 0
confidence: medium
from_proposal: 20261206-085756.json
---

# Device-code phishing, token replay, and persistence that survives a password reset (M365/Entra, GitHub, AI coding agents)

## When it applies
- A user approved a device code they did not start themselves. Lures arrive by email, Teams, WhatsApp or Signal and are dressed up as an IT request, a license check, a DocuSign, a voicemail or an RFP. [ffca5cd1cf67d085, 636abb4fba14b122]
- Sign-ins that pass MFA and are then followed by new device registration or mailbox abuse. [bb950cfb8e54c3ce, ffca5cd1cf67d085]
- **AI coding agents that sign in with the OAuth device flow (GitHub Copilot CLI).** A phished approval gives the attacker more than mail: repos, agent memory, synced session history and, if enabled, remote control of a live session. [636abb4fba14b122]
- PhaaS kits (EvilTokens, Kali365) sell device-code phishing as a service, with admin dashboards, AI features and 24/7 support. EvilTokens used Railway PaaS to harvest and replay tokens. [bb950cfb8e54c3ce, ffca5cd1cf67d085]
- APT use: Storm-2372 sent Teams meeting invites and built rapport over WhatsApp, Signal or Teams while impersonating prominent people. [ffca5cd1cf67d085]

## Core mechanics
- The attacker's client starts the device flow and picks the client ID and scopes. The victim approves on the real verification page (microsoft.com/devicelogin, github.com/login/device) and the attacker's client receives the tokens. MFA is completed by the victim, so it does not help. [ffca5cd1cf67d085, 636abb4fba14b122]
- A legitimate verification domain tells you nothing about whether the request is legitimate. [636abb4fba14b122]
- For Copilot CLI the attacker reuses the public Copilot CLI client ID with scopes repo, read:user, read:org, gist and codespace. A filter for a rogue app ID will find nothing; correlate on timing and user context instead. [636abb4fba14b122]

## Triage signals
- Entra `SigninLogs` with `AuthenticationProtocol == 'deviceCode'` for a user who has no device-code need. [bb950cfb8e54c3ce, ffca5cd1cf67d085]
- New device registration shortly after that sign-in (AuditLogs `Add device`, `Device created`, `Add registered owner to device`), often with a default name such as DESKTOP-XXXXXXX. [ffca5cd1cf67d085, bb950cfb8e54c3ce]
- Office app tokens (Exchange, SharePoint) used against Azure Resource Manager or the Windows Azure Service Management API. Trace them with `SessionId` and `UniqueTokenIdentifier`. [ffca5cd1cf67d085]
- Sign-ins from PaaS or cloud egress (Railway, other hosting ASNs) after a phish report. Clean IP reputation is the point of using them: it slips past Microsoft risk scoring. [ffca5cd1cf67d085, bb950cfb8e54c3ce]
- GitHub audit log `OAuthApplicationCreateAccessToken` or `TokenCreated` for the Copilot CLI client within 15–30 minutes of a suspicious message or click. [636abb4fba14b122]
- Redirect chains that pass through compromised sites, security-vendor URL rewriters and Cloudflare Workers before reaching the lure. [ffca5cd1cf67d085]

## Investigation path
1. **Build the sequence, not single signals**: lure → device-code auth → token issuance → device registration → mailbox, repo or ARM activity. No single step is strong alone. [bb950cfb8e54c3ce]
2. Entra: filter `SigninLogs` for deviceCode and note the IP and ASN. Join AuditLogs device events on the user and time window. Pull `TargetResources[0].displayName` to check for default device names. [bb950cfb8e54c3ce, ffca5cd1cf67d085]
3. Hunt for abnormal token use: Office client app tokens hitting the ARM resource. [ffca5cd1cf67d085]
4. Lure delivery: search email and Teams for device codes or verification links in the 15–30 minutes before token creation, and decode the redirect chain. [636abb4fba14b122, ffca5cd1cf67d085]
5. **If GitHub / Copilot CLI is involved**: (a) The Defender for Cloud Apps GitHub connector must already be enabled; without it you cannot see OAuth token events. (b) Check the scopes granted against what the user's work actually needs. (c) Check four impact areas: remote session steering (was a session active, with remote control enabled, when the token was issued?); memory poisoning (review `/memory` entries for false repo facts or preferences); synced cloud sessions (if cloud storage was on, sessions from before the attack are exposed, including code, file paths and architecture); private repos the account can reach, including IaC. [636abb4fba14b122]
6. Infrastructure: if you can get the kit, analyse it and its admin panel to learn what the operator can replay and retain (token-replay backend, device registration, AI features). Treat it as an ongoing criminal SaaS, not a one-off. [bb950cfb8e54c3ce]
7. Containment: revoke refresh tokens and sessions, remove rogue devices, delete attacker-added Windows Hello and authenticator credentials, remove mailbox rules, and keep hunting for replay after the phishing domain goes down. [bb950cfb8e54c3ce]
8. For GitHub EMU, suspend the identity through the IdP. Test that SCIM/SSO suspension actually cuts off active OAuth sessions quickly. [636abb4fba14b122]

## Persistence that survives a password reset (COLD RELIC)
- COLD RELIC (FSB-linked) got a Workspace Super Admin through MFA fatigue from a residential proxy near the victim, then registered a device model never seen in the tenant. Passkeys, MFA backup codes, rogue MFA devices and unrevoked sessions kept them in after password resets. [2179956bbcf7843f]
- In federated setups (Entra → Google Workspace), credentials and tokens phished at Entra gave Workspace access through SSO, and a new MFA device was then registered in Entra. Check both the IdP logs and the service provider's logs. [2179956bbcf7843f]
- OAuth sync of mailboxes to external clients (Thunderbird, Proton Mail) with broad mail scopes is a parallel persistence path. [2179956bbcf7843f]
- Remediation: revoke every session, delete every passkey and authenticator, regenerate backup codes, and review OAuth grants. Resetting the password alone is not enough. [2179956bbcf7843f, bb950cfb8e54c3ce]

## Detection ideas
- KQL sketch (reconstructed): `SigninLogs | where AuthenticationProtocol == 'deviceCode' and ResultType == 0` joined with AuditLogs device add/registered-owner events within about an hour. [bb950cfb8e54c3ce]
- Office client app → ARM resource token use. [ffca5cd1cf67d085]
- Defender XDR-style correlation (reconstructed): a suspicious email or Teams message containing a device code or verification link, followed by a GitHub OAuth token created or regenerated for the Copilot CLI client. [636abb4fba14b122]
- Workspace: MFA denials followed by an acceptance, then device or passkey enrollment; a privileged account moving from corporate to residential ASNs. [2179956bbcf7843f]
- Prevention: Conditional Access to block the device-code flow. Check the policy is enabled and enforcing, not just licensed, and allow for Device Registration Service exceptions. [ffca5cd1cf67d085, bb950cfb8e54c3ce]

## Pitfalls
- Do not treat a sign-in as benign because it comes from Railway, Cloudflare Workers or a hyperscaler. Kits pick these for their reputation. Allowlist known corporate cloud egress first to cut false positives, but do not clear unknown hosting IPs. [ffca5cd1cf67d085, bb950cfb8e54c3ce]
- Legitimate device-code use and Copilot CLI onboarding emails cause false positives. Baseline them before alerting. [bb950cfb8e54c3ce, 636abb4fba14b122]
- A completed MFA prompt does not make a session trustworthy. [bb950cfb8e54c3ce]
- Copilot CLI phishing uses the real client ID, so an app-ID filter will miss it. [636abb4fba14b122]
- A residential proxy near the victim defeats impossible-travel rules. Enrich sign-ins with ASN type. [2179956bbcf7843f]

## Sources
- 636abb4fba14b122: https://www.microsoft.com/en-us/security/blog/2026/11/17/the-risks-of-device-code-authentication-for-ai-coding-agents/
- bb950cfb8e54c3ce: https://www.huntress.com/blog/unboxing-phishing-kits
- ffca5cd1cf67d085: https://www.huntress.com/blog/tradecraft-tuesday-device-code-phishing-explained
- 2179956bbcf7843f: https://cloud.google.com/blog/topics/threat-intelligence/cold-relic-a-case-study-in-impersonation-and-compromise
