---
agent: cloud
version: 1
updated: '2026-12-15'
last_confirmed: '2026-12-15'
sources: 4
claims: 27
single_source_claims: 11
uncited_claims: 0
confidence: high
from_proposal: 20261206-090120.json
---

# Cloud identity takeover through MFA abuse (fatigue, helpdesk vishing), persistence through rogue authentication methods, and downstream impersonation

## When it applies
- A privileged SaaS identity (Google Workspace Super Admin, an Entra user) is taken over by stolen credentials plus MFA fatigue. The attacker then adds its own authentication methods and bulk-exports data. Example: Cold Relic / Star Blizzard / COLDRIVER against two US organizations. [f371582292a0b5ab-cloud, 0bc6f9e3f44062e2-cloud, b7d3842da950c310-cloud]
- A helpdesk is persuaded by phone to reset a password and MFA, after which the caller signs in to M365/Entra. Example: Muddled Libra / Scattered Spider in 2025. More than 70% of their caller numbers were Google Voice. Average time from access to containment was about 1 day 8 hours, and one case reached domain admin in about 40 minutes. They then deployed DragonForce ransomware. [21c5dafdec70168c-cloud]
- Access continues after password and session resets. Suspect passkeys, backup codes, registered devices, or third-party OAuth app grants. [0bc6f9e3f44062e2-cloud, b7d3842da950c310-cloud]

## Triage signals
- Several MFA push denials or prompts followed by an approval on a privileged account. The source suggests more than 5 prompts in 15 minutes, or more than 3 denials then an approval within 30 minutes. [0bc6f9e3f44062e2-cloud, f371582292a0b5ab-cloud]
- An admin signing in from a residential proxy close to the victim's location, which defeats simple geo-anomaly checks. [f371582292a0b5ab-cloud]
- A new device, passkey, backup codes, or MFA method registered within an hour of an unusual sign-in or a helpdesk reset. [0bc6f9e3f44062e2-cloud, 21c5dafdec70168c-cloud]
- Google Workspace Customer Takeout or a domain-wide export; mass sharing to an outside email address; employee-list CSV downloads. [f371582292a0b5ab-cloud, 0bc6f9e3f44062e2-cloud]
- Alert Center alerts being deleted. This means the compromise window is bigger than the alerts you can see. [f371582292a0b5ab-cloud, 0bc6f9e3f44062e2-cloud]
- Drive searches for rosters, contacts, CVs, event schedules or credentials. This is intelligence triage that comes before impersonation. [f371582292a0b5ab-cloud, b7d3842da950c310-cloud]
- Entra sign-ins where Conditional Access `result` = `notApplied`, or unmanaged devices are allowed, straight after an MFA reset. [21c5dafdec70168c-cloud]

## Investigation path
1. **Entry**: get the authentication logs for the account. Look for repeated MFA challenges, the approving device, source IP and ASN (check proxy reputation), and the date of the first credential use. For Muddled Libra, start before the identity logs: pull call-center and VoIP records and helpdesk tickets (request source, how the caller was verified, the phone number). One number resetting several users within an hour is the pattern. [0bc6f9e3f44062e2-cloud, f371582292a0b5ab-cloud, 21c5dafdec70168c-cloud]
2. **Persistence inventory, before you touch remediation**: list every authentication method, passkey, backup code and registered device on the account. Also list OAuth or third-party app grants with mail or file scopes. For federated setups (Entra as the SSO provider for Workspace), check for new MFA devices in Entra as well as in Workspace. [0bc6f9e3f44062e2-cloud, f371582292a0b5ab-cloud, b7d3842da950c310-cloud]
3. **Admin actions**: from the Workspace Admin audit and Admin SDK logs, pull Takeout and data-export requests, user-list exports, sharing changes and Alert Center deletions. Rebuild the timeline from raw logs, because the alerts may have been deleted. [f371582292a0b5ab-cloud, 0bc6f9e3f44062e2-cloud]
4. **Collection**: Drive audit for bulk downloads and external shares. M365/SharePoint audit for mass downloads and API spikes. Network or cloud-storage logs for direct transfers to cloud storage (Muddled Libra moved more than 100 GB in two days). [f371582292a0b5ab-cloud, 21c5dafdec70168c-cloud]
5. **Hybrid pivot (Muddled Libra)**: a cloud sign-in to VPN or VDI, then on-prem NTDS.dit access (Event 4662, vssadmin, ntdsutil), then password-vault dumps. Also check whether the victim's own RMM, EDR and hypervisor consoles were abused, rather than looking only for new RMM installs. [21c5dafdec70168c-cloud]
6. **Check that remediation actually removed access**: after password and session resets, confirm there are no sign-ins using passkeys or OAuth tokens. Cold Relic kept access for months because rogue passkeys were never revoked. Revoke refresh tokens, all methods and app grants together. [0bc6f9e3f44062e2-cloud, b7d3842da950c310-cloud]
7. **Downstream impersonation**: assume stolen rosters and contacts will be used against partner organizations within weeks to months. Cold Relic posed as a staff member of victim 1 on an encrypted messaging app, used a DDoS-related pretext, and sent links through compromised redirector sites. Those links captured Entra credentials and tokens, after which the attacker enrolled its own MFA device and bulk-downloaded Drive. Warn the contacts, and in the second organization hunt for a phishing-link click, then token use, then new MFA enrollment. [f371582292a0b5ab-cloud, 0bc6f9e3f44062e2-cloud, b7d3842da950c310-cloud]

## Detection ideas
- MFA fatigue on privileged accounts: count prompts or denials, then an approval. [0bc6f9e3f44062e2-cloud, f371582292a0b5ab-cloud]
- A helpdesk reset followed within 60 minutes by MFA registration. Reconstructed KQL: join Entra `AuditLogs` reset operations (`Reset password (by admin)`) to `User registered security info` / `Add Strong Authentication Method` on the same target. [21c5dafdec70168c-cloud]
- A new MFA device in the federated IdP followed by sign-in to the downstream SaaS within 24 hours from an unfamiliar user agent or a proxy IP. [f371582292a0b5ab-cloud]
- Takeout or domain-wide export by an account that has never used it; Alert Center deletion during bulk access. [f371582292a0b5ab-cloud, 0bc6f9e3f44062e2-cloud]
- OAuth app activity continuing after an organisation-wide password reset. [b7d3842da950c310-cloud]

## Pitfalls
- Passkeys and OAuth refresh tokens survive password resets. A reset alone is not containment. [0bc6f9e3f44062e2-cloud, b7d3842da950c310-cloud]
- Residential proxies near the victim beat location rules. Enrich with proxy reputation data. [f371582292a0b5ab-cloud]
- The Workspace event names in the card detections (`ENROLL_2SV_BACKUP_CODES`, `ADD_SECURITY_KEY`, `DOWNLOAD_USER_LIST_CSV`) are reconstructed and unconfirmed. Check them against the Workspace audit schema. [0bc6f9e3f44062e2-cloud]
- Call-center data isn't in Entra logs. Without it you can't link vishing to the resets. [21c5dafdec70168c-cloud]
- Conditional Access setup predicts speed: organisations with CAPs that block unmanaged devices slowed Muddled Libra noticeably. Audit CAPs early to judge how fast the attacker could have moved. [21c5dafdec70168c-cloud]

## Sources
- f371582292a0b5ab-cloud: https://www.infosecurity-magazine.com/news/russian-star-blizzard-cloud-data/
- 0bc6f9e3f44062e2-cloud: https://www.fortra.com/blog/cold-relic-what-you-need-know
- b7d3842da950c310-cloud: https://therecord.media/russia-cyber-espionage-google
- 21c5dafdec70168c-cloud: https://unit42.paloaltonetworks.com/muddled-libra/ (primary)
