---
agent: cloud
version: 1
updated: '2026-12-15'
last_confirmed: '2026-12-15'
sources: 2
claims: 25
single_source_claims: 25
uncited_claims: 0
confidence: medium
from_proposal: 20261206-085333.json
---

# SaaS identity takeover: MFA fatigue, rogue passkeys and Workspace/Entra persistence

## When it applies
- A privileged Google Workspace or Entra account signs in from a residential ISP, has new MFA/passkey enrolments, or starts a domain-wide export. [0ca7f638e6a0b164]
- Phishing with no password entry: device-code phishing, App-Specific Password (ASP) phishing, half-click webmail exploits, AiTM kits (Evilginx), real-time operator kits. [acd58cc15e8a5dc1]
- A partner organisation was breached and your staff now get messages from "their" employees. COLD RELIC used one victim's data to phish the next. [0ca7f638e6a0b164]

## Triage signals
- Many MFA pushes, then an accept, then a device model never seen before registered, plus passkeys and backup codes enrolled. [0ca7f638e6a0b164]
- Authentication from residential proxies geolocated near the victim. This defeats impossible-travel rules. [0ca7f638e6a0b164]
- `CUSTOMER_TAKEOUT_CREATED` in Workspace Admin audit logs. Only a Super Admin can start this domain-wide export. [0ca7f638e6a0b164]
- Alert Center alerts viewed or deleted; admins opening the security investigation tool and email audit logs (the attacker checking what defenders can see). [0ca7f638e6a0b164]
- Bulk Drive sharing to freemail; directory user-list downloads; OAuth mail-scope grants to external clients (Thunderbird-style IMAP/OAuth sync). [0ca7f638e6a0b164]
- Entra sign-ins using the device code flow; app password created, then IMAP/EWS from new IPs within 24h. [acd58cc15e8a5dc1]
- Proofpoint's European data (vendor-scale, one source): precision attacks (phishing, session hijack) impacted 64% of targeted organisations versus 33% for brute force, and 72% showed post-access activity. [acd58cc15e8a5dc1]

## Investigation path
1. **Sign-in.** Get IP, ASN and device for the privileged account. Enrich with residential-proxy and VPN reputation; look for a switch from corporate/datacenter ASN to residential ISP. [0ca7f638e6a0b164]
2. **Enrolment timeline.** List MFA devices, passkeys and backup codes registered after the suspicious sign-in, in every IdP in the chain. [0ca7f638e6a0b164]
3. **Federation.** If Entra is the SSO IdP for Workspace, trace both: the rogue MFA device sat in Entra, and access landed in Workspace. [0ca7f638e6a0b164]
4. **Admin actions.** Takeout creation, mass sharing, Alert Center deletions, security log access, user-list exports. [0ca7f638e6a0b164]
5. **Email persistence.** OAuth grants to email clients. These give access that does not depend on web sessions. [0ca7f638e6a0b164]
6. **Post-access checklist within 1h of the bad sign-in:** inbox rules, forwarding, OAuth consents, bulk file downloads, MFA changes. Alert if two or more appear. [acd58cc15e8a5dc1]
7. **Collection for future targeting.** Downloads of rosters, resumes, contact lists, .pst files. Warn partner organisations, because these feed the next impersonation. [0ca7f638e6a0b164]
8. **Cross-intrusion linking.** Query parameters in phishing redirector URLs (e.g. VirusTotal submissions) named the previous victim. Search for your org name in such URLs. [0ca7f638e6a0b164]
9. **Real-time kits.** A successful sign-in from attacker infrastructure within 2–5 minutes of the user's click or legitimate sign-in. Revoke first, investigate after. [acd58cc15e8a5dc1]

## Detection ideas
- These are Google SecOps Frontline rule names: Successful MFA Fatigue; Device or Passkey Enrollment Following MFA Fatigue; Alert Center Alert Deletion; Directory User List Download; Drive Bulk External/Freemail Sharing; OAuth Broad Mail Scope to Unapproved Client. [0ca7f638e6a0b164]
- Any `CUSTOMER_TAKEOUT_CREATED`: page on it. [0ca7f638e6a0b164]
- New OAuth consents to AI-enabled apps with Mail.Read or Files.ReadWrite scopes from unfamiliar publishers. Proofpoint counted 188k+ OAuth-connected AI apps, so keep a per-tenant baseline. [acd58cc15e8a5dc1]

## Pitfalls
- **Passkeys survived password resets AND session revocation.** The actor kept access for months. Remediation must explicitly delete passkeys, backup codes, rogue MFA devices and OAuth grants. [0ca7f638e6a0b164]
- Impossible-travel rules stay silent against nearby residential proxies. [0ca7f638e6a0b164]
- A first click may be enough (half-click webmail exploits). Ask whether the user clicked at all, not just whether they typed credentials. [acd58cc15e8a5dc1]

## Sources
- 0ca7f638e6a0b164: https://cloud.google.com/blog/topics/threat-intelligence/cold-relic-a-case-study-in-impersonation-and-compromise/
- acd58cc15e8a5dc1: https://www.proofpoint.com/uk/blog/threat-insight/europes-threat-landscape-2026-espionage-expands-ai-and-phishing-risks-grow
