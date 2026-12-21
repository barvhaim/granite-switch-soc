---
agent: hunter
version: 1
updated: '2026-12-15'
last_confirmed: '2026-12-15'
sources: 1
claims: 30
single_source_claims: 30
uncited_claims: 0
confidence: low
from_proposal: 20261211-211314.json
---

# Google Workspace Super Admin compromise via MFA fatigue and residential proxies (COLD RELIC operational chaining)

## When it applies
- Russian FSB-linked group COLD RELIC (also tracked as COLDRIVER, UNC4057, Star Blizzard, Callisto, Gossamer Bear) targeting US organizations, government officials, defense contractors, and NGOs [0ca7f638e6a0b164].
- MFA fatigue attacks against Google Workspace Super Admin accounts followed by rogue device registration and mass data exfiltration [0ca7f638e6a0b164].
- Operational chaining: stolen organizational rosters and contact data from first victim used to impersonate employees and phish second victim via encrypted messaging and federated SSO [0ca7f638e6a0b164].
- Residential proxies geolocated near victim to avoid impossible travel alerts [0ca7f638e6a0b164].

## Triage signals
- Multiple sequential MFA push notifications to Super Admin accounts (3+ within 5 minutes) followed by successful authentication [0ca7f638e6a0b164].
- Authentication from residential proxy ASNs (e.g., AS5650, AS20115) or residential ISPs located in geographical proximity to victim [0ca7f638e6a0b164].
- New MFA device, passkey, or backup code registration within 24 hours of successful authentication following multiple failed MFA attempts [0ca7f638e6a0b164].
- Domain-wide Customer Takeout export initiated by non-approved admin [0ca7f638e6a0b164].
- Bulk file sharing operations (50+ files within 1 hour) to external email domains, especially freemail providers (gmail.com, protonmail.com) [0ca7f638e6a0b164].
- Alert Center notification deletion events, especially multiple deletions within short timeframe or deletions of security-related alerts [0ca7f638e6a0b164].
- OAuth application grants with mail.read or mail.readwrite scopes to unapproved native desktop email clients or external mail services [0ca7f638e6a0b164].
- Phishing URLs with query parameters referencing your organization's name, employee names, or partners—submitted to VirusTotal or threat intel platforms [0ca7f638e6a0b164].

## Investigation path
1. **Alert or forensic evidence of cloud tenant compromise** → Review authentication logs and Admin Console audit logs *(via Google Workspace Admin audit logs, authentication logs)* → COLD RELIC authenticated using compromised Super Admin account from residential proxy in geographical proximity to victim; identify MFA fatigue attack pattern (multiple push notifications followed by success) and rogue device registration [0ca7f638e6a0b164].
2. **Compromised Super Admin account with persistence established** → Analyze cloud storage and Admin Console activity logs *(via Google Workspace audit logs: drive sharing, Customer Takeout, Alert Center)* → Mass data exfiltration via bulk file sharing to attacker email and direct downloads; search for domain-wide Customer Takeout export (event.type = 'CUSTOMER_TAKEOUT_CREATED'); enumerate Alert Center notifications deleted for antiforensics [0ca7f638e6a0b164].
3. **Post-compromise Super Admin activity** → Audit Admin Console queries and email audit log access *(via Admin Console security investigation logs, email audit logs)* → Threat actor reconnaissance of defensive visibility: check for queries to security investigation tools, email audit logs, or admin activity logs by compromised account to assess what defenders can see [0ca7f638e6a0b164].
4. **OAuth grants and email access** → Enumerate OAuth application permissions *(via Google Workspace OAuth audit logs)* → Check for OAuth grants with broad mail scopes (mail.read, mail.readwrite) to unapproved native email clients (Thunderbird, eM Client) or external services (Proton Mail), enabling persistent email collection beyond session revocation [0ca7f638e6a0b164].
5. **Stolen organizational data analysis** → Catalog exfiltrated data types *(via Cloud storage audit logs, file access logs)* → Employee directories, email archives, resumes, organizational rosters, event schedules, credentials/secrets stored in documents—this data enables downstream operational chaining [0ca7f638e6a0b164].
6. **Monitor for downstream targeting (operational chaining detection)** → Correlate phishing URL parameters and impersonation pretexts in subsequent intrusions *(via VirusTotal submissions, encrypted messaging app records, phishing redirector URLs)* → COLD RELIC redirector URL query parameter referenced first victim organization; threat actor impersonated first victim's employee to approach second organization via encrypted messaging. Search threat intel platforms for phishing URLs containing your org name, employee names, or partner references [0ca7f638e6a0b164].
7. **Federated authentication compromise (second victim)** → Analyze federated authentication logs *(via Microsoft Entra ID authentication logs, Google Workspace SSO logs)* → Phishing captured Entra ID credentials and tokens; COLD RELIC registered rogue MFA device in SSO solution and accessed Google Workspace via federated auth, downloading bulk cloud drive files [0ca7f638e6a0b164].
8. **Post-compromise encrypted messaging account** → Monitor profile changes in encrypted messaging application *(via Encrypted messaging app metadata)* → Threat actor changed compromised account profile name to completely new persona, likely for continued targeting of organizations in same professional circles [0ca7f638e6a0b164].

## Detection ideas
```query
# Google Workspace Mandiant Frontline Threats rule pack (rule names from post; actual logic not provided)
Google Workspace Successful MFA Fatigue Attack
Google Workspace Customer Takeout Initiated
Google Workspace Alert Center Alert Deletion
Google Workspace Directory User List Download
Google Workspace Drive Bulk External or Freemail File Sharing
Google Workspace Device or Passkey Enrollment Following MFA Fatigue
Google Workspace OAuth Broad Mail Scope Granted to Unapproved Client
```
```heuristic
MFA fatigue detection: Alert on 3+ sequential MFA push notifications to the same account within 5 minutes followed by successful authentication, especially for Super Admin or privileged accounts. Requires correlation of MFA challenge events with authentication success [0ca7f638e6a0b164].
```
```heuristic
Residential proxy detection: Alert when authentication originates from residential proxy ASN (e.g., AS5650, AS20115) or residential ISP, especially for privileged accounts. Enrich authentication logs with residential proxy and VPN IP reputation feeds. Flag sudden ASN shifts for administrative accounts. COLD RELIC selects proxies near victim geo to evade impossible travel rules [0ca7f638e6a0b164].
```
```heuristic
Persistence establishment post-MFA fatigue: Alert on new MFA device, passkey, or backup code registration within 24 hours of successful authentication following multiple failed MFA attempts or for accounts that haven't registered devices recently. High-fidelity for privileged accounts [0ca7f638e6a0b164].
```
```query
# Google Workspace Customer Takeout detection (reconstructed from card)
event.type = "CUSTOMER_TAKEOUT_CREATED" AND actor.email != <approved_admin_list>
# Customer Takeout is admin-level tenant-wide export; extremely rare in most environments and high-severity
```
```heuristic
Mass exfiltration via bulk file sharing: Alert on bulk file sharing operations (50+ files shared within 1 hour) to external email domains, especially freemail providers (gmail.com, protonmail.com) from accounts that haven't historically performed such operations. Requires baseline of normal sharing behavior per user [0ca7f638e6a0b164].
```
```heuristic
Antiforensics via Alert Center deletion: Alert on Alert Center notification deletion events, especially multiple deletions within short timeframe or deletions of security-related alerts (e.g., suspicious login, account takeover). Very low false-positive rate as legitimate deletion of security alerts is rare [0ca7f638e6a0b164].
```
```heuristic
OAuth-based persistent email collection: Alert on OAuth application grants with mail.read or mail.readwrite scopes to unapproved native desktop email clients (e.g., Thunderbird) or external mail services. Requires approved application whitelist [0ca7f638e6a0b164].
```
```heuristic
Threat actor reconnaissance of defensive visibility: Alert on Admin Console queries to security investigation tools, email audit logs, or admin activity logs by non-security personnel or from unusual source IPs/devices. Requires role-based baseline [0ca7f638e6a0b164].
```
```heuristic
Targeted credential/secret collection: Alert on cloud storage searches or access patterns containing keywords: 'password', 'credentials', 'roster', '.pst', 'personnel', 'archive', especially when combined with bulk download activity. Requires DLP and search query logging [0ca7f638e6a0b164].
```
```heuristic
Cross-cloud compromise pattern (Entra ID -> Google Workspace): Alert on successful authentication to federated SSO account from new device or location, followed within 24 hours by bulk cloud storage downloads (e.g., 100+ files) or broad file/folder access pattern. Requires correlation across federated auth and cloud storage logs [0ca7f638e6a0b164].
```
```heuristic
Operational chaining detection: Monitor phishing URL parameters (especially 'ref=' or 'file=' values) submitted to threat intel platforms (VirusTotal) for references to your organization's name, employee names, or partners—this indicates you may be a downstream target of a prior compromise [0ca7f638e6a0b164].
```

## Pitfalls
- MFA fatigue detection requires correlating challenge volume with eventual success: alert on 3+ MFA pushes within 5 minutes followed by authentication, then automatically flag any device/passkey registration within 24 hours of that auth event—the second alert is higher fidelity [0ca7f638e6a0b164].
- Customer Takeout / tenant-wide data export APIs are extremely rare in legitimate use; event.type = 'CUSTOMER_TAKEOUT_CREATED' should trigger immediate investigation and can be disabled at the org level to harden posture [0ca7f638e6a0b164].
- Residential proxy detection requires ASN enrichment at auth time: baseline which ASNs your privileged accounts normally use, then alert on sudden shifts to consumer ISPs (AS5650, AS20115) or residential proxy services—COLD RELIC selects proxies near victim geo to evade impossible travel rules [0ca7f638e6a0b164].
- Password reset without session/OAuth revocation is insufficient remediation: incident response playbooks must include revoking all active sessions, refresh tokens, OAuth grants, passkeys, backup codes, and MFA devices—verify revocation in audit logs, not just the reset action. Passkeys persist specifically across session revocation attempts, not just password resets [0ca7f638e6a0b164].
- Alert Center or security notification deletion is a high-fidelity antiforensics indicator with minimal false positives; monitor Admin Console audit logs for deletion of security-related alerts, especially by accounts that don't have SOC responsibilities [0ca7f638e6a0b164].
- OAuth grants with mail.read/readwrite scopes to unapproved native clients (Thunderbird, eM Client) or external services (Proton Mail) enable persistent exfiltration beyond the session; maintain an approved application whitelist and alert on deviations for privileged accounts [0ca7f638e6a0b164].
- Operational chaining detection: stolen organizational rosters and relationship context from one compromise enable impersonation pretexts for downstream targets. Monitor threat intel platforms for phishing URLs with query parameters referencing your organization—this is an earlier detection point than waiting for direct targeting [0ca7f638e6a0b164].
- Encrypted messaging impersonation is hard to detect at the platform level; focus on detecting the follow-on phishing (credential capture, federated SSO compromise) and correlating impersonation pretext accuracy with prior data theft [0ca7f638e6a0b164].
- Admin Console security investigation log queries by compromised accounts indicate threat actor reconnaissance of defensive visibility—this is a distinct behavioral indicator that precedes antiforensics (alert deletion) [0ca7f638e6a0b164].
- OAuth-based email sync to external clients is a separate persistence vector beyond device registration—query Google Workspace OAuth audit logs for broad mail scope grants to unfamiliar client IDs, not just device enrollment events [0ca7f638e6a0b164].

## Sources
- 0ca7f638e6a0b164-hunter: https://cloud.google.com/blog/topics/threat-intelligence/cold-relic-a-case-study-in-impersonation-and-compromise/