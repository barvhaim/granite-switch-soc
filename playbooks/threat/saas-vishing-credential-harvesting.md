---
agent: threat
version: 1
updated: '2026-12-15'
last_confirmed: '2026-12-15'
sources: 1
claims: 93
single_source_claims: 26
uncited_claims: 67
confidence: low
from_proposal: 20261210-134320.json
---

# SaaS compromise via vishing, credential harvesting, and OAuth abuse (ShinyHunters pattern)

## When it applies
- Social engineering campaigns where attackers impersonate IT staff via phone calls directing employees to credential harvesting sites.
- Incidents involving compromised SSO/Okta accounts followed by multi-platform SaaS data theft (SharePoint, Salesforce, DocuSign, Google Workspace, Slack).
- OAuth abuse investigations where malicious add-ons (ToogleBox Recall, similar) are installed to delete security notifications.
- Extortion campaigns where threat actors exfiltrate SaaS data and demand payment with escalation tactics (DDoS, employee harassment).
- ShinyHunters-branded operations (UNC6240, UNC6661, UNC6671) or similar SaaS-focused extortion groups.

## Triage signals
- Phone calls or Teams/Slack messages from external sources impersonating IT staff claiming MFA updates or password resets, directing employees to sites with formats like `<companyname>sso.com`, `<companyname>internal.com`, or `<companyname>-okta.com`. [999d3d9aa96952dd]
- New MFA device registrations within 15 minutes of authentication from VPN/proxy services (Mullvad, Oxylabs, NetNut, 9Proxy, Infatica, nsocks) or unusual geographic locations. [999d3d9aa96952dd]
- ToogleBox Recall OAuth add-on authorization in Google Workspace logs immediately following new MFA enrollment, especially when correlated with email deletion events for Okta/MFA notification subjects. [999d3d9aa96952dd]
- PowerShell User-Agent strings in SharePoint FileDownloaded/FileAccessed events (e.g., `Mozilla/5.0 (Windows NT; Windows NT 10.0; en-US) WindowsPowerShell/5.1.20348.4294`) indicating programmatic bulk exfiltration. [999d3d9aa96952dd]
- SearchQueryPerformed events in SharePoint/OneDrive logs with high-value keywords: `poc`, `confidential`, `internal`, `proposal`, `salesforce`, `vpn`, `password`, `credentials`. [999d3d9aa96952dd]
- Bulk file downloads from SharePoint/OneDrive: 50+ unique files with 3+ different extensions (doc, docx, xls, xlsx, ppt, pptx, pdf) within 5-minute windows. [999d3d9aa96952dd]
- Deletion of MFA enrollment notification emails (subjects containing `new MFA`, `multi-factor`, `security method enrolled`, `2FA`, `device registered`, `factor added`) within minutes of receipt. [999d3d9aa96952dd]
- Authentication patterns from Poland ASN 201814, combined with `Geny Mobile` user-agent strings. [999d3d9aa96952dd]
- Outbound phishing emails sent from compromised accounts to cryptocurrency company contacts, followed by deletion of sent items. [999d3d9aa96952dd]
- Extortion emails with Tox IDs, Limewire-hosted proof samples, and ShinyHunters branding, escalating to DDoS attacks or employee harassment. [999d3d9aa96952dd]

## Investigation path
1. **When employees report suspicious IT calls or messages, immediately correlate with authentication logs and credential harvesting domains.** Pull:
   - Phone system CDR (Call Detail Records) or Teams/Slack external collaboration logs for calls/chats from external tenants with IT/support/admin display names.
   - Authentication logs (Okta, Azure AD, Google Workspace) for logins within 1 hour of reported calls.
   - Newly registered domains matching victim organization name patterns (`<company>sso.com`, `<company>internal.com`) via certificate transparency logs, WHOIS, or domain monitoring feeds.
   [999d3d9aa96952dd]
2. **Reconstruct the credential capture and MFA bypass chain.** Check:
   - Credential harvesting site registration: query domain registration data for NICENIC or Tucows registrations matching victim-branded patterns.
   - MFA code capture timing: correlate vishing call timestamps with MFA push notifications or SMS delivery in authentication logs.
   - Real-time MFA code usage: check if stolen MFA codes were used within seconds of generation (indicating attacker on the phone with victim).
   [999d3d9aa96952dd]
3. **Identify OAuth abuse and notification deletion.** Query:
   - Google Workspace audit logs for ToogleBox Recall OAuth authorizations (event type `USER_RESOURCE_ACCESS`, product event type `authorize`) within 15 minutes of new MFA device registration.
   - Office 365 audit logs for email deletion events (`SoftDelete`, `HardDelete`, `MoveToDeletedItems`) targeting MFA enrollment notifications from Okta, with subjects matching patterns like `security method enrolled`, `new device registered`, `2FA added`.
   - Timing correlation: ToogleBox Recall authorization → MFA enrollment email → deletion event within 5-15 minutes is high-confidence compromise indicator.
   [999d3d9aa96952dd]
4. **Hunt for programmatic SaaS data exfiltration.** Check:
   - **SharePoint/OneDrive bulk downloads:** Query Office 365 unified audit logs for `FileDownloaded` or `FileAccessed` events with PowerShell user-agent strings. Look for 50+ unique files with 3+ different extensions within 5-minute windows from single session ID.
   - **Salesforce PII access:** Query Salesforce login and event logs for unusual data export, report download, or bulk API operations from compromised SSO sessions.
   - **DocuSign envelope access:** Check DocuSign audit logs for envelope views, downloads, or recipient data access from unexpected IP addresses or user agents.
   - **Email collection:** Review Exchange audit logs for MailItemsAccessed, SendAs, or SearchMailbox operations from compromised accounts.
   [999d3d9aa96952dd]
5. **Analyze reconnaissance queries before exfiltration.** Pull SharePoint SearchQueryPerformed events and filter for high-value keywords:
   - Technical keywords: `vpn`, `password`, `credentials`, `api`, `token`, `ssh`, `rdp`, `certificate`.
   - Sensitive document keywords: `confidential`, `internal`, `proposal`, `contract`, `financial`, `poc`, `proof of concept`, `salesforce`.
   - Create per-user baselines for search terms; first-time high-value keyword searches from compromised accounts are tactical reconnaissance.
   [999d3d9aa96952dd]
6. **Trace commercial VPN/proxy infrastructure.** Correlate authentication events with network indicators:
   - VPN/proxy services: Mullvad, Oxylabs, NetNut, 9Proxy, Infatica, nsocks (match organization names in IP geolocation data).
   - ASN patterns: Poland ASN 201814 combined with `Geny Mobile` user-agent strings.
   - Cross-platform authentication: same IP or IP range authenticating to Okta, SharePoint, Salesforce, DocuSign within hours.
   [999d3d9aa96952dd]
7. **Investigate secondary targeting and lateral phishing.** When you find compromised email accounts sending outbound phishing:
   - Check sent items for emails to cryptocurrency company contacts, vendors, or external partners.
   - Look for sent-item deletion events within minutes of sending (indicator of cleanup to hide phishing activity).
   - Assess if secondary phishing is intelligence collection (targeting crypto companies for wallet information) or follow-on compromise attempts.
   [999d3d9aa96952dd]
8. **Correlate with extortion activity and ShinyHunters infrastructure.** Check:
   - Extortion emails received by victim organizations: look for Tox IDs, Limewire-hosted proof samples, ShinyHunters branding.
   - Data leak site (DLS) postings: search SHINYHUNTERS DLS for victim organization listings, hosted samples, ransom deadlines.
   - Escalation tactics: DDoS attacks against victim websites (check web server logs, CDN telemetry, DDoS mitigation logs) or employee harassment reports.
   [999d3d9aa96952dd]
9. **Attribute and cluster by operational separation.** Distinguish between:
   - **Initial access clusters (UNC6661, UNC6671):** Domain registration patterns (NICENIC vs. Tucows), vishing infrastructure, credential harvesting site hosting.
   - **Extortion cluster (UNC6240):** Tox IDs, ransom note templates, Limewire hosting, DLS contact emails (shinycorp@tutanota.com, shinygroup@onionmail.com).
   - Operational separation suggests division of labor between initial access providers and extortion operators, but infrastructure overlaps may reveal shared tooling or coordination.
   [999d3d9aa96952dd]
10. **Scope the full compromise across SaaS platforms.** For each compromised SSO account, enumerate all SaaS applications accessed:
    - Okta: query application assignments and authentication events for all apps accessed by compromised user.
    - Azure AD: query sign-in logs and OAuth grants for all cloud applications.
    - Google Workspace: query OAuth authorizations and app access logs.
    - For each accessed application, hunt for data access, download, export, or configuration change events.
    [999d3d9aa96952dd]

## Detection ideas
- Alert on newly registered domains matching victim organization name patterns (`<company>sso.com`, `<company>internal.com`, `<company>-okta.com`) via certificate transparency log monitoring, domain registration feeds, or DNS sinkhole queries. Add to threat feeds within 24 hours of detection. [999d3d9aa96952dd]
- Flag new MFA device registrations within 15 minutes of authentication from commercial VPN/proxy services (Mullvad, Oxylabs, NetNut, 9Proxy, Infatica, nsocks) or from Poland ASN 201814. Correlate with `Geny Mobile` user-agent strings. [999d3d9aa96952dd]
- Detect ToogleBox Recall OAuth authorizations in Google Workspace logs (event type `USER_RESOURCE_ACCESS`, product event type `authorize`, target resource name contains `ToogleBox Recall`) followed by email deletion events within 15 minutes. [999d3d9aa96952dd]
- Alert on PowerShell user-agent strings in SharePoint FileDownloaded/FileAccessed events (`WindowsPowerShell` in user-agent) combined with bulk download patterns (50+ files, 3+ extensions, 5-minute window). [999d3d9aa96952dd]
- Monitor SharePoint SearchQueryPerformed events for high-value keywords (`poc`, `confidential`, `internal`, `proposal`, `salesforce`, `vpn`, `password`, `credentials`, `api`, `token`). Create per-user baselines and alert on first-time searches or unusual keyword combinations. [999d3d9aa96952dd]
- Flag deletion of MFA enrollment notification emails (Office 365 audit log event types `SoftDelete`, `HardDelete`, `MoveToDeletedItems` with subjects containing `new MFA`, `multi-factor`, `security method enrolled`, `2FA`, `device registered`) within 15 minutes of new MFA device registration. [999d3d9aa96952dd]
- Alert on outbound emails to cryptocurrency company domains from non-sales/non-business-development users, especially when followed by sent-item deletion within 15 minutes. [999d3d9aa96952dd]
- Detect authentication to multiple SaaS platforms (Okta, SharePoint, Salesforce, DocuSign, Slack) from same IP or IP range within 1 hour, especially when IP is associated with commercial VPN/proxy services. [999d3d9aa96952dd]

## Response checks
- Immediately revoke all sessions and MFA devices for compromised accounts. Reset passwords and require re-enrollment of MFA devices with verified identities (in-person or via secure channel, not phone or email).
- Review and revoke all OAuth authorizations for compromised accounts. Prioritize ToogleBox Recall and any other add-ons/apps authorized within 24 hours of compromise.
- Rotate credentials for any service accounts, API keys, or tokens accessible from compromised user accounts or SaaS platforms.
- Review sent items and email forwarding rules for compromised accounts. Delete malicious outbound emails and disable forwarding rules created by attackers.
- Block attacker infrastructure at network perimeter: IP addresses from Poland ASN 201814, domains matching credential harvesting patterns, Limewire hosting infrastructure.
- Engage legal and communications teams early if data exfiltration is confirmed. ShinyHunters escalates quickly (DDoS, employee harassment) if victims do not respond.
- Implement phishing-resistant MFA (FIDO2, WebAuthn, passkeys) to prevent real-time MFA code capture via vishing. Push-based MFA and SMS are vulnerable to this attack.
- Review and restrict OAuth application authorization policies. Require admin approval for high-risk OAuth scopes (email deletion, file access, calendar access).
- Audit external collaboration policies for Teams, Slack, and similar platforms. Restrict external tenant communication or require approval for external calls/chats.
- Monitor data leak sites (SHINYHUNTERS DLS, common extortion forums) for victim organization postings. Engage with law enforcement and threat intelligence partners for takedown coordination.

## Pitfalls
- ToogleBox Recall OAuth authorization alone is not compromise evidence; it may be legitimately installed by users. The decisive signal is authorization within 15 minutes of new MFA enrollment from suspicious IP, followed by deletion of MFA notification emails. Correlate the full chain before escalating. [999d3d9aa96952dd]
- PowerShell user-agent strings in SharePoint logs may indicate legitimate automation (scheduled reports, backup scripts, admin tooling). Baseline normal automation in your environment by user, service account, and scheduled time windows. Alert on anomalies: new users, unusual times, or bulk download volumes exceeding baselines. [999d3d9aa96952dd]
- Commercial VPN/proxy services (Mullvad, Oxylabs, etc.) are used by legitimate remote workers, privacy-conscious employees, and security researchers. Do not block these services outright; use them as correlation signals combined with new MFA enrollment, OAuth abuse, or bulk download patterns. [999d3d9aa96952dd]
- Vishing calls directing victims to credential harvesting sites can bypass technical controls (email security gateways, DNS filtering) because the initial contact is voice-based. User education and incident reporting mechanisms are primary defenses; prioritize training on IT impersonation and vishing red flags. [999d3d9aa96952dd]
- Domain registration patterns (NICENIC for UNC6661, Tucows for UNC6671) suggest operational separation between initial access clusters, but absence of this pattern does not prove they are distinct groups. Treat as a clustering hypothesis; require infrastructure overlaps, Tox IDs, or extortion email addresses to confirm linkage to UNC6240. [999d3d9aa96952dd]
- `Geny Mobile` user-agent strings are mentioned as suspicious infrastructure fingerprints but no context is provided on what tool generates this string. Do not treat as definitive indicator alone; correlate with other signals (VPN/proxy services, Poland ASN, OAuth abuse). [999d3d9aa96952dd]
- Post-compromise secondary phishing (outbound emails to crypto companies) may target victims outside your organization. When you detect this, notify potential downstream victims and law enforcement; your compromised account may be part of a broader campaign. [999d3d9aa96952dd]
- Credential harvesting site takedowns can be slow (domain registrars, hosting providers have varied response times). Do not rely on takedowns alone; prioritize account remediation (credential rotation, session revocation, MFA re-enrollment) over infrastructure disruption. [999d3d9aa96952dd]

## Open questions
- What specific phishing kit or tooling is used to build the victim-branded credential harvesting sites with `<company>sso.com` patterns—is there a shared kit in underground markets, or custom development per victim?
- How do UNC6661/UNC6671 operators select which employees to call for vishing campaigns—do they scrape LinkedIn, purchase contact databases, compromise employee directories first, or use social engineering to gather internal phone lists?
- What is the financial split or operational relationship between initial access providers (UNC6661/UNC6671) and extortion operators (UNC6240)—are these distinct groups with affiliate relationships, or the same actors using operational security segmentation?
- What tool or emulator generates the `Geny Mobile` user-agent string, and why would attackers use it for SaaS access instead of spoofing common browser user agents?
- What tier 1-3 evidence (operational artifacts, infrastructure overlaps, timing, language, TTP uniqueness) justified the cluster split into UNC6661, UNC6671, and UNC6240 versus treating them as one group? What is the confidence level for each linkage?
- What proportion of targeted organizations had push-based MFA versus SMS-based MFA, and did success rates differ—this would inform the urgency of moving to FIDO2/passkeys and the effectiveness of real-time MFA code capture?
- What hosting provider is used for the DLS `SHINYHUNTERS`, and have any takedown attempts succeeded in disrupting ShinyHunters extortion operations? What is the typical uptime/downtime cycle?
- What is the typical dwell time between initial vishing compromise and first extortion contact—how much time do defenders have to detect and evict before data is stolen and extortion begins?
- Are there cryptocurrency wallets, payment processors, or money movement patterns associated with ShinyHunters extortion payments that could inform disruption strategies?
- What follow-on malware or access tools (beyond OAuth abuse and PowerShell downloads) have been observed in ShinyHunters campaigns—are there implants, webshells, or persistence mechanisms beyond compromised SSO accounts?

## Sources
- 999d3d9aa96952dd-threat: https://cloud.google.com/blog/topics/threat-intelligence/expansion-shinyhunters-saas-data-theft