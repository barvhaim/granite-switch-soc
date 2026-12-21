---
agent: hunter
version: 1
updated: '2026-12-15'
last_confirmed: '2026-12-15'
sources: 1
claims: 37
single_source_claims: 31
uncited_claims: 6
confidence: low
from_proposal: 20261212-052455.json
---

# Nation-state spear-phishing campaigns targeting democratic institutions, politicians, and civil society (multi-year credential harvesting)

## When it applies
- Multi-year sustained spear-phishing campaigns targeting parliamentarians, journalists, think tanks, NGOs, and civil society organizations involved in democratic processes [9b528774ba450c07].
- Credential harvesting followed by selective document leaking timed to political events or elections [9b528774ba450c07].
- Threat actors assessed as state-sponsored intelligence services (e.g., FSB Centre 18 / Star Blizzard) with political interference objectives [9b528774ba450c07].
- Victims include individuals with access to sensitive policy documents, trade negotiations, or democratic institution communications [9b528774ba450c07].

## Triage signals
- Authentication anomalies for high-risk accounts (parliamentarians, journalists, NGO leadership, think tank staff): new geolocations, impossible travel, MFA challenges or fallback method abuse within 24 hours of email security alerts [9b528774ba450c07].
- Spear-phishing emails impersonating trusted contacts, government entities, or legitimate services with credential harvesting pages mimicking Office 365, Gmail, or SSO portals [9b528774ba450c07].
- URL domains using typosquatting or homograph attacks to mimic legitimate government, media, or institutional domains [9b528774ba450c07].
- Accounts without MFA in high-risk roles (elected officials, policy staff, democracy-focused NGO personnel, journalists covering government) [9b528774ba450c07].
- Bulk downloads from accounts with access to sensitive policy or political materials, especially around election periods [9b528774ba450c07].
- Compromises tied to subsequent selective document leaks to media or public forums timed to elections or major policy debates [9b528774ba450c07].

## Investigation path (ordered)
1. **High-risk user authentication anomaly alert** → Correlate with email security events *(via Email gateway logs, authentication logs)* → Identify phishing emails with credential-harvesting links sent within 24 hours before suspicious authentication. Record email sender, link domain, and landing page URL [9b528774ba450c07].
2. **Phishing email identified** → User activity timeline reconstruction *(via Browser history, email logs, authentication records)* → Determine if user clicked phishing link, entered credentials on fake page, and whether subsequent authentication from new device/location/IP occurred [9b528774ba450c07].
3. **Compromised account confirmed** → Scope of access and lateral movement *(via Mailbox access logs, file server audit logs, cloud activity logs)* → Check for MailItemsAccessed events (> 200 items or > 3 mailboxes in 15 minutes), bulk document downloads, forwarding rule creation, or access to other users' accounts. Prioritize documents related to policy, trade negotiations, or election materials [9b528774ba450c07].
4. **Document access or exfiltration detected** → Timeline correlation with public leaks *(via OSINT, media monitoring)* → Check if accessed documents later appeared in public leaks, media reports, or forum posts. Record leak publication date and outlet to establish attacker objective (selective leaking vs. broad espionage) [9b528774ba450c07].
5. **Multi-victim pattern analysis** → Cross-organization targeting patterns *(via Threat intelligence, historical logs across victims)* → Identify common phishing infrastructure (domains, IPs), lure themes, or timing patterns across multiple victims in same sector (e.g., parliamentarians from multiple parties, journalists covering specific topics). This establishes campaign scope and actor persistence [9b528774ba450c07].
6. **Historical compromise review** → Retrospective attribution for past incidents *(via Preserved authentication logs, file access records for 2+ years)* → For high-profile document leaks with unclear source (e.g., 2019 UK-US trade documents, Institute for Statecraft 2018 breach), check if authentication and file-access logs from suspected compromise window still exist. Correlate with known attacker infrastructure or TTPs [9b528774ba450c07].
7. **Credential and device forensics** → Determine persistence mechanisms *(via Device logs, browser extensions, email forwarding rules, OAuth grants)* → Check for persistent access methods: forwarding rules, OAuth app grants to attacker-controlled apps, browser cookie theft, or second-factor device enrollment [9b528774ba450c07].
8. **Organizational defense posture** → Exposure hunting for similar high-risk accounts *(via Identity logs, MFA enrollment records)* → Identify all accounts matching high-risk profiles (politicians, journalists, policy staff, NGO leadership) without MFA or with single-factor authentication in past 30 days. Prioritize for immediate MFA enrollment and security awareness training [9b528774ba450c07].

## Detection ideas
- **heuristic (reconstructed from card)**: Monitor for authentication attempts to high-value accounts (parliamentarians, journalists, think tank staff, NGO leadership) from: (1) New geolocation patterns inconsistent with user baseline, (2) Impossible travel scenarios (successive logins from geographically distant locations), (3) Access following suspicious email engagement (link clicks or attachment opens), (4) Failed MFA challenges or fallback authentication method abuse. Escalate when target profile matches democratic institution roles and authentication anomaly occurs within 24 hours of phishing email indicators. High false positive potential from legitimate international travel; requires baseline establishment per user. Most effective when correlated with email security events [9b528774ba450c07].
- **heuristic (reconstructed from card)**: Detect spear-phishing targeting high-risk individuals: (1) Emails impersonating trusted contacts, government entities, or legitimate services, (2) URL domains using typosquatting or homograph attacks mimicking legitimate government, media, or institutional domains, (3) Credential harvesting pages designed to mimic Office 365, Gmail, or government SSO portals, (4) Emails to parliamentarians, journalists, academics, NGO staff with links to external authentication pages. Correlate with threat intelligence feeds for known attacker infrastructure and phishing kit fingerprints. Requires email gateway with URL reputation and sender authentication analysis. False positives will occur with legitimate password reset flows; whitelist known-good reset domains [9b528774ba450c07].
- **kql (reconstructed from card, exposure hunt)**: Identify accounts without MFA that match high-risk profiles. Adjust JobTitle and Department filters to match your organization's taxonomy. Run monthly and engage identity team to enforce MFA for identified accounts [9b528774ba450c07].
```kql
// Hunt for accounts without MFA that match high-risk profiles
AADSignInLogs
| where TimeGenerated > ago(30d)
| where ResultType == 0  // Successful sign-in
| where AuthenticationRequirement == "singleFactorAuthentication"
| join kind=inner (
    IdentityInfo
    | where JobTitle contains_any ("MP", "Minister", "Journalist", "Director", "Policy", "Parliament")
    or Department contains_any ("Parliament", "Government", "Media", "Think Tank", "NGO")
) on $left.UserPrincipalName == $right.AccountUPN
| summarize SingleFactorLogins=count(), UniqueLocations=dcount(Location), Countries=make_set(Location) by UserPrincipalName, JobTitle
| where SingleFactorLogins > 0
| project UserPrincipalName, JobTitle, SingleFactorLogins, UniqueLocations, Countries
```
- **kql (reconstructed)**: Hunt for bulk mailbox access or document downloads from high-risk accounts. Tune thresholds based on user baseline (legitimate researchers or policy staff may access many items, but 200 in 15 minutes is anomalous). Correlate with authentication events showing new device/location [9b528774ba450c07].
```kql
// Hunt for bulk mailbox/document access from high-risk accounts
let HighRiskUsers = IdentityInfo
| where JobTitle contains_any ("MP", "Minister", "Journalist", "Director", "Policy", "Parliament")
    or Department contains_any ("Parliament", "Government", "Media", "Think Tank", "NGO")
| project AccountUPN;
CloudAppEvents
| where TimeGenerated > ago(30d)
| where ActionType in ("MailItemsAccessed", "FileAccessed", "FileDownloaded")
| where AccountObjectId in (HighRiskUsers)
| summarize ItemCount=count(), UniqueMailboxes=dcount(ObjectId), FirstAccess=min(TimeGenerated), LastAccess=max(TimeGenerated) by AccountObjectId, AccountDisplayName, bin(TimeGenerated, 15m)
| where ItemCount > 200 or UniqueMailboxes > 3
| project TimeGenerated, AccountDisplayName, ItemCount, UniqueMailboxes, FirstAccess, LastAccess
```
- **sigma (reconstructed)**: Detect authentication to high-risk accounts from unexpected geolocations or impossible travel. Requires AAD/Azure sign-in logs with location data. Tune by defining baseline countries per user. Expect FPs from legitimate international travel; pair with email alerts [9b528774ba450c07].
```sigma
title: High-Risk Account Authentication from Unexpected Geolocation
status: experimental
logsource:
  product: azure
  service: signinlogs
detection:
  selection:
    ResultType: 0
    UserType: Member
  high_risk_users:
    UserPrincipalName|contains:
      - '@parliament.'
      - '@gov.'
      - 'minister'
      - 'mp-'
  time_window: 1h
  condition: selection and high_risk_users
falsepositives:
  - Legitimate international travel by parliamentarians or journalists
  - VPN usage
level: medium
```

## Pitfalls
- When hunting nation-state spear-phishing campaigns, start with authentication logs for accounts in high-risk roles (parliamentarians, journalists, think tank staff, NGO leaders) and look for MFA gaps, new device registrations, and geographic anomalies within 24 hours of email security alerts. Single authentication events alone are too noisy; correlation with phishing email is the key signal [9b528774ba450c07].
- Attribution to specific intelligence service units (FSB Centre 18, Centre 16, etc.) emerges from multi-year pattern analysis across victim profiles and operational goals, not from single technical indicators. Correlate targeting priorities (which sectors, which countries, which timing around political events) with geopolitical objectives. Do not assert actor identity based solely on TTP overlap [9b528774ba450c07].
- Selective document leaking after compromise is a distinct post-exploitation phase requiring monitoring for bulk downloads from accounts with access to sensitive policy or political materials, especially around election periods. Standard DLP or insider-threat rules may not flag this because the account owner is legitimate—the access pattern and timing are the signals [9b528774ba450c07].
- Credential phishing detection for sophisticated actors requires baselining legitimate authentication patterns per high-risk user first. Impossible travel and new geolocation alone generate too many false positives from legitimate international work, conferences, or VPN use. Tune alerts by user role and correlate with email security events [9b528774ba450c07].
- For leak-related investigations, retrospective attribution connecting the compromise to leaked material requires preserving authentication logs and file access records for extended periods (2+ years based on the UK-US trade documents case). Standard 90-day log retention is insufficient for multi-year campaigns [9b528774ba450c07].
- Exposure hunting for accounts without MFA should prioritize roles with democratic process involvement (elected officials, policy staff, journalists covering government, election administration, NGO personnel focused on democracy) over generic risk scoring. Generic privilege-based scoring will miss high-value political targets with low IT privileges [9b528774ba450c07].
- When hunting for political interference campaigns, look for multi-year sustained targeting of specific sectors (parliamentarians across parties, democracy-focused NGOs, journalists covering specific topics) rather than opportunistic mass campaigns. The persistence and sector focus are the detection opportunities; individual phishing emails look identical to commodity phishing [9b528774ba450c07].
- Always locate and parse the full joint advisory document for technical IOCs beyond the press release. Public announcements summarize; advisories contain infrastructure indicators (domains, IPs, email addresses) actionable for retrospective hunting [9b528774ba450c07].

## Sources
- 9b528774ba450c07-hunter: https://www.ncsc.gov.uk/news/uk-and-allies-expose-cyber-campaign-attempted-political-interference
