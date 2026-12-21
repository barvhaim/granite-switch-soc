---
agent: hunter
version: 1
updated: '2026-12-15'
last_confirmed: '2026-12-15'
sources: 1
claims: 40
single_source_claims: 31
uncited_claims: 9
confidence: low
from_proposal: 20261209-172904.json
---

# Infostealer-exposed credentials used for mass email campaigns and account abuse

## When it applies
- Threat actors use credentials harvested by infostealers (Vidar, Redline, etc.) and aggregated in databases (Hudson Rock, AlienTXTBASE, HIBP) to send mass phishing, threats, or scams years after initial exposure [a14cc5d40173e68f].
- Compromised institutional accounts (university, government, corporate) with high sender reputation used to bypass email filtering and reach thousands of recipients [a14cc5d40173e68f].
- Credentials remain weaponizable for extended periods (1-5+ years) due to lack of remediation after exposure in breach databases [a14cc5d40173e68f].

## Triage signals
- Sudden high-volume email sending (100+ messages in 1 hour) from institutional accounts (.edu, .gov, .ac domains) to unexpected recipient patterns (schools, general public, unrelated sectors) [a14cc5d40173e68f].
- Email account appears in infostealer databases (Hudson Rock, AlienTXTBASE, HIBP) with exposure date months or years before abuse [a14cc5d40173e68f].
- Password reuse across multiple services visible in infostealer logs (same password used for email, cloud services, VPN) [a14cc5d40173e68f].
- Risky sign-in events (Entra ID risk detection, impossible travel, new device/location) followed by mass-mailing activity within 1 hour [a14cc5d40173e68f].
- Institution reports account sending 'large volume of mail' or high bounce rates before suspension [a14cc5d40173e68f].
- Mass emails with threatening content (bomb threats, extortion) or scam content (lottery, financial offers) signed with fake identities [a14cc5d40173e68f].

## Investigation path (ordered)
1. **Mass-mailing incident or threat email received** → Email header analysis and sender identification *(via Email security gateway logs, recipient reports)* → Extract sender email address, sending IP, authentication results (SPF/DKIM/DMARC), message volume and recipient count. For the November 2026 school bomb-threat case: two university addresses identified sending to 6,000+ Italian schools and 300+ Northern Ireland schools [a14cc5d40173e68f].
2. **Compromised sender address identified** → Query stolen credential databases *(via Hudson Rock API, HIBP API, commercial infostealer feeds)* → Check if sender address appears in infostealer logs. Record exposure date, infostealer family, associated credentials, and password reuse patterns. Egyptian university account found in Vidar log from October 2021 (5+ years old); Taiwanese university account in AlienTXTBASE dated 1+ year before abuse [a14cc5d40173e68f].
3. **Infostealer log analysis** → Review credential reuse and exposure scope *(via Infostealer log parsing, password pattern analysis)* → Enumerate all credentials in the same log (browser saved passwords, service accounts, tokens). Egyptian account had 112 saved credentials with 20 using the university address including two Microsoft sign-in credentials. Check for password reuse across services [a14cc5d40173e68f].
4. **Authentication timeline reconstruction** → Correlate abuse window with authentication logs *(via Entra ID sign-in logs, mail server auth logs)* → Identify when compromised credentials were first used for malicious activity, source IPs/locations, devices, authentication methods. Check for MFA enrollment status and whether MFA was bypassed via stolen tokens [a14cc5d40173e68f].
5. **Email sending pattern analysis** → Characterize abuse behavior *(via Email gateway logs, mailbox audit logs)* → Measure email volume, recipient diversity, subject/content patterns, sending rate. Da-Yeh University reported 'large volume of mail' before suspension. Check for mailbox rules, forwarding, application permissions added during abuse window [a14cc5d40173e68f].
6. **Remediation validation** → Assess whether account was properly secured after exposure *(via IAM audit logs, password history)* → Check if password was reset after exposure date, whether MFA was enabled, if active sessions/tokens were revoked. Both accounts in the case had credentials exposed 1-5+ years before weaponization with no remediation [a14cc5d40173e68f].
7. **Blast radius assessment** → Hunt for other at-risk accounts from same infostealer log *(via Infostealer database queries, organizational email inventory)* → Query organizational domain in breach databases to find other exposed accounts. Check password reuse within same infostealer log—accounts with same password are at equal risk [a14cc5d40173e68f].
8. **Historical abuse search** → Check for prior malicious use of same credentials *(via Email logs, authentication logs, SIEM historical data)* → Look for earlier anomalies in sending patterns, sign-ins from unexpected locations, or low-volume testing before mass campaign. Actors may test credentials before large-scale abuse [a14cc5d40173e68f].

## Detection ideas
- **KQL (reconstructed)**: Detects sudden large volume of emails from institutional accounts. Baseline normal sending patterns first—universities send newsletters, automated notifications. Tune thresholds based on typical institutional email volume. Taiwanese university caught abuse via 'large volume of mail' detection [a14cc5d40173e68f].
```kql
// Hunt for mass-mailing from educational and government accounts
EmailEvents
| where SenderFromAddress has "@" and (SenderFromAddress endswith ".edu" or SenderFromAddress endswith ".ac" or SenderFromAddress endswith ".gov")
| summarize EmailCount=count(), UniqueRecipients=dcount(RecipientEmailAddress), RecipientDomains=make_set(RecipientDomain, 20) by SenderFromAddress, bin(Timestamp, 1h)
| where EmailCount > 100 and UniqueRecipients > 50
| where array_length(RecipientDomains) > 10
| order by EmailCount desc
```
- **KQL (reconstructed)**: Correlates risky sign-ins with subsequent mass-mailing. Requires Entra ID Protection. Catches compromised account usage if risk detection is working. High signal when risk detection + volume spike within 1 hour [a14cc5d40173e68f].
```kql
// Correlate risky sign-ins to institutional accounts with mass-mailing
AADSignInLogs
| where UserPrincipalName has "@" and (UserPrincipalName endswith ".edu" or UserPrincipalName endswith ".ac" or UserPrincipalName endswith ".gov")
| where RiskLevelDuringSignIn in ("high", "medium") or RiskState == "atRisk"
| where ResultType == "0" // Successful sign-in
| project TimeGenerated, UserPrincipalName, IPAddress, Location, DeviceDetail, RiskLevelDuringSignIn, RiskEventTypes
| join kind=inner (
    EmailEvents
    | where TimeGenerated > ago(2h)
    | summarize EmailsSent=count(), RecipientCount=dcount(RecipientEmailAddress) by SenderFromAddress
    | where EmailsSent > 50
) on $left.UserPrincipalName == $right.SenderFromAddress
| where datetime_diff('minute', EmailEvents.TimeGenerated, AADSignInLogs.TimeGenerated) < 60
| project TimeGenerated, UserPrincipalName, IPAddress, Location, RiskLevelDuringSignIn, EmailsSent, RecipientCount
```
- **Heuristic (reconstructed)**: Preventive control, not reactive detection. Regular organizational account checks against breach databases would have caught Egyptian account 5+ years before abuse. Automate quarterly at minimum for email-enabled and privileged accounts [a14cc5d40173e68f].
```heuristic
Cross-reference organizational email accounts against Have I Been Pwned API, Hudson Rock data feeds, or commercial infostealer databases quarterly. For any account found in breach/infostealer databases: (1) Force password reset through trusted out-of-band channel (not email), (2) Revoke all active sessions, refresh tokens, and app passwords immediately, (3) Review mailbox rules, forwarding settings, and application permissions for unauthorized changes, (4) Alert SOC if account has sent any emails since exposure date in database, (5) Verify MFA enrollment and enforce if not present, (6) Document remediation in IAM audit log. Prioritize high-privilege accounts, shared accounts, and service accounts in quarterly sweep.
```
- **Sigma (reconstructed)**: Generic hunt for mass-sending from institutional domains. High FP from legitimate bulk communications—baseline each institution's normal newsletter, notification, and announcement patterns first. Focus on accounts that have never sent bulk mail before suddenly spiking [a14cc5d40173e68f].
```sigma
title: Mass Email Sending from Compromised Institutional Account
status: experimental
logsource:
  product: microsoft365
  service: exchange
detection:
  selection:
    operation: Send
    sender_domain|endswith:
      - '.edu'
      - '.ac.uk'
      - '.edu.tw'
      - '.edu.eg'
      - '.gov'
      - '.ac.in'
  timeframe: 1h
  condition: selection | count(by sender) > 100
falsepositives:
  - Legitimate institutional newsletters and announcements
  - Automated notification systems
  - Alumni relations bulk mailings
level: medium
```
- **Heuristic (reconstructed)**: Focuses on accounts with no historical bulk-send behavior. Harder to false-positive than absolute thresholds. Requires email sending baseline per account over 30-90 days [a14cc5d40173e68f].
```heuristic
Alert when institutional email account sends >50 messages in 1 hour to >10 unique recipient domains AND account has not sent >20 messages in any single hour over prior 90 days. This catches accounts whose behavior radically changes (from zero/low bulk to high bulk), indicating compromise. Exclude known newsletter accounts, automated systems, and administrative communications by maintaining allowlist of legitimate bulk senders.
```

## Pitfalls
- Password reset alone is insufficient remediation for compromised accounts—also revoke all active sessions, refresh tokens, app passwords, review mailbox rules/forwarding, and check application permissions. Stolen tokens bypass new passwords [a14cc5d40173e68f].
- Infostealer-exposed credentials remain weaponizable for years if not remediated. Egyptian university account was exposed in October 2021 Vidar log but not abused until November 2026 (5+ years). Threat actors curate credential databases and test/sell access over time—exposure does not mean immediate abuse [a14cc5d40173e68f].
- When hunting for compromised account usage, filter for accounts that have never sent bulk mail before suddenly sending high volumes to diverse recipient domains. Absolute threshold rules (>100 emails/hour) produce noise from legitimate newsletters; behavioral change detection (compare to 90-day baseline) is higher fidelity [a14cc5d40173e68f].
- Correlate Entra ID risk detections with outbound email volume spikes within 1 hour. Risky sign-in followed by 100+ emails is strong indicator of compromise, not legitimate use. Without correlation, each signal alone is too noisy [a14cc5d40173e68f].
- Educational institutions are soft targets: lack EDR on student/alumni devices, long credential lifetimes (accounts remain active years after graduation), often no MFA enforcement, high sender reputation. Prioritize monitoring .edu/.ac accounts for unusual sending patterns even if they appear low-privilege [a14cc5d40173e68f].
- Initial compromise (infostealer infection) happened years before weaponization. Detection must span both collection phase (EDR catching Vidar/Redline on endpoints) and abuse phase (email telemetry for bulk sending). One without the other leaves gaps—catch the infection early or catch the abuse quickly [a14cc5d40173e68f].
- Check sender addresses directly against Hudson Rock API and HIBP during email investigation triage, not just as post-mortem step. The November 2026 case was solved by querying sender addresses in infostealer databases, revealing 1-5 year old exposure. Make this a standard triage pivot [a14cc5d40173e68f].
- Query infostealer logs for password reuse patterns within the same log (same password across multiple services) to estimate blast radius. If one account is compromised via credential reuse, other accounts in the same log with the same password are equally at risk. Egyptian account had 112 credentials in the Vidar log with 20 using the university address—all 20 are at-risk [a14cc5d40173e68f].
- AlienTXTBASE was added to HIBP in February 2025. When you see this database in breach notifications, cross-reference timeline—organizations had time to act on warnings before weaponization if the breach was added to HIBP months before abuse. Check if breach notification was sent and whether organization responded [a14cc5d40173e68f].

## Sources
- a14cc5d40173e68f-hunter: https://securityaffairs.com/202941/security/the-school-bomb-threats-came-from-accounts-already-in-stolen-data.html
