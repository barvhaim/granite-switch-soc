---
agent: threat
version: 1
updated: '2026-12-15'
last_confirmed: '2026-12-15'
sources: 1
claims: 79
single_source_claims: 22
uncited_claims: 57
confidence: low
from_proposal: 20261114-000428.json
---

# Microsoft Teams external chat abuse with email bombing for IT impersonation and RMM deployment

## When it applies
- IT/help desk impersonation via Microsoft Teams external chat followed by remote access tool deployment.
- Email bombing (hundreds of subscription confirmations in minutes) correlated with Teams external contact.
- Incidents involving Quick Assist, AnyDesk, or ScreenConnect execution by non-IT staff.
- Ransomware investigations where initial access was via Teams external chat.

## Triage signals
- Teams external chat messages from newly created tenants (< 30 days) with IT/support/admin/helpdesk display names or tenant names. [db3fe23835dfea28]
- 30-40% of attack tenants use default onmicrosoft.com domains requiring no verification. [db3fe23835dfea28]
- Email bombing pattern: >100 newsletter/subscription confirmation emails arriving within 5-minute window, followed by Teams external chat within 30 minutes. [db3fe23835dfea28]
- Quick Assist execution by non-IT staff within 30 minutes of receiving Teams external chat. Quick Assist is built into Windows and requires no installation. [db3fe23835dfea28]
- AnyDesk or ScreenConnect deployment following Quick Assist session, indicating attacker persistence beyond initial session. [db3fe23835dfea28]
- PowerShell payload execution correlated with RMM tool activity. [db3fe23835dfea28]
- Multiple employees within same organization targeted in short time windows. [db3fe23835dfea28]

## Investigation path
1. **When Teams external chat from IT support persona is reported, immediately correlate with email activity.** Pull the victim's mailbox logs for the 30 minutes preceding the Teams contact. Look for email flooding: >100 messages from subscription/newsletter services arriving within a 5-minute window. The timing correlation (email bomb → Teams "help" offer minutes later) is a signature pattern. Arctic Wolf observed this in a significant number of the 400+ incidents. [db3fe23835dfea28]

2. **Extract sender tenant metadata from Teams logs.** Query OfficeActivity or Teams audit logs for:
   - External chat sender UPN and domain
   - Tenant creation date (how old is the sending tenant?)
   - Display name used in the chat (e.g., "IT Service Desk – Liam")
   - Tenant name patterns (support, IT, admin, helpdesk, often with '365' suffix)
   - 30-40% use onmicrosoft.com domains; these are provisionable in minutes and require no domain verification. [db3fe23835dfea28]

3. **Reconstruct the engagement timeline from Teams activity to RMM tool deployment.** Arctic Wolf observed attacks progressing from initial contact to payload execution within 15 minutes. Track:
   - Teams external message timestamp
   - Victim response timestamp
   - Quick Assist process start (quickassist.exe)
   - Follow-on RMM tool deployment (anydesk.exe, screenconnect.exe)
   - PowerShell execution or other post-exploitation activity
   - Lateral movement indicators
   The 15-minute window means traditional SOC alerting may be too slow; prioritize real-time detection. [db3fe23835dfea28]

4. **Check for automation and scale indicators.** Look for:
   - Multiple victims within the same organization targeted in short windows
   - Identical tenant naming patterns or display name structures across multiple incidents
   - Consistent time-to-compromise metrics (15 minutes)
   - 400+ incidents observed by Arctic Wolf suggest this is scaled, not one-off. [db3fe23835dfea28]

5. **Hunt for Quick Assist as the initial RMM pivot.** Quick Assist is built into Windows and requires no installation, making it ideal for initial hands-on-keyboard access. When you see Quick Assist launched by non-IT staff:
   - Correlate with Teams external chat within 30-minute window
   - Check parent process (should be explorer.exe or similar for legitimate use; unusual parents indicate automation)
   - Pull Quick Assist session logs if available (Windows Event ID 1149 in Microsoft-Windows-RemoteAssistance/Operational)
   [db3fe23835dfea28]

6. **Track persistence establishment via secondary RMM tools.** Quick Assist sessions are transient; attackers pivot to AnyDesk or ScreenConnect for durable access. When you find AnyDesk or ScreenConnect deployed shortly after Quick Assist:
   - Extract installation source (downloaded from web, transferred via Quick Assist session)
   - Check for configuration persistence (registry run keys, scheduled tasks, services)
   - Pull command-line arguments and connection IDs from process telemetry
   [db3fe23835dfea28]

7. **Hunt for PowerShell payload execution and lateral movement.** After RMM access is established:
   - Look for PowerShell spawned by RMM tool process or by cmd.exe with RMM tool as ancestor
   - Check for credential dumping tools (Mimikatz, comsvcs.dll MiniDump)
   - Look for network reconnaissance (net commands, nltest, dsquery)
   - Check for ransomware deployment indicators (vssadmin delete shadows, bcdedit modifications, file encryption)
   Arctic Wolf linked some attacks to Black Basta ransomware. [db3fe23835dfea28]

8. **Correlate across the organization for campaign clustering.** When you identify one victim:
   - Query Teams logs for other employees receiving external chat from the same tenant
   - Check mailbox logs for other employees experiencing email bombing in the same timeframe
   - Hunt for Quick Assist / AnyDesk / ScreenConnect execution across the estate in the same window
   Multiple victims in short windows indicate coordinated, automated targeting. [db3fe23835dfea28]

9. **Check Teams external access configuration.** Teams external access is enabled by default in M365. Review your tenant's external access policy:
   - Is external access enabled for all domains?
   - Are there allow/block lists in place?
   - Are there controls requiring approval for external chats?
   Document current settings and compare with observed attacks to inform policy changes. [db3fe23835dfea28]

## Detection ideas
- Alert on Teams external chat messages from tenants < 30 days old containing IT support keywords (support, helpdesk, IT, admin, network) combined with urgency language or requests to install remote access tools. Filter for sender domains matching onmicrosoft.com or containing support/IT/admin/helpdesk in the tenant name. [db3fe23835dfea28]

- Detect email bombing pattern: >100 emails from different subscription/newsletter sources arriving within 5-minute window to single mailbox, followed by Teams external chat message within 30 minutes. The temporal correlation is the key indicator of coordinated attack. [db3fe23835dfea28]

- Alert on Quick Assist, AnyDesk, or ScreenConnect execution by non-IT staff within 30 minutes of receiving Teams external chat from suspicious tenants (onmicrosoft.com domains, support-themed names). Process execution timing correlated with Teams chat activity is high-signal. [db3fe23835dfea28]

- Flag PowerShell execution with RMM tool process as ancestor, especially when combined with credential dumping, reconnaissance commands, or shadow copy deletion. [db3fe23835dfea28]

- Monitor for multiple employees within same organization receiving Teams external chat from same sender tenant within short time windows (hours), especially when combined with Quick Assist execution. [db3fe23835dfea28]

## Response checks
- Immediately terminate Quick Assist / AnyDesk / ScreenConnect sessions when suspicious Teams external chat activity is detected.

- Isolate affected endpoints from the network to prevent lateral movement.

- Rotate credentials for affected users and any accounts accessible from compromised endpoints.

- Review and restrict Teams external access settings: consider disabling external access for all domains by default and implementing an allow-list for trusted partners only.

- Implement user education on recognizing External tags in Teams messages and validating IT support requests through official channels.

- Review mailbox rules and forwarding settings for affected users; attackers may establish email-based persistence.

- Hunt for ransomware deployment indicators across the estate if Black Basta or similar families are suspected (vssadmin delete shadows, bcdedit modifications, file encryption, ransom notes).

- Block identified malicious tenant domains at M365 tenant level or via external access policy.

## Pitfalls
- Quick Assist is a legitimate Windows tool used by IT support. Execution alone is not evidence of compromise; correlate with Teams external chat activity from suspicious tenants and user role (non-IT staff). [db3fe23835dfea28]

- The 15-minute initial access timeline means traditional SOC alerting workflows may be too slow. Prioritize real-time blocking of external Teams messages from newly created tenants and automated response workflows for Quick Assist execution by non-IT staff. [db3fe23835dfea28]

- Email bombing creates noise that may mask the Teams social engineering. When investigating email flood events, always check for correlated Teams external chat within 30 minutes. The email flood is the setup; the Teams message is the attack. [db3fe23835dfea28]

- onmicrosoft.com domains are legitimate default domains for M365 tenants. Blocking all onmicrosoft.com domains will break legitimate external collaboration. Use tenant age, naming patterns, and behavioral correlation (email bombing + Teams chat) rather than domain alone. [db3fe23835dfea28]

- Black Basta attribution is mentioned but not detailed. Arctic Wolf observed 400+ incidents with this pattern; only some progressed to ransomware. Do not assume all Teams external chat abuse is Black Basta. Cluster by TTP and infrastructure, not by tool alone. [db3fe23835dfea28]

- Teams external access is enabled by default in M365. Absence of external chat abuse in your environment does not mean you are immune. Check your external access policy configuration and test whether detection logic would fire on simulated attacks. [db3fe23835dfea28]

- The 400+ incident count is from Arctic Wolf customer telemetry. The true prevalence across the broader ecosystem is unknown. Do not treat this as low-volume or opportunistic; the pattern suggests automation and scale. [db3fe23835dfea28]

## Open questions
- What specific PowerShell payloads were executed after RMM access was established in the 400+ incidents?
- What is the attribution confidence for linking these incidents to Black Basta beyond the Teams+RMM pattern?
- What percentage of the 400+ incidents progressed to full ransomware deployment versus other outcomes?
- Are there additional infrastructure patterns beyond onmicrosoft.com domains (the remaining 60-70% of cases) that could be used for proactive blocking?
- What is the success rate when employees engage versus ignore the Teams messages?
- Are there specific geographies or verticals being targeted more frequently?
- What tenant registration patterns exist beyond onmicrosoft.com? How are attackers acquiring or creating tenants for the other 60-70% of attacks?
- What is the typical lifespan of attack tenants before they are burned or abandoned?

## Sources
- db3fe23835dfea28-threat: https://www.infosecurity-magazine.com/news/exploit-teams-chat-breach/
