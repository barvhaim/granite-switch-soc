---
agent: hunter
version: 7
updated: '2026-12-15'
last_confirmed: '2026-12-15'
sources: 3
claims: 41
single_source_claims: 15
uncited_claims: 6
confidence: medium
from_proposal: 20261212-022351.json
---

# Fake recruitment interviews delivering trojanized developer tools targeting cryptocurrency infrastructure

## When it applies
- Sophisticated social engineering targeting developers at cryptocurrency exchanges, blockchain platforms, or financial infrastructure companies.
- Multi-stage fake recruitment with video interviews, fabricated social media presence, and technical assignments containing malicious code.
- Supply chain compromise of developer tools (Homebrew, package managers) via search engine poisoning or malicious downloads.
- Follow-on abuse of internal AI/automation tools for lateral movement and privilege escalation.
- **Vishing-driven attacks using Google Voice VoIP numbers to manipulate IT helpdesk staff into resetting credentials and MFA, bypassing technical controls through human interaction** [21c5dafdec70168c-hunter].

## Triage signals
- Developer downloads installer packages (Homebrew, pip, npm) from non-official repositories following search engine queries for AI development tools [62e23c789fbfd2f8][29cf444a53345bd6].
- Recruitment approach via legitimate job platform, multi-stage video interviews with fake CEO/HR personas supported by fabricated social media profiles [62e23c789fbfd2f8][29cf444a53345bd6].
- Technical assignment delivered as code repository that executes malicious code during setup, replaces legitimate development tool components with poisoned versions [62e23c789fbfd2f8][29cf444a53345bd6].
- Internal AI tool accessed from compromised workstation used to gain control of additional employees and discover container deployment tokens [62e23c789fbfd2f8][29cf444a53345bd6].
- Container deployment from user accounts (not service accounts) outside business hours with wallet signing service access [62e23c789fbfd2f8][29cf444a53345bd6].
- Unauthorized blockchain transactions from hot wallets bypassing normal withdrawal workflows [62e23c789fbfd2f8][29cf444a53345bd6].
- **External tenant-initiated Microsoft Teams messages followed by Quick Assist or RMM tool execution within 30 minutes; helpdesk password/MFA reset tickets referencing Google Voice VoIP numbers claiming device loss** [21c5dafdec70168c-hunter].
- **Rapid privilege escalation from user to domain admin in <60 minutes via NTDS.dit or password vault dumping** [21c5dafdec70168c-hunter].
- **Cloud IAM platform access for reconnaissance followed by >100GB data exfiltration to cloud storage within two-day window** [21c5dafdec70168c-hunter].
- **Successful authentication from unmanaged devices where ConditionalAccessStatus shows 'notApplied' or 'success'—indicates CAP misconfiguration exploitation** [21c5dafdec70168c-hunter].

## Investigation path
1. Trace initial compromise: search for tampered package manager installations from non-official sources. For Homebrew: check download source domains following search queries for AI coding tools (June 2026 timeframe for Binance case) [62e23c789fbfd2f8][29cf444a53345bd6].
2. Analyze recruitment contact chain: job platform messages → video interviews → technical assignment delivery. Validate recruiter identities through independent channels; check for fabricated social media profiles and company personas [62e23c789fbfd2f8][29cf444a53345bd6].
3. Examine malicious code repository: setup scripts that replace legitimate development tool components, obfuscation techniques that evaded endpoint security, network connections to external servers during setup [62e23c789fbfd2f8][29cf444a53345bd6].
4. Investigate internal AI tool abuse: access logs showing one user context resulting in actions under multiple other identities, privilege escalation patterns, credential/token discovery queries [62e23c789fbfd2f8][29cf444a53345bd6].
5. Trace container deployment token: how it was discovered on compromised workstation, when/where it was used for malicious container deployment, what permissions it granted [62e23c789fbfd2f8][29cf444a53345bd6].
6. Analyze wallet signing service access: transactions initiated outside normal withdrawal workflow, bypassing UI/API gateway logs, direct service access from containers [62e23c789fbfd2f8][29cf444a53345bd6].
7. For Ethereum: check for EIP-7702 on-chain authorizations granting malicious smart contracts execution rights over wallets; these persist independently of withdrawal suspension [29cf444a53345bd6].
8. Timeline reconstruction: first compromise (June) → credential rotation but role information exfiltrated → second engineer targeted (September) → lateral movement via AI tool (October 20) → final attack (October 29). Understand 4-month reconnaissance window [62e23c789fbfd2f8][29cf444a53345bd6].
9. **Vishing-based attacks: Correlate Microsoft Teams MessageEvents (external tenant-initiated) with Quick Assist or RMM tool launches within 30-minute window by VictimAccountObjectId. Query helpdesk ticket systems for password/MFA reset requests citing device loss with Google Voice VoIP numbers as contact. Check for rapid reconnaissance (whoami, hostname, reg query) within 30-120 seconds post-Quick-Assist** [21c5dafdec70168c-hunter].
10. **Privilege escalation timeline: Join IdentityInfo role assignment logs with IdentityLogonEvents to detect user-to-domain-admin escalation in <60 minutes. Query DeviceFileEvents for NTDS.dit access outside authorized backup windows. Correlate with cloud access logs for IAM platform reconnaissance** [21c5dafdec70168c-hunter].
11. **Cloud exfiltration scope: Search DeviceNetworkEvents for large uploads (>1GB threshold per TotalBytesSent) to cloud storage providers (SharePoint, OneDrive, Dropbox, Box, Google Drive, S3) within 48-hour window. Cross-reference with file access telemetry to estimate volume** [21c5dafdec70168c-hunter].
12. **Conditional Access Policy review: Check Microsoft Entra ID configurations for organizations with and without CAPs blocking unmanaged devices or enforcing geo-restrictions. Victims lacking CAPs experienced ransomware deployment; those with CAPs significantly slowed attack progression** [21c5dafdec70168c-hunter].

## Detection ideas
```heuristic
Alert when developer workstations download package manager installers (Homebrew, pip, npm installers) from non-official repositories or unexpected domains, especially following search engine queries. Cross-reference download source domains against official package manager repositories.
```
```heuristic
Flag when employees download and execute code repositories or assignments during active video call/chat sessions, especially if the repository executes setup scripts automatically. Look for git clone + immediate script execution patterns within minutes.
```
```kql
// Detects setup script execution shortly after git clone during communication app usage
DeviceProcessEvents
| where ProcessCommandLine has_any ('setup.sh', 'install.sh', 'configure.sh', 'setup.py')
| where InitiatingProcessFileName in~ ('git', 'git.exe')
| where ProcessCreationTime - InitiatingProcessCreationTime < 5m
| join kind=inner (DeviceNetworkEvents | where RemoteUrl has_any ('discord', 'telegram', 'zoom', 'meet', 'teams')) on DeviceId
| where abs(datetime_diff('minute', TimeGenerated, TimeGenerated1)) < 30
| project Timestamp, DeviceId, AccountName, ProcessCommandLine, RemoteUrl
```
```heuristic
Monitor for legitimate development tool binaries (npm, node, python, etc.) making unexpected network connections to external IPs. Compare against baseline of known CDN/package repository destinations. Alert on new external destinations for common dev tool process names.
```
```kql
// Detects credential reuse from unexpected devices
IdentityLogonEvents
| where AccountName in (HighPrivilegeDevOpsAccounts)
| where LogonType == 'Interactive' or LogonType == 'RemoteInteractive'
| join kind=inner (DeviceLogonEvents | where LogonType == 'Unlock' or InitiatingProcessFileName == 'rundll32.exe') on DeviceId
| where DeviceId != ExpectedDeviceForAccount
| project Timestamp, AccountName, DeviceId, LogonType, InitiatingProcessFileName
```
```kql
// Detects single user account accessing internal AI tool resulting in activity under multiple user contexts
IdentityLogonEvents
| where Application == 'Internal_AI_Tool'
| summarize UniqueUsers = dcount(AccountName), Users = make_set(AccountName) by InitiatingAccountName, IPAddress, bin(TimeGenerated, 5m)
| where UniqueUsers >= 2
```
```sigma
title: Container Deployment Outside Business Hours by Non-Standard User
status: experimental
logsource:
  product: kubernetes
  service: audit
detection:
  selection:
    verb: 'create'
    objectRef.resource: 'pods'
    objectRef.subresource: 'exec'
  time_filter:
    hour|gte: 17
    hour|lte: 23
  filter_serviceaccount:
    user.username|startswith: 'system:serviceaccount'
  condition: selection and time_filter and not filter_serviceaccount
falsepositives:
  - Legitimate after-hours deployments
  - On-call incident response
level: high
```
```heuristic
Audit internal AI tool access logs for: (1) Access from compromised user sessions, (2) Privilege escalation attempts, (3) Queries requesting credentials/tokens of other users, (4) Access patterns deviating from user's baseline role. Alert when User B accesses User A or C profiles unexpectedly.
```
```heuristic
Alert when wallet signing service receives transaction requests: (1) Outside normal withdrawal workflow, (2) From container-initiated processes, (3) With valid tokens but anomalous transaction patterns (size, frequency, destination addresses), (4) Without corresponding UI/API gateway logs.
```
```kql
// KQL: Teams external contact correlated with Quick Assist (from Microsoft, high confidence)
let _timeFrame = 30m;
let _teams =
    MessageEvents
    | where Timestamp > ago(14d)
    | extend Recipient = parse_json(RecipientDetails)
    | mv-expand Recipient
    | extend VictimAccountObjectId = tostring(Recipient.RecipientObjectId),
             VictimRecipientDisplayName = tostring(Recipient.RecipientDisplayName)
    | project
        TTime = Timestamp,
        SenderEmailAddress,
        SenderDisplayName,
        VictimRecipientDisplayName,
        VictimAccountObjectId;
let _rmm =
    DeviceProcessEvents
    | where Timestamp > ago(14d)
    | where FileName in~ ("QuickAssist.exe", "AnyDesk.exe", "TeamViewer.exe")
    | extend VictimAccountObjectId = tostring(InitiatingProcessAccountObjectId)
    | project
        DeviceName,
        QTime = Timestamp,
        RmmTool = FileName,
        VictimAccountObjectId;
_teams
| where isnotempty(VictimAccountObjectId)
| join kind=inner _rmm on VictimAccountObjectId
| where isnotempty(DeviceName)
| where QTime between ((TTime) .. (TTime +(_timeFrame)))
| project DeviceName, SenderEmailAddress, SenderDisplayName, VictimRecipientDisplayName, VictimAccountObjectId, TTime, QTime, RmmTool
| order by QTime desc
```
```kql
// Detect rapid credential reset followed by privileged access within 60 minutes
AuditLogs
| where TimeGenerated > ago(1h)
| where OperationName in ("Reset password", "Reset user password", "Update user", "Add strong authentication method")
| extend InitiatedBy = tostring(InitiatedBy.user.userPrincipalName)
| extend TargetUser = tostring(TargetResources[0].userPrincipalName)
| join kind=inner (
    SigninLogs
    | where TimeGenerated > ago(1h)
    | where ResultType == "0"
    | extend TargetUser = UserPrincipalName
) on TargetUser
| where datetime_diff('minute', SigninLogs_TimeGenerated, AuditLogs_TimeGenerated) between (0..60)
| project TimeGenerated, InitiatedBy, TargetUser, OperationName, IPAddress, Location
```
```kql
// Detect unmanaged device authentication attempts to cloud resources
SigninLogs
| where TimeGenerated > ago(24h)
| where isempty(DeviceDetail.deviceId) or DeviceDetail.isCompliant == false or DeviceDetail.trustType == "" 
| where ConditionalAccessStatus == "success" or ConditionalAccessStatus == "notApplied"
| where ResultType == "0"
| summarize SuccessfulLogins=count(), Applications=make_set(AppDisplayName), Countries=make_set(Location) by UserPrincipalName, IPAddress
| where SuccessfulLogins > 3
```
```kql
// Detect NTDS.dit access or dumping activity
DeviceFileEvents
| where TimeGenerated > ago(24h)
| where FileName =~ "ntds.dit" or FolderPath contains "Windows\\NTDS"
| where ActionType in ("FileCreated", "FileModified", "FileRenamed")
| project TimeGenerated, DeviceName, InitiatingProcessAccountName, InitiatingProcessFileName, FolderPath, SHA256
```
```kql
// Detect large data transfers to cloud storage services
DeviceNetworkEvents
| where TimeGenerated > ago(24h)
| where RemoteUrl has_any ("sharepoint.com", "onedrive.com", "dropbox.com", "box.com", "drive.google.com", "s3.amazonaws.com")
| summarize TotalBytesSent=sum(BytesSent), ConnectionCount=count() by DeviceName, InitiatingProcessAccountName, RemoteUrl, RemoteIP
| where TotalBytesSent > 1073741824 // 1 GB threshold
| order by TotalBytesSent desc
```
```kql
// Detect rapid privilege escalation to Domain Admin
IdentityInfo
| where TimeGenerated > ago(24h)
| where AssignedRoles has "Domain Admins" or AssignedRoles has "Enterprise Admins"
| join kind=inner (
    IdentityLogonEvents
    | where TimeGenerated > ago(24h)
    | where LogonType != "Network"
) on AccountUpn
| extend TimeSinceFirstLogon = datetime_diff('minute', IdentityInfo_TimeGenerated, IdentityLogonEvents_TimeGenerated)
| where TimeSinceFirstLogon between (0..60)
| project TimeGenerated, AccountUpn, LogonType, DeviceName, IPAddress, AssignedRoles, TimeSinceFirstLogon
```

## Pitfalls
- Supply chain attacks on developer tools evade traditional endpoint security; monitor installer downloads correlated with search engine queries, because trojanized packages often arrive via SEO poisoning or malicious ads [62e23c789fbfd2f8][29cf444a53345bd6].
- Fake recruitment interviews are now multi-stage with video calls and fabricated social media presence; detect by flagging code execution during or immediately after video conferencing app usage, especially setup scripts from fresh git clones [62e23c789fbfd2f8][29cf444a53345bd6].
- Internal AI/automation tools with broad access are high-value pivot points; ensure audit logging captures user-to-user profile access and credential queries, and alert on access patterns outside a user's normal role baseline [62e23c789fbfd2f8][29cf444a53345bd6].
- Container deployment permissions are critical in cryptocurrency infrastructure; monitor for container creates with exec privileges, especially from user accounts (not service accounts) and outside business hours [62e23c789fbfd2f8][29cf444a53345bd6].
- Credential theft detection requires cross-device tracking; alert when high-privilege DevOps credentials authenticate from devices not associated with that user's normal workstations, even if credentials are valid [62e23c789fbfd2f8][29cf444a53345bd6].
- Wallet signing service access should be instrumented separately from withdrawal APIs; transactions initiated by containers or without corresponding UI/gateway logs indicate bypassed controls [62e23c789fbfd2f8][29cf444a53345bd6].
- EIP-7702 on-chain authorizations persist independently of application-layer controls; standard withdrawal suspension is insufficient because malicious authorizations exist on-chain. Financial infrastructure requires blockchain-state monitoring [29cf444a53345bd6].
- The reconnaissance-to-exploitation window can be months (4 months in Binance case); even with device replacement and credential rotation, role information and colleague relationships enable re-targeting through social engineering [62e23c789fbfd2f8][29cf444a53345bd6].
- **Google Voice VoIP numbers are the dominant vishing vector (>70% of 2025 Muddled Libra attacks); helpdesk staff may not recognize VoIP ranges as suspicious. Correlate helpdesk call logs with password/MFA reset tickets to detect this pattern—legitimate IT uses internal extensions or known helpdesk numbers** [21c5dafdec70168c-hunter].
- **40-minute privilege escalation timeline (user to domain admin via NTDS.dit/vault dumps) is much faster than typical manual intrusions. Reduce detection latency by monitoring NTDS.dit access outside backup windows and correlating with new role assignments within 1-hour windows, not days** [21c5dafdec70168c-hunter].
- **100GB+ exfiltration within two days is achievable using valid cloud IAM credentials. Standard DLP may not catch this if attacker uses legitimate cloud storage APIs with stolen tokens. Monitor for unusually large upload volumes per user/device to external storage within 48-hour windows** [21c5dafdec70168c-hunter].
- **Conditional Access Policy gaps are a precondition for ransomware deployment in this campaign. Query Entra ID for successful sign-ins from unmanaged devices where ConditionalAccessStatus shows 'notApplied'—this is the configuration gap attackers exploit. Treat CAP coverage as a vulnerability to hunt proactively** [21c5dafdec70168c-hunter].

## Sources
- 62e23c789fbfd2f8-hunter: https://thehackernews.com/2026/11/binance-reveals-how-fake-job-interviews.html
- 29cf444a53345bd6-hunter: https://securityaffairs.com/202369/cyber-crime/binance-hack-how-fake-job-interviews-and-ai-abuse-led-to-a-6-34-billion-attack.html
- 21c5dafdec70168c-hunter: https://unit42.paloaltonetworks.com/muddled-libra/