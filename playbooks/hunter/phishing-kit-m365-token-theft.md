---
agent: hunter
version: 1
updated: '2026-12-15'
last_confirmed: '2026-12-15'
sources: 1
claims: 38
single_source_claims: 38
uncited_claims: 0
confidence: low
from_proposal: 20261211-212423.json
---

# Phishing-as-a-Service kits for Microsoft 365 token theft (EvilTokens, Knight Office, Kali365)

## When it applies
- Device code phishing or adversary-in-the-middle (AitM) attacks targeting Microsoft 365 session tokens to bypass MFA [54e4290953ac1ddd].
- Phishing campaigns using pre-packaged kits with admin dashboards, real-time credential relay, and SaaS-like support for operators (EvilTokens, Knight Office, Kali365) [54e4290953ac1ddd].
- Token replay attacks where attackers use captured refresh tokens to maintain access even after password reset [54e4290953ac1ddd].
- Post-compromise persistence via device registration, Windows Hello credential addition, or mailbox forwarding rules [54e4290953ac1ddd].
- Security vendor alerts (Microsoft DCU, Huntress, others) flag phishing kit infrastructure or Railway PaaS abuse for token harvesting [54e4290953ac1ddd].

## Triage signals
- Device code authentication flows (AuthenticationProtocol == 'deviceCode') in Azure AD sign-in logs, especially outside expected usage (Azure CLI, approved apps) [54e4290953ac1ddd].
- Successful sign-ins from cloud infrastructure providers (Railway, AWS, DigitalOcean, Linode, Vultr ASNs 14061, 16509, 14618, 20473, 63949) to M365 accounts [54e4290953ac1ddd].
- Automated token refresh patterns: high-frequency non-interactive sign-ins (>20 refreshes per hour) from single IPs or device IDs [54e4290953ac1ddd].
- Device registration events (AuditLogs OperationName 'Add device' or 'Register device') occurring within 60 minutes of device code authentication or suspicious sign-in [54e4290953ac1ddd].
- Windows Hello credential additions or authentication method changes shortly after token replay [54e4290953ac1ddd].
- Mailbox forwarding rules (New-InboxRule, Set-InboxRule, UpdateInboxRules) created within 24 hours of device code authentication or cloud provider IP sign-in [54e4290953ac1ddd].
- Microsoft Defender XDR alerts: 'Microsoft Teams chat initiated by a suspicious external user', 'IT Support Teams Voice phishing', or Railway PaaS platform abuse [54e4290953ac1ddd].

## Investigation path
1. **Microsoft Defender XDR or EDR alert on phishing activity** → Triage security vendor alerts *(via Microsoft Defender XDR incident queue, Huntress telemetry)* → Extract VictimAccountObjectId, timestamp, and alert type. For Railway PaaS abuse: Microsoft DCU and FBI investigation led to arrest of EvilTokens operator [54e4290953ac1ddd].
2. **Device code authentication detected** → Analyze device code flows in sign-in logs *(via Azure AD SigninLogs, AuthenticationProtocol filter)* → Identify accounts using device code authentication, correlate with timestamps, source IPs, and application names. Baseline legitimate device code usage (Azure CLI, approved apps) first to reduce false positives [54e4290953ac1ddd].
3. **Suspicious sign-in from cloud infrastructure** → Correlate cloud provider IPs with account activity *(via SigninLogs, ASN and IP range filters)* → Hunt for successful authentications from Railway, AWS, DigitalOcean, Linode, Vultr (ASNs 14061, 16509, 14618, 20473, 63949). Check whether these correlate with device registration or mailbox activity within narrow time window [54e4290953ac1ddd].
4. **Token replay indicators** → Analyze automated refresh patterns *(via AADNonInteractiveUserSignInLogs)* → Query for high-frequency token refresh (>20 per hour) from single IP or device. Stolen tokens result in automated refresh attempts to maintain session. Tune threshold based on environment; legitimate apps may refresh frequently [54e4290953ac1ddd].
5. **Device registration correlation** → Join device registration with authentication events *(via AuditLogs, SigninLogs temporal join)* → Detect device registration events within 60 minutes of device code auth or cloud provider IP sign-in. This is high-fidelity indicator of token replay establishing persistence [54e4290953ac1ddd].
6. **Windows Hello or authentication method changes** → Hunt for credential additions post-compromise *(via AuditLogs OperationName filter)* → Look for 'Add registered users', 'Windows Hello', or authentication method changes. Correlate with sign-in timeline to determine if added during or after token replay [54e4290953ac1ddd].
7. **Mailbox forwarding rule detection** → Correlate forwarding rules with authentication anomalies *(via OfficeActivity, temporal join with SigninLogs)* → Hunt for New-InboxRule, Set-InboxRule, UpdateInboxRules operations within 24 hours of device code auth or suspicious sign-in. Forwarding rules are common post-compromise persistence mechanism [54e4290953ac1ddd].
8. **Phishing kit infrastructure analysis** → Examine admin dashboard and kit features *(via EvilTokens, Knight Office, Kali365 samples)** → If phishing kit samples are available, analyze operator console features (victim tracking, real-time credential relay, SaaS-like support), hosting platform (Railway PaaS for EvilTokens), and C2 infrastructure. Pivot to other victims using same infrastructure [54e4290953ac1ddd].
9. **Scope of compromise** → Map all affected accounts and persistence mechanisms *(via Cross-reference device registrations, forwarding rules, authentication logs)* → Identify all accounts where tokens were stolen, devices registered, Windows Hello credentials added, or forwarding rules created. Build timeline from initial phishing through token replay to persistence establishment [54e4290953ac1ddd].

## Detection ideas
- **KQL: Device code authentication correlated with follow-on activity (from Microsoft, high confidence)**: joins MessageEvents (Teams phishing) with RMM tool launch. Tight 30-minute time window is key to reducing FPs. This detection is from related social engineering playbook but applicable here as phishing delivery vector [54e4290953ac1ddd].
```kql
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
- **KQL: Device code authentication hunt (from card)**: baseline legitimate device code usage first (Azure CLI, approved apps). High FP risk without context [54e4290953ac1ddd].
```kql
// Hunt for device code authentication attempts
SigninLogs
| where AuthenticationProtocol == "deviceCode"
| where ResultType == 0
| project TimeGenerated, UserPrincipalName, IPAddress, Location, DeviceDetail, AppDisplayName
| order by TimeGenerated desc
```
- **KQL: Cloud infrastructure provider sign-ins (reconstructed from card)**: detects authentications from hosting/PaaS providers. FPs from legitimate cloud workloads, CI/CD pipelines [54e4290953ac1ddd].
```kql
// Detect successful sign-ins from cloud infrastructure providers
SigninLogs
| where ResultType == 0
| where IPAddress has_any ("railway.app", "amazonaws.com", "digitalocean.com", "vultr.com", "linode.com")
  or AutonomousSystemNumber in (14061, 16509, 14618, 20473, 63949) // Railway, AWS, Amazon, DigitalOcean, Linode ASNs
| project TimeGenerated, UserPrincipalName, IPAddress, Location, DeviceDetail, AppDisplayName, AuthenticationProtocol
| order by TimeGenerated desc
```
- **KQL: Automated token refresh patterns (from card)**: tune threshold to environment. Some apps legitimately refresh frequently. Breaks if attacker throttles refresh requests [54e4290953ac1ddd].
```kql
// Hunt for automated token refresh patterns
AADNonInteractiveUserSignInLogs
| where TimeGenerated > ago(24h)
| summarize RefreshCount=count(), DistinctIPs=dcount(IPAddress), IPList=make_set(IPAddress) by UserPrincipalName, AppDisplayName, bin(TimeGenerated, 1h)
| where RefreshCount > 20 // Adjust threshold based on environment
| order by RefreshCount desc
```
- **KQL: Device registration after suspicious authentication (from card)**: high-fidelity indicator of token replay persistence. Low FP expected [54e4290953ac1ddd].
```kql
// Detect new device registrations following suspicious sign-ins
let SuspiciousSignIns = SigninLogs
| where TimeGenerated > ago(7d)
| where AuthenticationProtocol == "deviceCode" or IPAddress matches regex @"\d+\.\d+\.\d+\.\d+" // Generic cloud IP pattern
| project TimeGenerated, UserPrincipalName, IPAddress, CorrelationId;
AuditLogs
| where TimeGenerated > ago(7d)
| where OperationName has "device" and OperationName has_any ("Add", "Register")
| join kind=inner SuspiciousSignIns on UserPrincipalName
| where AuditLogs.TimeGenerated > SuspiciousSignIns.TimeGenerated
| where datetime_diff('minute', AuditLogs.TimeGenerated, SuspiciousSignIns.TimeGenerated) < 60
| project TimeGenerated, UserPrincipalName, OperationName, DeviceDetail=tostring(TargetResources[0].displayName), InitiatedBy, IPAddress
```
- **KQL: Windows Hello credential additions (from card)**: baseline expected authentication method changes. FP from legitimate user device enrollment [54e4290953ac1ddd].
```kql
// Detect new Windows Hello credential additions
AuditLogs
| where TimeGenerated > ago(7d)
| where OperationName =~ "Add registered users"
  or OperationName has "Windows Hello"
  or (OperationName has "authentication" and OperationName has "method")
| extend InitiatorIP = tostring(InitiatedBy.user.ipAddress)
| extend TargetUser = tostring(TargetResources[0].userPrincipalName)
| project TimeGenerated, OperationName, TargetUser, InitiatorIP, InitiatedBy, AdditionalDetails
| order by TimeGenerated desc
```
- **KQL: Mailbox forwarding rules after suspicious auth (from card)**: low FP when time-correlated with authentication anomaly [54e4290953ac1ddd].
```kql
// Hunt for mailbox rule creation following suspicious authentication
let TokenTheft = SigninLogs
| where TimeGenerated > ago(7d)
| where AuthenticationProtocol == "deviceCode" or ResultType == 0
| project SignInTime=TimeGenerated, UserPrincipalName, SignInIP=IPAddress;
OfficeActivity
| where TimeGenerated > ago(7d)
| where Operation in ("New-InboxRule", "Set-InboxRule", "UpdateInboxRules")
| join kind=inner TokenTheft on UserPrincipalName
| where TimeGenerated > SignInTime
| where datetime_diff('hour', TimeGenerated, SignInTime) < 24
| project TimeGenerated, UserPrincipalName, Operation, Parameters, ClientIP, SignInIP, SignInTime
| order by TimeGenerated desc
```

## Pitfalls
- Device code authentication is a legitimate protocol used by Azure CLI and approved apps; baseline normal usage first to avoid alert fatigue. Query SigninLogs for AuthenticationProtocol == 'deviceCode' and catalog legitimate AppDisplayNames before deploying detection [54e4290953ac1ddd].
- Successful MFA completion does not make a session trustworthy when tokens are stolen—hunt for the sequence: authentication -> token issuance -> device registration -> mailbox activity within narrow time windows (minutes to hours) for high-fidelity detection [54e4290953ac1ddd].
- Token replay attacks bypass MFA because attackers use captured refresh tokens; simply resetting passwords leaves refresh tokens active and attackers maintain access. Containment must revoke refresh tokens AND remove unauthorized devices/Windows Hello credentials [54e4290953ac1ddd].
- Automated token refresh generates distinct patterns in AADNonInteractiveUserSignInLogs; look for high-frequency refresh counts (>20/hour) from single IPs or device IDs, but tune threshold based on environment as legitimate apps may refresh frequently [54e4290953ac1ddd].
- Cloud infrastructure provider IPs (Railway, AWS, DO, Linode ASNs 14061, 16509, 14618, 20473, 63949) appearing in sign-ins warrant investigation, but expect FPs from legitimate cloud workloads and CI/CD pipelines. Correlate with device registration for higher confidence [54e4290953ac1ddd].
- Device registration events occurring within 60 minutes of device code auth or cloud provider IP sign-ins are high-confidence indicators of persistence establishment; this temporal correlation is more reliable than individual indicators alone [54e4290953ac1ddd].
- Mailbox forwarding rules are common post-compromise persistence; hunt for New-InboxRule, Set-InboxRule, UpdateInboxRules within 24 hours of authentication anomalies. Time correlation reduces FPs from legitimate user-created rules [54e4290953ac1ddd].
- PhaaS kits (EvilTokens, Knight Office, Kali365) feature admin dashboards for victim tracking and real-time credential relay; when you find one kit instance, hunt for others as SaaS-like nature means multiple operators may use same infrastructure [54e4290953ac1ddd].
- Railway PaaS platform was specifically abused for EvilTokens token-harvesting engine; Railway.app IP ranges in SigninLogs are higher-fidelity indicator than generic cloud providers for this campaign [54e4290953ac1ddd].
- For containment sequence: (1) revoke refresh tokens first, (2) remove unauthorized devices/Windows Hello credentials, (3) hunt mailbox forwarding rules, (4) reset passwords. Order matters because refresh tokens persist through password reset [54e4290953ac1ddd].

## Sources
- 54e4290953ac1ddd-hunter: https://www.bleepingcomputer.com/news/security/inside-modern-phishing-kits-built-to-steal-microsoft-365-sessions/