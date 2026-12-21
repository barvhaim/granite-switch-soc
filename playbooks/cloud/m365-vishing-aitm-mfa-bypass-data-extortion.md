---
agent: cloud
version: 1
updated: '2026-12-15'
last_confirmed: '2026-12-15'
sources: 1
claims: 48
single_source_claims: 40
uncited_claims: 8
confidence: low
from_proposal: 20261214-082620.json
---

# Microsoft 365 vishing + AitM phishing leading to MFA bypass, data exfiltration, and extortion

## When it applies
- Investigating Microsoft 365 compromise where users report receiving IT support calls directing them to authentication pages, followed by unauthorized account activity.
- Multi-tenant Microsoft 365 security incidents with rapid MFA device enrollment following authentication, especially from proxy/VPN infrastructure.
- Data exfiltration via Microsoft Graph API showing high-volume SharePoint, OneDrive, or mailbox access from residential proxy IPs.
- Extortion incidents where attackers send Teams messages or emails from compromised accounts directing victims to TOR-hosted ransom sites after data theft.

## Core concepts
- **Vishing (voice phishing)**: Attackers pose as internal IT support staff via phone calls, claiming authentication issues or security problems to direct victims to attacker-controlled phishing pages. [da2703c97fc2d132-cloud]
- **Adversary-in-the-Middle (AitM) phishing**: Real-time interception of credentials, MFA approvals, and session tokens using proxy kits like Doko's Panel that sit between victim and legitimate SSO portal. [da2703c97fc2d132-cloud]
- **Session token theft**: AitM kits capture valid session tokens during authentication, bypassing MFA by reusing the authenticated session rather than attempting to authenticate independently. [da2703c97fc2d132-cloud]
- **Multi-layered persistence**: Attackers establish multiple persistence mechanisms in minutes: MFA device enrollment, OAuth application authorization, mailbox rules, and security alert clearing. [da2703c97fc2d132-cloud]

## Triage signals
- **New MFA device enrollment within 10 minutes of successful sign-in**: Check Entra ID audit logs for `User registered security info` events occurring within minutes of corresponding sign-in events, especially with unusual device names (e.g., 'Pixel 10a' reused across accounts). [da2703c97fc2d132-cloud]
- **High-volume Microsoft Graph API calls**: 100+ API calls per 5-minute window targeting SharePoint, OneDrive, or mailbox REST APIs from residential proxy or VPN IP addresses. [da2703c97fc2d132-cloud]
- **Unauthorized OAuth application consent**: New third-party application consent grants from sessions authenticated via proxy/VPN infrastructure, followed by mailbox rule modifications in same session. [da2703c97fc2d132-cloud]
- **Malicious browser extension installation**: Extensions installed in Developer Mode with names impersonating legitimate services (e.g., 'Google Chrome') with permissions for storage, tabs, webRequest, debugger, desktopCapture. [da2703c97fc2d132-cloud]
- **Extortion messaging via Teams or email**: Messages from compromised accounts referencing TOR sites, ransom negotiation, stolen data, or data breach sent to internal or external recipients. [da2703c97fc2d132-cloud]

## Investigation path

### Phase 1: Identify vishing entry point and AitM infrastructure
1. **User reports IT support call directing to authentication page** → Interview victim to establish timeline and phone number/domain used. Check call logs if corporate phone system is monitored. [da2703c97fc2d132-cloud]
2. **Identify phishing domain** → Search proxy/firewall logs for apex domains impersonating SSO portals or IT support pages visited by victim around reported timeline. Look for domain registration patterns targeting organization-specific naming conventions. [da2703c97fc2d132-cloud]
3. **Correlate authentication events** → Query Entra ID sign-in logs for victim account authentication during the window of the reported call. Note source IP, user agent, authentication method, and whether MFA was completed. [da2703c97fc2d132-cloud]

### Phase 2: Identify MFA bypass and persistence
1. **Check for rapid MFA device enrollment** → Query Entra ID audit logs for `User registered security info` or `Add user` operations within 10 minutes of the authentication event. Look for device names like 'Pixel 10a' or other identifiers reused across multiple compromised accounts. [da2703c97fc2d132-cloud]
2. **Review OAuth application consent grants** → Search Entra ID audit logs for `Consent to application` or `Add OAuth2PermissionGrant` operations initiated by the compromised account from the same session. Cross-reference against approved application list. [da2703c97fc2d132-cloud]
3. **Check for mailbox rule modifications** → Query Exchange Online audit logs for `New-InboxRule` or `Set-InboxRule` operations within 1 hour of authentication. Look for rules that delete, forward, or move messages, especially those hiding security alerts. [da2703c97fc2d132-cloud]
4. **Review security alert clearing** → Check Microsoft 365 security logs for cleared or dismissed alerts within the compromise window. [da2703c97fc2d132-cloud]

### Phase 3: Trace data exfiltration
1. **Enumerate Microsoft Graph API activity** → Query Microsoft 365 audit logs and Graph API logs for high-volume activity targeting SharePoint, OneDrive, or mailbox resources from the compromised account. Look for patterns indicating automated scripts (Python user agents, rapid sequential requests). [da2703c97fc2d132-cloud]
2. **Correlate with proxy infrastructure** → For each high-volume session, check source IP against residential proxy and commercial VPN ranges. Cross-reference with threat intelligence for known proxy services. [da2703c97fc2d132-cloud]
3. **Calculate exfiltration volume** → Sum data downloaded from SharePoint, OneDrive, and mailbox across all Graph API calls. Correlate with legitimate user's normal access patterns to identify anomalous volume. [da2703c97fc2d132-cloud]

### Phase 4: Check for browser extension deployment (CL-CRI-1192 pattern)
1. **Review endpoint telemetry for compromised workstations** → Search for browser extension installation events, particularly those requiring Developer Mode enablement. [da2703c97fc2d132-cloud]
2. **Analyze extension permissions** → For any suspicious extensions, check manifest permissions for storage, tabs, webRequest, debugger, desktopCapture, and connections via Chrome DevTools Protocol. [da2703c97fc2d132-cloud]
3. **Check for keylogging and session theft** → If malicious extension is confirmed, search endpoint logs for access to browser profile databases (Login Data, cookies.sqlite), session storage, and authentication cookies for Microsoft and Google. [da2703c97fc2d132-cloud]

### Phase 5: Identify extortion phase
1. **Search Teams and email for extortion messages** → Query Microsoft Teams logs and Exchange Online for messages sent from compromised accounts containing keywords: 'tor', '.onion', 'ransom', 'data breach', 'negotiation', 'stolen data'. [da2703c97fc2d132-cloud]
2. **Identify TOR-hosted sites referenced** → Extract .onion addresses or TOR-related URLs from extortion messages for threat intelligence correlation. [da2703c97fc2d132-cloud]

### Phase 6: Containment and remediation
1. **Revoke unauthorized MFA devices** → Remove all MFA devices enrolled during compromise window. Force MFA re-enrollment for affected users. [da2703c97fc2d132-cloud]
2. **Revoke OAuth application consent** → Remove consent grants for unauthorized applications. Review and validate all remaining OAuth apps. [da2703c97fc2d132-cloud]
3. **Delete malicious mailbox rules** → Remove all inbox rules created during compromise. [da2703c97fc2d132-cloud]
4. **Reset credentials and invalidate sessions** → Force password reset and revoke all active sessions and refresh tokens for compromised accounts. [da2703c97fc2d132-cloud]
5. **Remove malicious browser extensions** → Uninstall malicious extensions and disable Developer Mode on affected endpoints. [da2703c97fc2d132-cloud]

## Detection ideas

### Rapid MFA device enrollment following authentication
```kql
SigninLogs
| where TimeGenerated > ago(7d)
| where AuthenticationRequirement == "multiFactorAuthentication"
| where Status.errorCode == 0
| join kind=inner (
    AuditLogs
    | where OperationName == "User registered security info"
    | where TimeGenerated > ago(7d)
) on UserId
| where (SigninLogs_TimeGenerated - AuditLogs_TimeGenerated) < 10m
| where AuthenticationDetails has "Pixel 10a" or DeviceDetail.displayName has "Pixel 10a"
| project TimeGenerated, UserPrincipalName, IPAddress, DeviceDetail, Location
```
[da2703c97fc2d132-cloud]

### High-volume Microsoft Graph API activity from proxy IPs
```kql
let baselineGraphCalls = 100;
AuditLogs
| where TimeGenerated > ago(1h)
| where OperationName has_any ("Graph", "SharePoint", "OneDrive")
| where ActivityDisplayName has_any ("Download", "List", "Read")
| summarize CallCount = count(), UniqueResources = dcount(TargetResources) by bin(TimeGenerated, 5m), UserId, IPAddress
| where CallCount > baselineGraphCalls
| join kind=inner (
    SigninLogs 
    | where AuthenticationProcessingDetails has "proxy" 
       or NetworkLocationDetails has "VPN"
) on UserId
| project TimeGenerated, UserId, IPAddress, CallCount, UniqueResources
```
[da2703c97fc2d132-cloud]

### Unauthorized OAuth application consent from suspicious IPs
```kql
let approvedOAuthApps = dynamic(["App1", "App2"]);
AuditLogs
| where TimeGenerated > ago(7d)
| where OperationName == "Add OAuth2PermissionGrant" or OperationName == "Consent to application"
| where InitiatedBy.user.id != "" 
| where TargetResources[0].displayName !in (approvedOAuthApps)
| join kind=leftouter (
    SigninLogs 
    | where TimeGenerated > ago(7d)
) on $left.InitiatedBy.user.id == $right.UserId
| where SigninLogs.NetworkLocationDetails has "proxy" 
   or SigninLogs.NetworkLocationDetails has "VPN"
| project TimeGenerated, UserPrincipalName, AppDisplayName=TargetResources[0].displayName, 
  Permissions=TargetResources[0].modifiedProperties, IPAddress
```
[da2703c97fc2d132-cloud]

### Mailbox rule modifications following MFA authentication
```kql
OfficeActivity
| where TimeGenerated > ago(24h)
| where Operation == "New-InboxRule" or Operation == "Set-InboxRule"
| where Parameters has_any ("DeleteMessage", "MoveToDeletedItems", "Forward")
| join kind=inner (
    SigninLogs 
    | where AuthenticationRequirement == "multiFactorAuthentication" 
    | where TimeGenerated > ago(24h)
) on UserId
| where (OfficeActivity_TimeGenerated - SigninLogs_TimeGenerated) < 1h
| project TimeGenerated, UserId, RuleName, Parameters, ClientIP
```
[da2703c97fc2d132-cloud]

### Malicious browser extension detection
```heuristic
Monitor for browser extensions installed in Developer Mode on corporate endpoints, 
particularly those with names impersonating legitimate services like 'Google Chrome'. 
Check for extensions with permissions: storage, tabs, webRequest, debugger, desktopCapture. 
Alert on extensions making external connections via Chrome DevTools Protocol or accessing 
local/session storage for authentication tokens.
```
[da2703c97fc2d132-cloud]

### Extortion messages via Teams or email
```kql
let extortionKeywords = dynamic(["tor", ".onion", "ransom", "data breach", "negotiation", "stolen data"]);
let compromisedAccounts = dynamic(["user1@example.com", "user2@example.com"]);
OfficeActivity
| where TimeGenerated > ago(7d)
| where Operation in ("SendMessage", "Send") or RecordType == "MicrosoftTeams"
| where UserId in (compromisedAccounts)
| where ItemName has_any (extortionKeywords) or Subject has_any (extortionKeywords)
| project TimeGenerated, UserId, RecipientsList, Subject, ItemName, ClientIP
```
[da2703c97fc2d132-cloud]

## Com-affiliated threat clusters
Multiple threat actors using the vishing + AitM + extortion playbook have been observed since August 2026: [da2703c97fc2d132-cloud]
- **CL-CRI-1264**: Reuses a device named 'Pixel 10a' across compromised accounts; uses Python scripts for automated Graph API exfiltration.
- **CL-CRI-1192**: Deploys malicious browser extension named 'Google Chrome' with keylogging, session theft, QR code scanning, and webcam streaming capabilities.
- **CL-CRI-1147, CL-CRI-1182, CL-CRI-1274**: Other Com-affiliated clusters using variations of the same vishing + Doko's Panel AitM technique.
- **Established actors**: Bling Libra (ShinyHunters), Redact, BlackFile, Pink, Falcon, Helix, Vortex, Cinder also observed using this playbook.

## Pitfalls
- **Don't rely on user sign-in logs alone**: Service principal and OAuth app activity won't appear in user sign-in logs. Always check Entra ID audit logs for OAuth consent grants and application credential modifications. [da2703c97fc2d132-cloud]
- **Proxy/VPN infrastructure makes geolocation unreliable**: Attackers route through residential proxies and commercial VPNs to blend with legitimate traffic. Focus on behavioral patterns (MFA enrollment timing, API volume) rather than just IP reputation. [da2703c97fc2d132-cloud]
- **MFA enrollment is the critical window**: The gap between vishing success and MFA device enrollment is typically minutes. Detection requires real-time correlation of sign-in events with audit logs showing MFA registration in the same session. [da2703c97fc2d132-cloud]
- **Multiple persistence mechanisms deployed simultaneously**: Attackers don't rely on a single persistence method. Finding one (e.g., OAuth app) means checking for all others (MFA device, mailbox rules, security alert clearing). [da2703c97fc2d132-cloud]
- **Extortion messaging indicates data already exfiltrated**: By the time you see TOR site references in Teams or email, data theft is complete. Focus detection on authentication and early persistence phases, not the extortion messaging. [da2703c97fc2d132-cloud]
- **Browser extensions survive account remediation**: Removing MFA devices and revoking OAuth apps won't remove malicious browser extensions. Check endpoints separately. [da2703c97fc2d132-cloud]

## Open questions
- What specific residential proxy network providers are most commonly used by these threat clusters, and can those be fingerprinted in authentication logs? [da2703c97fc2d132-cloud]
- Are there shared infrastructure patterns across the multiple Com-affiliated clusters that indicate a common vishing-as-a-service backend beyond Doko's Panel? [da2703c97fc2d132-cloud]
- How widely is the malicious browser extension shared among Com-affiliated actors beyond CL-CRI-1192, and are there variant versions with different names? [da2703c97fc2d132-cloud]
- What baseline thresholds for Microsoft Graph API call volume distinguish automated exfiltration from legitimate bulk operations in different organization sizes? [da2703c97fc2d132-cloud]
- What percentage of incidents involved personal mobile device compromise versus corporate workstations, and do the persistence techniques differ by device type? [da2703c97fc2d132-cloud]

## Sources
- da2703c97fc2d132-cloud: https://thehackernews.com/2026/11/com-affiliated-hackers-hijack-cloud.html
