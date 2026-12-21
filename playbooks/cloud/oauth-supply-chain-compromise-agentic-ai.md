---
agent: cloud
version: 2
updated: '2026-12-15'
last_confirmed: '2026-12-15'
sources: 2
claims: 55
single_source_claims: 23
uncited_claims: 15
confidence: medium
from_proposal: 20261130-103211.json
---

# OAuth supply chain compromise with agentic AI automation (ARTEX)

## When it applies
- Investigating unauthorized actions in Microsoft 365 or Azure tenants where users see activity they did not perform, but sessions and credentials appear legitimate.
- Multi-tenant OAuth application compromise where one SaaS vendor's app credentials were stolen and used across many customer tenants.
- Massive authentication volume (thousands of attempts per minute) followed by successful cloud access from the same infrastructure.
- Service principal sign-in activity with generic user-agent strings (Python-urllib, python-requests, curl, azure-toolkit) rather than vendor-specific UAs.
- **Attack timelines showing compression from initial targeting to privileged cloud access in under 3 hours.** [faba4664b7580fa6-cloud]

## Core concepts
- **Agentic AI attack automation**: AI frameworks (like ARTEX) that autonomously perform reconnaissance, credential attacks, and post-compromise activity around the clock without human intervention. [f111d392dd54d86d-cloud]
- **OAuth supply chain compromise**: Attacker steals multi-tenant OAuth application credentials (client secrets, certificates, or federated credentials) from a SaaS vendor, then uses those to authenticate to downstream customer tenants via existing consent grants. [f111d392dd54d86d-cloud]
- **Service principal authentication**: OAuth apps authenticate as service principals, which don't appear in user sign-in logs—only in service principal sign-in logs (`EntraIdSpnSignInEvents`). [f111d392dd54d86d-cloud]
- **Time-to-compromise**: AI-accelerated attacks can achieve privileged cloud access in under 3 hours from initial targeting. [f111d392dd54d86d-cloud, faba4664b7580fa6-cloud]

## Triage signals
- **Massive failed authentication volume**: Thousands of failed logons per minute (e.g., 2,900 failures/min observed) targeting many accounts across multiple organizations, with most accounts hitting lockout thresholds. [f111d392dd54d86d-cloud, faba4664b7580fa6-cloud]
- **Service principal authentications from unexpected IPs**: OAuth app sign-ins from infrastructure not associated with the vendor's known hosting (e.g., 144.172.64.x range for ConnectWise compromise). [f111d392dd54d86d-cloud]
- **Generic user-agent strings**: `Python-urllib/3.12`, `python-requests/2.31.0`, `python-requests/2.34.2`, `curl/7.88.1`, `azure-toolkit/1.0` from service principals—most production OAuth apps use vendor-specific UAs. [f111d392dd54d86d-cloud]
- **Compressed attack timelines**: Initial targeting to privileged access in under 3 hours, indicating automated orchestration. [f111d392dd54d86d-cloud, faba4664b7580fa6-cloud]
- **Graph API reconnaissance patterns**: Directory enumeration, permission listing, bulk application credential additions, role assignments—all from the same service principal in rapid succession. [f111d392dd54d86d-cloud, faba4664b7580fa6-cloud]
- **Bulk Key Vault secret reads**: 20+ `SecretGet` operations across 3+ vaults within 15 minutes by a single service principal. [f111d392dd54d86d-cloud]

## Investigation path

### Phase 1: Identify the compromised OAuth app
1. **Check service principal sign-in logs first**: Query `EntraIdSpnSignInEvents` for unusual application IDs, source IPs, or authentication volumes. Stolen app tokens authenticate without interactive user sign-in and won't appear in regular user sign-in logs. [f111d392dd54d86d-cloud]
2. **Correlate with vendor advisories**: If a SaaS vendor discloses a compromise, immediately search your logs for that vendor's application IDs and the IOC IPs mentioned. [f111d392dd54d86d-cloud, faba4664b7580fa6-cloud]
3. **Map the OAuth app's permissions**: Query `OAuthAppInfo` for the compromised app ID. Extract all permissions (`Permissions.PermissionName`, `Permissions.PrivilegeLevel`, `IsAdminConsented`) and target resources. [f111d392dd54d86d-cloud, faba4664b7580fa6-cloud]

### Phase 2: Scope downstream access
1. **Find all affected tenants**: Count distinct `TenantId` values in service principal sign-ins for the compromised app. For ConnectWise, 2,250+ customer tenants were accessed. [f111d392dd54d86d-cloud, faba4664b7580fa6-cloud]
2. **Correlate with Graph API activity**: For each tenant where the app signed in, query `GraphAPIAuditEvents` and `MicrosoftGraphActivityLogs` for the same app ID and source IPs. Look for:
   - Directory enumeration: `GET /users`, `GET /groups`, `GET /directoryRoles`
   - Application credential additions: `POST /applications/{id}/addPassword`, `POST /servicePrincipals/{id}/addKey`
   - Role assignments: `POST /directoryRoles/{id}/members/$ref`
   - User/group modifications: `PATCH /users/{id}`, `POST /groups/{id}/members/$ref` [f111d392dd54d86d-cloud, faba4664b7580fa6-cloud]
3. **Check for privilege escalation**: Search Entra audit logs for `Add member to role`, `Update application`, `Add service principal credentials` operations by the compromised app. Look for self-assignment of Global Administrator or other high-privilege roles. [f111d392dd54d86d-cloud, faba4664b7580fa6-cloud]
4. **Map the <3 hour window**: For Storm-0940 operations, the time from initial authentication to privileged role assignment was under 3 hours. Set detection alerts for privilege escalation within 6 hours of a new sign-in from unfamiliar IP/device. [faba4664b7580fa6-cloud]

### Phase 3: Hunt for persistence mechanisms
1. **Application credential additions**: Query Entra audit logs for `Add service principal credentials` and `AddServicePrincipalCredential` operations within the attack window. These persist as backdoors even after the original compromised app is disabled. [f111d392dd54d86d-cloud]
2. **New OAuth consents**: Check for new application consent grants (`Consent to application`) that may have been added by the compromised app.
3. **Azure Key Vault secret exfiltration**: Query `CloudKeyVaultEvents` for `SecretGet`, `KeyGet`, `KeyUnwrap` operations by the compromised app's service principal. Look for bulk reads (20+ secrets across 3+ vaults in 15 minutes). [f111d392dd54d86d-cloud]

### Phase 4: Identify AI-driven patterns
1. **Calculate attack velocity**: Measure time from initial targeting (failed authentications) to privileged access. AI-driven attacks achieve this in under 3 hours. [f111d392dd54d86d-cloud, faba4664b7580fa6-cloud]
2. **Analyze temporal patterns**: AI agents operate continuously—check if activity spans multiple time zones without breaks, or if there are activity spikes consistent with 24/7 automation. [f111d392dd54d86d-cloud]
3. **Look for parallel campaigns**: If massive password spray activity (151,000+ failures) immediately precedes the OAuth compromise from the same infrastructure, treat it as coordinated multi-vector reconnaissance by the same actor. [f111d392dd54d86d-cloud, faba4664b7580fa6-cloud]

### Phase 5: Containment and remediation
1. **Disable the compromised app**: Remove consent grants and disable the enterprise application in your tenant. But preserve the `ServicePrincipalId` and logs first—deletion destroys the correlation anchor needed to hunt across logs. [f111d392dd54d86d-cloud]
2. **Rotate application credentials**: For any applications that had credentials added by the compromised app, rotate all secrets and certificates immediately.
3. **Revoke sessions**: Invalidate all active sessions and refresh tokens for affected users and service principals.
4. **Review Conditional Access policies**: Ensure policies restrict service principal sources (trusted IPs, compliant devices where applicable).
5. **Enable additional logging**: Confirm that `GraphAPIAuditEvents`, `MicrosoftGraphActivityLogs`, and `CloudKeyVaultEvents` are enabled and retained long enough for investigations.

## Detection ideas

### Service principal authentication anomalies
```kql
EntraIdSpnSignInEvents
| where TimeGenerated > ago(30d)
| summarize FailCount = countif(ResultType != 0), SuccessCount = countif(ResultType == 0), 
  DistinctIPs = dcount(IPAddress), DistinctTenants = dcount(AADTenantId) 
  by ApplicationId, ServicePrincipalName
| where FailCount > 1000 or DistinctTenants > 100 or DistinctIPs > 50
```

### Generic user-agent strings from service principals
```kql
EntraIdSpnSignInEvents
| where TimeGenerated > ago(14d)
| where UserAgent has_any ('Python-urllib', 'python-requests', 'curl/', 'azure-toolkit')
| summarize Count = count(), DistinctTenants = dcount(AADTenantId) by ApplicationId, ServicePrincipalName, UserAgent
| where Count > 100
```

### Bulk Key Vault secret reads
```kql
CloudKeyVaultEvents
| where TimeGenerated > ago(14d)
| where ActivityName == "SecretGet" and HttpStatusCode == 200
| summarize SecretGets = count(), VaultCount = dcount(AzureResourceId), IPs = make_set(IPAddress, 20)
  by bin(TimeGenerated, 15m), AccountObjectId, AccountTenantId
| where SecretGets >= 20 and VaultCount >= 3
```

### Application credential additions by service principals
```kql
AuditLogs
| where TimeGenerated > ago(30d)
| where OperationName in ('Add service principal credentials', 'AddServicePrincipalCredential', 'Update application')
| where InitiatedBy.app.appId != "" // Initiated by a service principal, not a user
| project TimeGenerated, OperationName, InitiatedBy.app.appId, TargetResources
```

### Graph API privilege escalation
```kql
let CompromisedApps = dynamic(["506e08f9-6e9a-4da4-942b-a099a03644ae", "24205314-2b89-4e07-a2a4-579e898a5640", "0de14c77-b9b0-4137-9360-34878a929827"]);
GraphAPIAuditEvents
| where TimeGenerated > ago(30d)
| where ApplicationId in (CompromisedApps)
| where RequestUri has_any ('directoryRoles', 'addPassword', 'addKey', '/members/$ref')
| project TimeGenerated, ApplicationId, RequestUri, RequestMethod, ResponseStatusCode, IPAddress
```

### Rapid privilege escalation (Storm-0940 <3 hour timeline)
```kql
// Detect privileged cloud role assignment within 3 hours of initial authentication
let TimeWindow = 3h;
SigninLogs
| where TimeGenerated >= ago(1d)
| where ResultType == 0
| extend SignInTime = TimeGenerated
| project SignInTime, UserPrincipalName, IPAddress, AppDisplayName
| join kind=inner (
    AuditLogs
    | where TimeGenerated >= ago(1d)
    | where OperationName contains "role" and OperationName contains "Add"
    | extend RoleAssignmentTime = TimeGenerated
    | project RoleAssignmentTime, TargetUser=tostring(TargetResources[0].userPrincipalName), RoleName=tostring(TargetResources[0].displayName)
) on $left.UserPrincipalName == $right.TargetUser
| where RoleAssignmentTime - SignInTime <= TimeWindow
| project SignInTime, RoleAssignmentTime, TimeDelta=RoleAssignmentTime-SignInTime, UserPrincipalName, IPAddress, RoleName
```
[faba4664b7580fa6-cloud]

### New OAuth app consent followed by high-volume Graph API activity
```kql
// Detect OAuth app consent to third-party applications followed by rapid Graph API usage
AuditLogs
| where TimeGenerated >= ago(7d)
| where OperationName == "Consent to application" or OperationName == "Add service principal"
| extend AppId = tostring(TargetResources[0].id)
| join kind=inner (
    MicrosoftGraphActivityLogs
    | where TimeGenerated >= ago(7d)
    | where ResponseStatusCode == 200
    | summarize APICallCount=count(), UniqueResources=dcount(RequestUri) by AppId, bin(TimeGenerated, 1h)
    | where APICallCount > 500
) on AppId
| project TimeGenerated, AppId, InitiatedBy=tostring(InitiatedBy.user.userPrincipalName), APICallCount, UniqueResources
```
[faba4664b7580fa6-cloud]

## AI-driven attack characteristics
- **Volume**: Hundreds of thousands of authentication attempts in hours. Example: 151,000+ failed logons over 4 days, peaking at 2,900/minute. [f111d392dd54d86d-cloud, faba4664b7580fa6-cloud]
- **Velocity**: Initial targeting to privileged access in under 3 hours. [f111d392dd54d86d-cloud, faba4664b7580fa6-cloud]
- **Continuity**: 24/7 operation with no breaks for human sleep cycles.
- **Parallelization**: Multiple attack vectors (password spray, OAuth abuse) from same infrastructure simultaneously. [faba4664b7580fa6-cloud]
- **User-agent patterns**: Generic HTTP libraries (Python-urllib, curl) rather than browser-like or vendor-specific UAs.
- **Scale**: 2,250+ tenants accessed via a single compromised OAuth app. [f111d392dd54d86d-cloud, faba4664b7580fa6-cloud]

## Pitfalls
- **Service principal logs are separate**: User sign-in logs won't show OAuth app authentications. Always check `EntraIdSpnSignInEvents` for service principal activity. [f111d392dd54d86d-cloud]
- **Don't delete the enterprise app immediately**: Preserve the `ServicePrincipalId`, audit logs, and sign-in history first. Deletion destroys the correlation anchor needed to hunt for its activity across `GraphAPIAuditEvents`, `MicrosoftGraphActivityLogs`, and `CloudKeyVaultEvents`. [f111d392dd54d86d-cloud]
- **Telemetry gaps**: Microsoft notes that absence of results in Graph API logs 'should not be treated as confirmation that no access occurred'—these logs may not be enabled by default or retained long enough. [f111d392dd54d86d-cloud]
- **Password spray as reconnaissance**: Don't dismiss massive failed authentication campaigns as unsuccessful. They may be parallel reconnaissance by the same actor who successfully compromised an OAuth supply chain. [f111d392dd54d86d-cloud, faba4664b7580fa6-cloud]
- **Traditional response windows are insufficient**: AI-accelerated attacks compress time-to-compromise dramatically. Automated blocking and pre-existing Conditional Access policies are more effective than manual alert-and-response. [f111d392dd54d86d-cloud]
- **Distinguish targeting from compromise**: A report of '2,250 tenants targeted' does not mean 2,250 breaches—credential spray attempts are not the same as confirmed compromise. Separate authentication attempts, successful authentications, Graph API access, data access, and confirmed exfiltration in your analysis. [faba4664b7580fa6-cloud]
- **OAuth scopes matter**: When a cloud application is compromised, immediately audit the OAuth scopes it held—especially permissions that survive user account rotation (service principals, app-only access). Check for 'Mail.Read', 'Files.ReadWrite.All', 'User.ReadWrite.All' in consent grants. These permissions define the blast radius. [faba4664b7580fa6-cloud]

## Attribution: Storm-0940 and ARTEX
- **Storm-0940**: China-state actor observed using ARTEX framework from September 2026. [f111d392dd54d86d-cloud, faba4664b7580fa6-cloud]
- **ARTEX**: Agentic AI pentesting framework with multi-agent LLM system, built with GO and Next.js. Autonomously performs scanning, password spraying, OAuth app abuse, and post-compromise activity. [f111d392dd54d86d-cloud]
- **Targets**: Aerospace/defense, automotive, chemicals, energy, financial services, government, legal, manufacturing, media, military, semiconductor, software, technology, think tanks, non-profits. [f111d392dd54d86d-cloud]
- **Infrastructure**: 144.172.64.x IP range (specific IPs: 144.172.64.60, 144.172.64.99, 144.172.64.128). [f111d392dd54d86d-cloud]
- **Compromised apps**: ConnectWise Cloud Backup OAuth applications (app IDs: 506e08f9-6e9a-4da4-942b-a099a03644ae, 24205314-2b89-4e07-a2a4-579e898a5640, 0de14c77-b9b0-4137-9360-34878a929827). [f111d392dd54d86d-cloud, faba4664b7580fa6-cloud]

## Sources
- f111d392dd54d86d-cloud: https://www.microsoft.com/en-us/security/blog/2026/10/21/storm-0940-uses-artex-agentic-ai-connectwise-supply-chain-compromise/
- faba4664b7580fa6-cloud: https://hackernoon.com/ai-sovereignty-meets-the-deployment-test?source=rss