---
agent: threat
version: 1
updated: '2026-12-15'
last_confirmed: '2026-12-15'
sources: 1
claims: 47
single_source_claims: 28
uncited_claims: 19
confidence: low
from_proposal: 20261209-135944.json
---

# Device code phishing campaigns registering rogue Entra ID devices with Primary Refresh Tokens

## When it applies
- Investigations of persistent Microsoft 365 account access that survives password resets.
- Entra ID device registrations with suspicious naming patterns, OS build versions, or device name reuse across organizations.
- Device code authentication flows followed by immediate device registration in audit logs.
- PhaaS (Phishing-as-a-Service) campaigns targeting Microsoft 365 tenants.
- Post-compromise access to OneDrive, SharePoint, or Exchange with no password-based authentication.

## Triage signals
- Device registrations in Entra ID with device names matching pattern `MH-[16 uppercase hex characters]`. [967ac4629daa9d64]
- Device registrations reporting Windows build `10.0.19041.928` (ROADtools default build fingerprint). [967ac4629daa9d64]
- Same device name appearing in device registrations across multiple unrelated Entra tenants within days. [967ac4629daa9d64]
- Device code authentication (OAuth device code flow) in sign-in logs followed by device registration in audit logs within minutes. [967ac4629daa9d64]
- Rogue devices remaining active for 10+ days across multiple organizations. [967ac4629daa9d64]
- Access to OneDrive, SharePoint, or Exchange following device registration with no corresponding password-based authentication. [967ac4629daa9d64]

## Investigation path
1. **When a suspicious device registration is detected, pull the full device metadata from Entra ID device inventory.** Check: device name pattern, OS build version, registration timestamp, registering user identity, device trust type (Entra registered, Entra joined, Hybrid joined). The pattern `MH-[16 hex]` and build `10.0.19041.928` are high-confidence ROADtools abuse indicators. [967ac4629daa9d64]
2. **Query Entra ID audit logs for the device registration event.** Look for operation names `Add device` and `Add registered owner to device`. Record the timestamp, actor (UserPrincipalName or ServicePrincipalName), source IP, and correlation ID. [967ac4629daa9d64]
3. **Correlate device registration with preceding authentication events.** Query Entra sign-in logs for the registering user identity in the 1-hour window before device registration. Look for `authenticationMethod` or `authenticationProtocol` field showing `deviceCode`, or check `AuthenticationDetails` field for `deviceCode` string. This confirms device code phishing as initial access. [967ac4629daa9d64]
4. **Reconstruct the phishing lure and victim action.** Device code phishing requires the victim to visit a phishing page, receive an attacker-controlled device code, then manually navigate to `https://microsoft.com/devicelogin` and enter the code. Interview the affected user or review email/web proxy logs to identify the phishing lure (email, SMS, malicious advertisement, compromised website). [967ac4629daa9d64]
5. **Assess the scope of rogue device activity.** For the compromised identity, query Office 365 access logs (OneDrive, SharePoint, Exchange) for activity from the rogue device. Look for file downloads, email access, or data exfiltration. The rogue device uses a Primary Refresh Token (PRT) for SSO, so access appears as legitimate sign-ins. [967ac4629daa9d64]
6. **Hunt for infrastructure reuse across your organization and externally.** Query Entra ID device inventory across all tenants (if multi-tenant environment or MDR with visibility across customers) for the same device name. Device name reuse indicates attacker infrastructure reuse. In the Huntress campaign, 46 unique device names were reused across up to 24 organizations each. [967ac4629daa9d64]
7. **Check for PhaaS kit indicators.** Device code phishing is commoditized across multiple PhaaS platforms: Tycoon2FA, Greatness, Kali365. Correlate the phishing lure content, infrastructure (domains, IPs), and device naming patterns with known PhaaS campaigns. ROADtools abuse (build `10.0.19041.928`) is a tool fingerprint, not a PhaaS-specific indicator, but combined with device code flow it narrows the technique. [967ac4629daa9d64]
8. **Determine persistence and remediation requirements.** Primary Refresh Tokens from rogue devices survive password resets. Remediation order: (1) Delete the rogue device from Entra ID, (2) Revoke all refresh tokens and sessions for the affected user, (3) Reset the user's password. If password reset occurs before device deletion, the PRT remains valid. [967ac4629daa9d64]
9. **Assess organizational policy for device code authentication.** Check if device code flow is required for any legitimate applications. If not, block device code authentication via Entra Conditional Access policy. This prevents the technique entirely but may break legitimate workflows (Azure CLI, device-based authentication for headless systems). [967ac4629daa9d64]

## Detection ideas
- Alert on device registrations with device name matching regex pattern `^MH-[0-9A-F]{16}$`. [967ac4629daa9d64]
- Flag device registrations reporting Windows build `10.0.19041.928` (ROADtools default). [967ac4629daa9d64]
- Detect device name reuse: same device name appearing in registrations across multiple Entra tenants within 24 hours, or the same device name registered multiple times in the same tenant. [967ac4629daa9d64]
- Correlate device code authentication with subsequent device registration: query sign-in logs for `authenticationMethod='deviceCode'` or `AuthenticationDetails` containing `deviceCode`, then join to audit logs on `UserPrincipalName` for `Add device` operations within 1 hour. [967ac4629daa9d64]
- Alert on device registrations where the registering user has no prior device registration history (first device for that account). [967ac4629daa9d64]
- Monitor for access to OneDrive, SharePoint, or Exchange from devices registered within the past 24 hours, especially if no password-based authentication preceded the access. [967ac4629daa9d64]

## Response checks
- Immediately delete all rogue devices from Entra ID device inventory. Use device name pattern matching or manual review of recent registrations.
- Revoke all refresh tokens and sessions for affected user identities. Use Azure AD PowerShell `Revoke-AzureADUserAllRefreshToken` or Microsoft Graph API `revokeSignInSessions` endpoint.
- Reset passwords for all affected users AFTER deleting rogue devices and revoking tokens. Password reset alone does not invalidate PRTs from registered devices.
- Audit all data accessed from rogue devices. Query Office 365 audit logs for file downloads, email access, and exfiltration activity. Treat all accessed data as potentially compromised.
- Block device code authentication via Entra Conditional Access if not operationally required. Test policy in report-only mode first to identify legitimate use cases.
- Review and strengthen phishing controls: email filtering for device code phishing lures, user awareness training on device code authentication prompts, and monitoring for devicelogin.microsoft.com usage.
- If PhaaS infrastructure is identified, share IOCs with peer organizations and threat intelligence platforms to enable proactive blocking.

## Pitfalls
- Primary Refresh Tokens survive password resets. If you reset passwords before deleting the rogue device, the attacker retains access via PRT. Remediation order matters: device deletion first, then token revocation, then password reset. [967ac4629daa9d64]
- Device name reuse across organizations is an infrastructure clustering signal, but absence of reuse does not prove separate actors. Single-use device names may indicate higher OPSEC or automated generation. [967ac4629daa9d64]
- ROADtools build `10.0.19041.928` is a tool fingerprint, not an actor fingerprint. Multiple actors and PhaaS platforms can use ROADtools. Treat it as a technique indicator, not attribution. [967ac4629daa9d64]
- Device code authentication is a legitimate Microsoft-supported flow for headless devices, Azure CLI, and certain applications. Blocking it may break operational workflows. Audit application usage before enforcing Conditional Access blocks. [967ac4629daa9d64]
- PhaaS platforms (Tycoon2FA, Greatness, Kali365) commoditize this technique. Attributing to a specific PhaaS kit requires additional infrastructure or lure content overlap beyond device code flow + ROADtools. [967ac4629daa9d64]
- The campaign affected 305 organizations with 468 devices over November 2024-December 2024. If your telemetry shows no detections, verify that Entra audit log ingestion and device inventory monitoring are functioning. [967ac4629daa9d64]
- Entra sign-in logs may not populate `authenticationMethod` field consistently. Use `AuthenticationDetails` field as fallback for detecting `deviceCode` string. [967ac4629daa9d64]

## Open questions
- What phishing lure was used to trick victims into entering device codes—email, SMS, malicious advertisement, compromised website?
- Was this campaign a single threat actor or a PhaaS operation (Tycoon2FA, Greatness, Kali365)?
- How were the 46 device names distributed and reused across the 305 organizations—sequential assignment, random selection, or infrastructure pool?
- What specific data was exfiltrated from OneDrive, SharePoint, or Exchange? Were credentials, financial data, or intellectual property targeted?
- Were there common characteristics among the 305 targeted organizations (industry vertical, geographic region, company size)?
- What is the full infrastructure pattern for the phishing lures: domains, IPs, hosting providers, certificate history?
- Did any rogue devices remain active beyond 10 days, or was 10 days the maximum observed TTL?

## Sources
- 967ac4629daa9d64-threat: https://www.bleepingcomputer.com/news/security/device-code-phishing-campaign-plants-rogue-devices-in-305-entra-tenants/
