---
agent: hunter
version: 1
updated: '2026-12-15'
last_confirmed: '2026-12-15'
sources: 1
claims: 22
single_source_claims: 22
uncited_claims: 0
confidence: low
from_proposal: 20261206-031755.json
---

# Entra Agent Identity blueprint consent phishing (BluePhishing) and agent-identity abuse

## When it applies
- The tenant uses or allows Microsoft Entra Agent Identity, and a user or admin may have consented to a third-party *agent blueprint* through a phishing link [eb9b8cd02eafed09].
- New service principals with agent-identity context appear that you did not provision, or agent identities run Graph queries nobody expected [eb9b8cd02eafed09].

## How the technique works (one source, researcher-reproduced)
- The attacker creates a blueprint in their own tenant with signInAudience=AzureADMultipleOrgs. This option is set via Graph/PowerShell only; the portal does not expose it. They add a client secret and requiredResourceAccess with inheritable permissions [eb9b8cd02eafed09].
- The victim follows an admin or user consent link built from the blueprint ID (same shape as an OAuth app consent URL, e.g. adminconsent with the .default scope). A blueprint principal is then created in the victim tenant with an implicit AgentIdentity.CreateAsManager permission that cannot be revoked [eb9b8cd02eafed09].
- The attacker gets a client-credentials token against the victim tenant using the secret from their own tenant. They then create agent identities in the victim tenant via the Graph AgentIdentity service principal endpoint, up to 250 per blueprint. This needs only the tenant ID (OpenID Connect discovery) and a sponsor user object ID (GetCredentialType enumeration) [eb9b8cd02eafed09].
- Tokens for those identities come from the autonomous agent flow (an fmi_path exchange). Permissions inherited through user consent do not show in the portal or Graph. The sponsor can be removed after provisioning. The blueprint ID is the same in every victim tenant [eb9b8cd02eafed09].

## Investigation path
1. **Reproduce it in a lab before writing detections.** Build a test blueprint in a tenant you control, set the multi-tenant audience via Graph/PowerShell, build the consent link, consent from a test victim tenant, request a client-credentials token, create an agent identity, and get a Graph token. Record which audit events each step produces in the victim tenant. The researchers' insight came from this hands-on testing, not from documentation [eb9b8cd02eafed09].
2. In AuditLogs, pull 'Consent to application' and 'Add service principal' events whose target resources mention agentIdentity or blueprint. Extract the blueprint/app ID, the consenting user, the permissions, and whether the publisher is external or unverified [eb9b8cd02eafed09].
3. Group by blueprint ID. Several users consenting to the same external blueprint, or one blueprint principal creating many agent identities, means a campaign [eb9b8cd02eafed09].
4. Check AADServicePrincipalSignInLogs for the blueprint authenticating to Graph from IPs outside the vendor's expected ranges [eb9b8cd02eafed09].
5. Because inherited permissions are not visible, get a token for each suspect agent identity in a controlled way (or use a permission-checker tool) and inspect the runtime claims [eb9b8cd02eafed09].
6. Correlate consent time with email or proxy logs showing the user opening an external consent URL within 24 h [eb9b8cd02eafed09].
7. Review agent-identity Graph activity: bulk user/group enumeration (GraphRunner-style), mail or file access [eb9b8cd02eafed09].

## Detection ideas (reconstructed)
- **Agent blueprint consent (KQL)**: 'Consent to application' where permissions or target mention AgentIdentity, agent or blueprint, by a user outside IT, for an unverified or external publisher. FP: legitimate agent rollouts; keep an allowlist of approved blueprint IDs [eb9b8cd02eafed09].
```kql
AuditLogs
| where OperationName in ("Consent to application", "Add service principal")
| where tostring(TargetResources) has_any ("agentIdentity", "blueprint", "AgentIdentity")
| extend appId = tostring(TargetResources[0].id), appName = tostring(TargetResources[0].displayName),
         actor = tostring(InitiatedBy.user.userPrincipalName)
| summarize Events=count(), Actors=make_set(actor), Ops=make_set(OperationName) by appId, appName
| order by Events desc
```
- **Bulk agent identity creation**: one blueprint principal creating more than 5 agent identities, or any creation by a principal not on the provisioning allowlist (Sigma on 'Add service principal' + agentIdentity) [eb9b8cd02eafed09].
- **Consent URL in mail/proxy**: login.microsoftonline.com adminconsent or authorize URLs with an unknown client_id arriving in external email [eb9b8cd02eafed09].
- **Recon**: unusual volumes of GetCredentialType requests against your tenant (only visible if you have that telemetry) [eb9b8cd02eafed09].
- **Evasion**: single-tenant blueprints aimed at one target defeat multi-tenant audience filters. Key on the consent event and blueprint ID instead [eb9b8cd02eafed09].

## Pitfalls
- Detect at the blueprint consent step. Once identities exist, one blueprint can spread across 250 of them [eb9b8cd02eafed09].
- The portal does not show inherited permissions. Do not mark an agent identity low-risk based on the portal view [eb9b8cd02eafed09].
- Agents acting autonomously is expected behaviour, so anomaly detection has to focus on Graph query patterns rather than the fact of non-interactive sign-ins [eb9b8cd02eafed09].
- Restrict user consent for third-party apps and agent blueprints. It is unclear whether defaults block blueprint consent (open question) [eb9b8cd02eafed09].

## Sources
- eb9b8cd02eafed09-hunter: https://www.proofpoint.com/us/blog/threat-insight/BluePhishing-Initial-Access-via-Third-Party-Agent-Blueprint-Consent
