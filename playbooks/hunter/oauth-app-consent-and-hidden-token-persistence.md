---
agent: hunter
version: 1
updated: '2026-12-15'
last_confirmed: '2026-12-15'
sources: 2
claims: 23
single_source_claims: 20
uncited_claims: 2
confidence: medium
from_proposal: 20261206-032612.json
---

# OAuth app consent abuse and hidden-token persistence (GhostToken, BluePhishing / Entra agent blueprints)

## When it applies
- A victim consented to a third-party OAuth app or AI-agent blueprint, and the attacker keeps access through the granted tokens or agent identity [816bda0329a57cf1, e114f7dc9842221b].
- Cloud identity platforms where deleting, suspending or pending-deleting the parent resource hides an app from the user but doesn't kill its tokens [816bda0329a57cf1].

## How the activity was found (reusable)
- **GhostToken started from a metadata anomaly.** A tokens.list API result had `displayText` equal to `clientId`, meaning the backend couldn't resolve the client [816bda0329a57cf1].
- **The researchers then tested each deletion path:**
  - Deleting the client on the Credentials page reproduced the anomaly, but the token died and re-auth failed [816bda0329a57cf1].
  - Deleting the whole GCP project also reproduced it, *and* hid the app from "Apps with access to your account" [816bda0329a57cf1].
  - Restoring the project from pending deletion re-enabled the old refresh token [816bda0329a57cf1].
  - Result: an attack loop of hide → restore → use → re-delete inside the 30-day limbo. Patched April 2023 by keeping pending-deletion apps visible [816bda0329a57cf1].
- **BluePhishing:** proof-of-concept extension of consent phishing to Entra ID AI-agent blueprints. Victim consent to a malicious blueprint creates an agent identity with the granted privileges, and weak agent governance enables automated post-exploitation. One source, short post [e114f7dc9842221b].

## Investigation path
1. Enumerate the user's granted tokens and apps through the API, not only the UI. Flag entries whose display name can't be resolved (display name equals client ID) [816bda0329a57cf1].
2. Join token metadata with the parent resource state (project PENDING_DELETION, deleted client). Tokens created before deletion and used after it are suspicious [816bda0329a57cf1].
3. For every removal path (UI, API, parent deletion, password change), confirm revocation actually happened. Password change revokes Gmail-scoped Google tokens but not Drive, Calendar or GCP scopes [816bda0329a57cf1].
4. Entra: review consent events for blueprints and apps. Correlate them with agent-identity provisioning, not only service-principal adds, and compare against the org-approved blueprint catalog [e114f7dc9842221b].

## Detection ideas (reconstructed)
- **GhostToken loop:** GCP Admin Activity logs showing `DeleteProject` ≥2 and `UndeleteProject` ≥1 for the same project within 180 days. Dev projects cause FPs. Evaded by cycling slowly, but still within the 6-month token life [816bda0329a57cf1].
- **Cheap single-source check:** tokens.list rows where displayText == clientId. Investigate any that are still in use [816bda0329a57cf1].
- **Token used while parent is gone:** token refresh or use while its project is PENDING_DELETION [816bda0329a57cf1].
- **Entra consent (AuditLogs):**
  - Watch `Consent to application`, `Consent to blueprint` and `Add service principal`, especially with Mail.*, Files.* or User.Read.All scopes [e114f7dc9842221b].
  - Flag consent to blueprints that aren't in the catalog [e114f7dc9842221b].
  - Targeted phishing shows few consents (<5 users), while legitimate rollouts are org-wide [e114f7dc9842221b].
```kql
AuditLogs
| where OperationName in ("Consent to application", "Consent to blueprint", "Add service principal")
| extend App = tostring(TargetResources[0].displayName), AppId = tostring(TargetResources[0].id)
| summarize Users = make_set(tostring(InitiatedBy.user.userPrincipalName)), N = count() by App, AppId, bin(TimeGenerated, 1d)
| where N < 5   // join with approved-blueprint catalog; drop known apps
```

## Pitfalls
- Keyword rules on "agent" or "AI" app names are trivially evaded. Key on consent velocity, scopes and catalog membership instead [e114f7dc9842221b].
- Visibility in the UI does not prove revocation. Always check token state through the API [816bda0329a57cf1].
- BluePhishing has no published API details yet. Treat the detections as hypotheses [e114f7dc9842221b].

## Sources
- 816bda0329a57cf1-hunter: https://astrix.security/ghosttoken-exploiting-gcp-application-infrastructure-to-create-invisible-unremovable-trojan-app-on-google-accounts/
- e114f7dc9842221b-hunter: https://infosec.exchange/@threatinsight.rss#3240ad89dbed
