---
agent: threat
version: 1
updated: '2026-12-15'
last_confirmed: '2026-12-15'
sources: 1
claims: 46
single_source_claims: 34
uncited_claims: 12
confidence: low
from_proposal: 20261120-201043.json
---

# OAuth application persistence via cloud project lifecycle abuse (GhostToken technique)

## When it applies
- Investigations of persistent OAuth access where victims cannot locate or revoke applications in their account management interfaces.
- Cloud platform security reviews involving OAuth applications, especially multi-tenant applications with broad scope grants.
- Incident response cases where OAuth tokens remain valid after victim password resets or attempts to revoke application access.
- Security research into cloud provider identity and access management (IAM) mechanisms.
- Cases involving GCP projects with OAuth clients where project lifecycle events (deletion, suspension, restoration) coincide with security incidents.

## Triage signals
- OAuth token API responses where `displayText` field equals `clientId` field, indicating the OAuth application's display name cannot be retrieved. [816bda0329a57cf1]
- Active OAuth refresh tokens exist for applications whose parent GCP project is in pending deletion state (30-day window before full purge). [816bda0329a57cf1]
- User reports of OAuth applications they cannot find in 'Apps with access to your account' management page despite knowing they authorized access. [816bda0329a57cf1]
- GCP projects containing OAuth clients showing repeated delete-restore cycles within the 30-day pending deletion window. [816bda0329a57cf1]
- OAuth access tokens successfully refreshing and granting data access despite parent application being invisible in user management interfaces. [816bda0329a57cf1]

## Investigation path
1. **Query OAuth tokens.list API for displayText anomalies.** When analyzing OAuth token infrastructure, check whether `displayText` equals `clientId` in API responses. This field mismatch signals backend retrieval failures indicating deleted/suspended resources that still maintain active permissions. [816bda0329a57cf1]

2. **Extract GCP project identifier from OAuth client ID.** GCP project identifiers appear at the beginning of OAuth application client IDs. Parse the client ID to determine the parent project, then pivot to project state and ownership data for attribution. This links suspicious tokens back to infrastructure control. [816bda0329a57cf1]

3. **Check GCP project state for OAuth clients with active tokens.** Query GCP project metadata to determine if projects containing OAuth clients are in pending deletion state. Cross-reference with OAuth tokens.list API to identify active refresh tokens whose parent project is deleted. This correlation confirms project lifecycle abuse. [816bda0329a57cf1]

4. **Trace GCP Audit Logs for delete-restore cycles.** Pull Admin Activity logs filtering on `DeleteProject` and `UndeleteProject` method calls. Look for repeated cycles within 180-day windows (GCP audit retention). Correlate delete timestamps with OAuth token creation dates and last-used timestamps to identify tokens created before deletion that remain active during the hidden state. [816bda0329a57cf1]

5. **Test token persistence through project lifecycle transitions.** When you identify a suspicious OAuth application, test whether tokens persist through: (1) OAuth client deletion from Credentials page (tokens invalidate within 1 hour), (2) entire project deletion via Manage resources (tokens remain valid, app becomes invisible), (3) project restoration from pending deletion (old refresh tokens re-enable, fully functional). This confirms the GhostToken attack pattern. [816bda0329a57cf1]

6. **Enumerate granted scopes and assess data access risk.** For tokens persisting through project deletion, enumerate granted OAuth scopes (Gmail, Drive, Calendar, Photos, GCP services). Note that Gmail scopes are revoked on password change but Drive/Calendar/Photos/GCP access persists, creating different remediation paths. Map which data the attacker can still access despite app invisibility. [816bda0329a57cf1]

7. **Validate attacker control window via restore timing.** When an attacker controls the OAuth application and GCP project, they can: (1) delete project to hide app from victim, (2) restore project on-demand to use tokens for data access, (3) re-delete to re-hide app. The application briefly reappears during restoration but the time window is attacker-controlled. Analyze project state change frequency to estimate how often attacker accessed victim data. [816bda0329a57cf1]

8. **Correlate with victim password reset events.** Check whether victim changed passwords after OAuth authorization. Password resets revoke Gmail-scoped tokens but other scopes persist. If the attacker maintains access after password reset, this confirms scope persistence and victim's inability to revoke via standard remediation. [816bda0329a57cf1]

9. **Hunt for historical GhostToken exploitation (pre-April 2023 patch).** For incidents between June 2022 (technique disclosure to Google) and April 2023 (patch deployment), query GCP Audit Logs for DeleteProject/UndeleteProject patterns correlated with OAuth token usage. Join token metadata (token_status, token_last_used) with project state (state='PENDING_DELETION') to find active tokens whose parent project was deleted and tokens were used during the hidden state. [816bda0329a57cf1]

10. **Assess similar risks in other cloud providers.** GhostToken exploits GCP project lifecycle mechanics. Investigate whether similar project/resource lifecycle abuse vectors exist in AWS (account suspension), Azure (subscription deletion), or other OAuth/OIDC providers where application visibility depends on parent resource state. [816bda0329a57cf1]

## Detection ideas
- **OAuth API anomaly detection:** Alert when OAuth tokens exist for applications where `displayText` equals `clientId` in tokens.list API response, indicating potential project deletion state abuse. [816bda0329a57cf1]
- **Project lifecycle abuse detection:** Monitor GCP projects containing OAuth clients for repeated delete-restore cycles within the 30-day pending deletion window, especially if user tokens remain active. Flag projects with >2 delete-restore cycles in 90 days. [816bda0329a57cf1]
- **Active tokens for deleted projects:** Alert when active OAuth refresh tokens exist for applications whose parent GCP project is in pending deletion state. Join OAuth token metadata with GCP project state queries. [816bda0329a57cf1]
- **Token usage during project deletion:** For OAuth tokens, correlate last_used timestamp with parent project deletion timestamp. Alert if token_last_used > project_deletion_time, indicating use during the hidden state. [816bda0329a57cf1]
- **Invisible app persistence hunt:** Enumerate tokens via tokens.list API that do NOT appear in user's 'Apps with access to your account' page. This mismatch indicates possible abuse or vulnerable states (requires correlation between API and UI data). [816bda0329a57cf1]

## Response checks
- When GhostToken abuse is confirmed, immediately revoke ALL OAuth tokens for the affected application via tokens.list API, not just via user management UI (which won't show the hidden app).
- Delete the malicious GCP project permanently (do not just move to pending deletion) to ensure tokens cannot be re-enabled via restoration.
- For victims, rotate credentials for all services the OAuth application accessed (Gmail, Drive, Calendar, Photos, GCP). Password reset alone is insufficient for non-Gmail scopes.
- Audit all GCP projects owned by your organization for OAuth clients; baseline normal delete-restore patterns to detect abuse.
- Implement monitoring for GCP Audit Log events (DeleteProject, UndeleteProject) correlated with OAuth token creation and usage patterns.
- For OAuth applications you operate, document and monitor project lifecycle dependencies; implement alerts for unexpected project state changes.
- Review cloud provider identity and access management (IAM) configurations to understand which resource lifecycle states affect application visibility versus token validity.

## Pitfalls
- Development and testing projects legitimately cycle through deletion/restoration; baseline normal project lifecycle patterns in your environment before alerting on repeated cycles. Attackers can evade detection by slowing cycles to months (OAuth tokens expire after 6 months without use). [816bda0329a57cf1]
- Password reset is insufficient remediation for GhostToken. While Gmail-scoped tokens are revoked on password change, Drive/Calendar/Photos/GCP tokens persist, allowing continued attacker access despite victim remediation attempts. [816bda0329a57cf1]
- The displayText=clientId anomaly appears for ANY deleted OAuth client, not just GhostToken abuse. Deleting an OAuth client from Credentials page (without deleting the project) also produces this API response, but those tokens invalidate within 1 hour. Confirm project-level deletion to distinguish GhostToken from benign client removal. [816bda0329a57cf1]
- OAuth token enumeration via tokens.list API requires user authentication. Defenders cannot centrally query all users' tokens without individual user cooperation or admin-level APIs (which may not exist for consumer Google accounts). Hunt strategies differ for Google Workspace (org-level APIs) versus consumer accounts. [816bda0329a57cf1]
- Google patched GhostToken in April 2023 by displaying pending-deletion apps in the management interface. Post-patch, the technique no longer hides applications from users. Historical hunting is still valuable for incidents between June 2022 and April 2023. [816bda0329a57cf1]
- GCP Audit Logs retention is 400 days for Admin Activity logs, 30 days for Data Access logs (unless extended). When hunting historical GhostToken use, older incidents may lack log coverage. Prioritize recent activity within retention windows. [816bda0329a57cf1]
- Similar techniques may exist in other cloud providers (AWS, Azure) but require separate research. Do not assume identical mechanics; test project/subscription/account lifecycle interactions with OAuth/OIDC token validity independently per provider. [816bda0329a57cf1]

## Open questions
- Were there any in-the-wild exploitation instances of GhostToken before the April 2023 patch? [816bda0329a57cf1]
- How would defenders retrospectively identify if GhostToken was used against their users between June 2022 disclosure and April 2023 patch? [816bda0329a57cf1]
- Do similar project lifecycle abuse vectors exist in other cloud providers (AWS, Azure) OAuth/OIDC implementations? [816bda0329a57cf1]
- What percentage of OAuth applications used in the wild request Gmail scopes (which would be revoked by password change) vs other persistent scopes? [816bda0329a57cf1]
- Can GCP project deletion audit logs be correlated with OAuth token usage patterns to hunt for historical exploitation? [816bda0329a57cf1]
- What is the typical dwell time for OAuth tokens in GhostToken scenarios—how long between project deletion and victim detection? [816bda0329a57cf1]
- Are there other GCP resource lifecycle states (suspension, billing disabled, organization policy changes) that affect OAuth application visibility while maintaining token validity? [816bda0329a57cf1]

## Sources
- 816bda0329a57cf1-threat: https://astrix.security/ghosttoken-exploiting-gcp-application-infrastructure-to-create-invisible-unremovable-trojan-app-on-google-accounts/