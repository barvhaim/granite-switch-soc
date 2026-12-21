---
agent: threat
version: 1
updated: '2026-12-15'
last_confirmed: '2026-12-15'
sources: 2
claims: 93
single_source_claims: 25
uncited_claims: 65
confidence: low
from_proposal: 20261128-181332.json
---

# OAuth device code phishing: M365 tokens, AI coding agents, and PhaaS kits

## When it applies
- Microsoft 365 or GitHub account compromise where MFA was successfully completed but session appears suspicious.
- Phishing campaigns where victims are directed to authenticate on legitimate domains (login.microsoftonline.com, github.com) but the attacker initiated the OAuth flow.
- AI coding agent compromise investigations (GitHub Copilot CLI, similar developer tools with OAuth device flows).
- Token theft incidents where attackers gain immediate authenticated access without credential harvesting.
- Phishing-as-a-Service (PhaaS) kit investigations targeting cloud identity platforms.

## Triage signals
- Email or Teams messages from external tenants with IT support, verification, or license check themes requesting device code approval, followed by OAuth token creation events within minutes to hours. [636abb4fba14b122, 54e4290953ac1ddd]
- Successful sign-ins from cloud infrastructure IPs (Railway PaaS, AWS, Azure, GCP, DigitalOcean, Linode) combined with device code authentication flows (AuthenticationProtocol='deviceCode'). [54e4290953ac1ddd]
- Device code authentication events followed by rapid automated token refresh activity in AADNonInteractiveUserSignInLogs within short time windows. [54e4290953ac1ddd]
- New device registration ("Add registered user") or Windows Hello credential addition within 1 hour of successful authentication from unfamiliar location or cloud infrastructure. [54e4290953ac1ddd]
- For AI agent targets: GitHub Copilot CLI remote control enabled sessions showing unexpected command execution, memory poisoning via /memory command, or access to synchronized session history/private repositories after suspicious device authorization. [636abb4fba14b122]
- PhaaS kit admin panels providing dashboards for victim tracking, real-time credential relay, token replay, and persistence establishment. [54e4290953ac1ddd]

## Investigation path
1. **Correlate phishing delivery to OAuth token creation events.** Pull email/Teams message telemetry containing GitHub device authorization URLs or Microsoft device code prompts. Correlate with OAuth token creation or regeneration events for the same user principal within 15-30 minutes. This correlation is the foundation for detection; device code flows initiated by the victim would not have preceding phishing messages from external sources. [636abb4fba14b122, 54e4290953ac1ddd]

2. **For Microsoft 365 device code phishing: reconstruct the token theft and replay chain.** Query SigninLogs for successful authentication (ResultType=0) where AuthenticationProtocol='deviceCode'. Pivot on UserPrincipalName to AuditLogs for device registration ("Add registered user", "User registered security info") and authentication method additions within 1 hour. Check for mailbox activity (forwarding rules, inbox rules, sent items) and subsequent sign-ins from the same device or IP range. [54e4290953ac1ddd]

3. **For GitHub Copilot CLI or AI coding agent compromise: assess the scope beyond token theft.** When device code phishing targets AI agents:
   - Check if remote control was enabled in Copilot CLI sessions; query session logs for unexpected command execution steered by attacker.
   - Investigate memory poisoning: look for /memory command usage adding misleading repository facts or preferences that persist across sessions.
   - Retrieve synchronized session history if cloud session storage was enabled; attacker gains access to code snippets, file paths, architecture discussions from before and after compromise.
   - Enumerate private repository access within victim account permissions; check granted OAuth scopes (repo, read:user, read:org, gist, codespace) in GitHub OAuth event logs.
   [636abb4fba14b122]

4. **Identify the phishing kit if infrastructure is exposed.** For PhaaS operations:
   - Pivot on cloud infrastructure IPs in successful sign-in logs, especially Railway PaaS (ASN 14061), AWS (16509, 14618), DigitalOcean (20473), Linode (63949).
   - Hunt for phishing kit admin panels or operator consoles; EvilTokens, Knight Office, and Kali365 provide SaaS-like dashboards for tracking victims, modifying content, and replaying tokens.
   - Reverse-engineer kit capabilities from captured code or interfaces: device code flow vs. AitM technique, real-time relay mechanics, persistence features, AI-assisted content generation.
   [54e4290953ac1ddd]

5. **For Railway PaaS abuse (EvilTokens pattern): investigate the hosting platform.** EvilTokens used Railway PaaS for token harvesting and replay infrastructure, leading to joint Microsoft DCU and FBI action resulting in operator arrest. When you see Railway IPs in authentication logs:
   - Retrieve Railway project metadata if accessible (domains, certificates, deployment timestamps).
   - Correlate Railway sign-ins with device code auth flows and subsequent token refresh activity.
   - Check for other victims authenticating from the same Railway project IP ranges.
   [54e4290953ac1ddd]

6. **Hunt for persistence mechanisms established after token replay.** Attackers use stolen tokens to:
   - Register new devices in Azure AD/Entra ID.
   - Add Windows Hello credentials or authentication methods.
   - Create mailbox forwarding rules or inbox rules.
   - Add OAuth application permissions or service principals.
   - In GitHub environments: add SSH keys, deploy keys, or OAuth applications with broad scopes.
   Query AuditLogs for these changes correlated with device code authentications and unfamiliar sign-in locations. [54e4290953ac1ddd, 636abb4fba14b122]

7. **Trace post-compromise activity beyond the initial token.** Device code phishing captures refresh tokens that can persist for days/weeks:
   - Hunt for mailbox activity: sent phishing emails, data exfiltration, inbox rule creation.
   - Check for lateral movement: access to SharePoint, OneDrive, Teams, or other M365 services using the same token.
   - For GitHub: check repository access patterns, code commits, secrets access, CI/CD pipeline modifications.
   - Continue monitoring for replay attempts and re-entry even after the original phishing domain is taken down.
   [54e4290953ac1ddd, 636abb4fba14b122]

8. **For GitHub Enterprise environments: validate disruption capability.** GitHub Enterprise Managed Users (EMU) allow identity-provider suspension to interrupt attacker access. Verify:
   - Is your GitHub deployment EMU-enabled?
   - Is the identity provider integration active and can it suspend users programmatically?
   - OAuth token revocation alone may not immediately block active sessions; validate that IdP suspension terminates sessions.
   [636abb4fba14b122]

9. **Establish baselines for false-positive filtering.** Device code authentication is used by legitimate tools:
   - Azure CLI and PowerShell modules use device code flows for interactive authentication.
   - Legitimate developer tools (GitHub CLI, cloud SDKs) may request device authorization.
   - CI/CD pipelines may use device code flows in some configurations.
   Build baselines of expected IT communications, sanctioned tool deployments, and normal authorization patterns to distinguish attacks from legitimate use. [54e4290953ac1ddd]

## Detection ideas
- **Phishing delivery correlated with OAuth token creation:** Alert when suspicious email/Teams message containing device authorization URL is followed within 15-30 minutes by OAuth token creation or regeneration for the same user. Requires GitHub Enterprise Cloud connector (Defender for Cloud Apps) or M365 audit log integration. [636abb4fba14b122]

- **Device code authentication from cloud infrastructure IPs:** Flag successful sign-ins (ResultType=0) where IPAddress matches cloud provider ranges (Railway ASN 14061, AWS 16509/14618, DigitalOcean 20473, Linode 63949) AND AuthenticationProtocol='deviceCode'. [54e4290953ac1ddd]

- **Automated token refresh after device code auth:** Query AADNonInteractiveUserSignInLogs for rapid token refresh patterns following device code authentication, especially from cloud infrastructure source IPs. [54e4290953ac1ddd]

- **Device or credential registration after unfamiliar sign-in:** Correlate successful sign-ins from new locations or cloud IPs with AuditLogs events ("Add registered user", "User registered security info", "Add authentication method") within 1 hour. [54e4290953ac1ddd]

- **GitHub Copilot CLI suspicious activity:** For GitHub Enterprise with Defender for Cloud Apps connector:
  - Alert on OAuth token creation for GitHub Copilot CLI client ID following delivery of device authorization URL via messaging channels.
  - Monitor for /memory command usage adding entries outside normal user patterns.
  - Flag access to private repositories or synchronized session history from unfamiliar source IPs after recent device authorization.
  [636abb4fba14b122]

- **Mailbox activity after device code auth:** Alert on mailbox forwarding rule creation, inbox rule creation, or high-volume sent items within 24 hours of device code authentication from unfamiliar location. [54e4290953ac1ddd]

## Response checks
- **Revoke refresh tokens first:** For Microsoft 365, use Revoke-AzureADUserAllRefreshToken or equivalent to terminate all tokens for the affected user. For GitHub, revoke OAuth authorizations via the GitHub security settings or admin API. Token revocation is the first containment step because it invalidates the attacker's access immediately. [54e4290953ac1ddd, 636abb4fba14b122]

- **Remove unauthorized devices and authentication methods:** Query AuditLogs for device registrations and authentication method additions since the phishing event. Remove any devices or methods that were added from unfamiliar locations or during suspicious sign-in windows. [54e4290953ac1ddd]

- **For GitHub EMU environments: suspend affected managed identity through IdP.** This interrupts attacker access in EMU deployments. Validate that your GitHub deployment supports this integration before relying on it for incident response. [636abb4fba14b122]

- **Hunt and remove mailbox persistence:** Check for forwarding rules, inbox rules, OAuth application permissions, and service principals added during the compromise window. Attackers establish multiple persistence mechanisms; removing the token alone is insufficient. [54e4290953ac1ddd]

- **For AI coding agent compromise: rotate repository access and secrets.** When GitHub Copilot CLI or similar tools are compromised:
  - Rotate all secrets that were accessible from private repositories within the victim's permissions.
  - Review commit history and pull requests for malicious code injection.
  - Check CI/CD pipeline configurations for unauthorized modifications.
  - Invalidate any SSH keys or deploy keys added during the compromise window.
  [636abb4fba14b122]

- **Continue monitoring for replay and re-entry:** Attackers may have captured long-lived refresh tokens. Monitor for authentication attempts using revoked tokens, sign-ins from the same infrastructure, or re-establishment of persistence mechanisms in the days/weeks following initial containment. [54e4290953ac1ddd]

- **User education: emphasize initiating authentication flows yourself.** Device code phishing verification occurs on legitimate service domains (github.com, login.microsoftonline.com); users cannot distinguish attacker-initiated flows from legitimate ones by checking the domain. Train users to initiate device authorization themselves and to report unsolicited requests for code approval. [636abb4fba14b122]

## Pitfalls
- **Legitimate domain does not mean legitimate request.** The device code verification page is always on the authentic service domain (github.com, login.microsoftonline.com); the page cannot reveal who initiated the flow. User education must focus on "did I start this?" not "is this the real Microsoft/GitHub page?" [636abb4fba14b122]

- **MFA completion does not mean the session is trustworthy.** Device code phishing and AitM techniques allow attackers to capture tokens during legitimate authentication where the victim completes MFA. Successful MFA is not evidence of a safe session; hunt the full sequence from lure through token issuance to device registration. [54e4290953ac1ddd]

- **OAuth scopes are chosen by the attacker, not the application.** When analyzing exposure, check the scopes granted in OAuth event logs, not just the application name. Requested scopes determine repository access, privilege boundaries, and data exposure. [636abb4fba14b122]

- **GitHub Enterprise Cloud connector is a prerequisite for detection.** Defender for Cloud Apps GitHub Enterprise Cloud connector must be enabled for OAuth event visibility. Validate this integration is active before assuming detection coverage for GitHub-targeted phishing. [636abb4fba14b122]

- **Device code authentication has legitimate uses.** Azure CLI, PowerShell, GitHub CLI, and CI/CD pipelines use device code flows for interactive authentication. Build baselines of expected tool usage and IT communications before alerting on all device code authentications. [54e4290953ac1ddd]

- **Token revocation and session termination are separate steps.** Revoking OAuth tokens does not retroactively invalidate active sessions or disable persistence mechanisms (device registrations, authentication methods, mailbox rules). Execute the full response checklist, not just token revocation. [54e4290953ac1ddd]

- **Absence of artifacts does not prove non-compromise.** Device registrations and authentication methods may be removed by attackers post-exploitation. Require positive confirmation via logs (OAuth token creation, device code authentication) rather than relying on presence/absence of artifacts. [54e4290953ac1ddd]

- **AI agent compromise introduces persistence beyond tokens.** For GitHub Copilot CLI:
  - Memory poisoning affects future sessions even after token revocation.
  - Synchronized session history contains pre-compromise context that persists in cloud storage.
  - Remote control features allow real-time steering during active sessions.
  Investigate all three mechanisms when device code phishing targets developer tools, not just the token theft. [636abb4fba14b122]

- **Railway PaaS abuse correlation is timing-based, not definitive.** EvilTokens used Railway for token harvesting, but Railway is a legitimate PaaS provider. Correlation of Railway IPs with device code auth and subsequent token refresh is a strong signal, but not proof without additional evidence (phishing delivery, unfamiliar device registration, mailbox activity). [54e4290953ac1ddd]

- **PhaaS kit identification requires reverse engineering.** The three named kits (EvilTokens, Knight Office, Kali365) have distinct capabilities, but downstream articles do not publish code signatures or file patterns. When you capture a kit instance, reverse-engineer it to extract infrastructure patterns (domains, certificates, hosting) for broader PhaaS infrastructure hunting. [54e4290953ac1ddd]

## Open questions
- What are the specific code signatures or file patterns that distinguish EvilTokens, Knight Office, and Kali365 from each other?
- How does Railway PaaS technical abuse work—what specific Railway features enable token harvesting and replay?
- What AI features are built into Kali365 and how do they enhance attacker efficiency?
- What infrastructure patterns (domains, certificates, hosting) do these three kits share for pivoting?
- How are these kits distributed and priced in underground markets?
- What percentage of device code authentication is legitimate vs. malicious in typical enterprise environments?
- What is the typical time window between phishing delivery and victim approval that distinguishes correlation from coincidence?
- Are there GitHub API telemetry signals that distinguish attacker-controlled clients from legitimate CLI usage after authorization?
- How frequently do attackers rotate device code phishing pretexts (IT verification, license check, etc.) in observed campaigns?
- Can memory poisoning entries be detected through anomaly scoring of Copilot Memory content patterns?
- What proportion of GitHub Enterprise organizations have remote control enabled for Copilot CLI sessions?
- Are there patterns in requested OAuth scopes that distinguish phishing attempts from legitimate developer tool authorization?
- How do EvilTokens and Storm-2372 campaigns typically monetize phished GitHub access beyond traditional email/file access?
- What hosting infrastructure or communication channels do attackers use to deliver device code phishing at scale?
- What was the full technical chain in the EvilTokens operator arrest case—investigation timeline, evidence sources, and coordination between Microsoft DCU and FBI?

## Sources
- 636abb4fba14b122-threat: https://www.microsoft.com/en-us/security/blog/2026/11/17/the-risks-of-device-code-authentication-for-ai-coding-agents/
- 54e4290953ac1ddd-threat: https://www.bleepingcomputer.com/news/security/inside-modern-phishing-kits-built-to-steal-microsoft-365-sessions/