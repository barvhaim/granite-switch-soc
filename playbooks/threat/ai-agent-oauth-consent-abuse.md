---
agent: threat
version: 1
updated: '2026-12-15'
last_confirmed: '2026-12-15'
sources: 1
claims: 48
single_source_claims: 16
uncited_claims: 32
confidence: low
from_proposal: 20261120-223527.json
---

# AI agent identity and blueprint consent abuse (BluePhishing)

## When it applies
- OAuth consent phishing investigations in environments that have deployed or are testing AI agents with Entra ID.
- Security assessments of organizations adopting AI agent capabilities, particularly those using Entra ID blueprints.
- Incidents involving suspicious consent grants to applications or blueprints with agent identity permissions.
- Governance reviews of AI agent identity management and consent flows.

## Triage signals
- Consent grants to blueprints or applications requesting agent identity permissions where the blueprint/application was created within the last 7 days. [e114f7dc9842221b]
- Low-volume consent events (< 5 consents) to unverified publishers requesting agent-related permissions, especially outside business hours. [e114f7dc9842221b]
- Single-user consents to external blueprints that are not organizationally approved or known. [e114f7dc9842221b]
- Agent identity creation events occurring shortly after blueprint consent by non-IT/admin users. [e114f7dc9842221b]
- Automated or high-volume API activity from newly created agent identities immediately following consent. [e114f7dc9842221b]

## Investigation path
1. **When evaluating OAuth consent events in Entra ID, check whether the environment supports AI agent identities and blueprints.** Query `AuditLogs` for `OperationName` containing "Consent to application" or "Add app role assignment" where `ConsentType` contains "blueprint" or `AppDisplayName` contains "agent". This extends the traditional OAuth consent phishing attack surface. [e114f7dc9842221b]

2. **Correlate blueprint consent events with agent identity creation.** Join Entra ID audit logs on application ID and time window: consent event → agent identity creation within minutes/hours → agent API activity. This temporal correlation shows the full attack chain from phishing to operational abuse. Look for consents by non-IT/admin users followed by agent creation, which is abnormal. [e114f7dc9842221b]

3. **For suspicious blueprint consent, rapidly assess application metadata and consent context.** Check:
   - Application creation date (< 7 days is high risk)
   - Publisher verification status (unverified is high risk)
   - Consent timing (outside business hours is suspicious)
   - User consent history (first-time consent to this type of app is suspicious)
   - Number of consents across organization (single-digit suggests targeted phishing vs. widespread adoption)
   [e114f7dc9842221b]

4. **Baseline organizationally approved blueprints and agent identities.** Enumerate which blueprints are sanctioned by IT/security and which agent identities are known. Any consent to external or unknown blueprints, especially single-user consents, warrants investigation. Build a known-good inventory from change management records, IT provisioning tickets, and approved vendor lists. [e114f7dc9842221b]

5. **Trace agent API activity across all connected services.** Once an agent identity is created via malicious blueprint consent, it operates with granted privileges across M365, Azure resources, and AI model APIs. Query activity logs for the agent identity across all services to determine scope of post-exploitation. Look for higher-volume automated actions than typical user behavior, as agents enable scalable automated abuse. [e114f7dc9842221b]

6. **Reconstruct the phishing delivery mechanism.** Work backward from consent event to identify how victim was tricked. Check email (phishing message with consent link), browser history (malicious website with embedded consent flow), or collaboration platform messages (Teams/Slack phishing). Agent identity consent phishing may use similar lures to traditional OAuth consent phishing: fake IT notifications, urgent security updates, productivity tool offers. [e114f7dc9842221b]

7. **Assess governance gaps in AI agent identity management.** Review whether organization has policies for:
   - Which users can consent to blueprints
   - Whether admin approval is required for agent identity permissions
   - Monitoring and auditing of agent identity creation and usage
   - Lifecycle management for agent identities (periodic review, automatic expiration)
   Absence of these controls increases risk of scalable automated attacks beyond traditional OAuth abuse. [e114f7dc9842221b]

## Detection ideas
- Alert on blueprint or agent-related consent events (OperationName "Consent to application" or "Add app role assignment") where ConsentType contains "blueprint" or AppDisplayName contains "agent", AND consent count < 5 across organization (low adoption may indicate targeted phishing). [e114f7dc9842221b]
- Flag consent grants where application creation date < 7 days AND publisher is unverified AND consent occurs outside business hours OR user has not previously consented to similar applications. [e114f7dc9842221b]
- Detect agent identity creation events within 1 hour of blueprint consent where consenting user is not in IT/admin roles. Join `AuditLogs` consent events with agent identity creation events on application ID. [e114f7dc9842221b]
- Alert on rapid application registration followed by consent grant within short window (1 hour). Use KQL join on `TargetResources[0].id` to link app registration with consent. [e114f7dc9842221b]
- Monitor for deviations from organizationally approved blueprint baseline: alert on consent to any blueprint not in approved inventory, especially single-user consents. [e114f7dc9842221b]

## Response checks
- Immediately revoke consent for malicious blueprints and remove created agent identities. Unlike traditional OAuth where revoking app removes its access, agent identities may persist independently after blueprint consent; ensure both the consent and the resulting agent identity are terminated.
- Audit all API activity performed by the compromised agent identity across all connected services (M365, Azure resources, AI model APIs) to determine scope of compromise. Agent identities may have accessed data or performed actions across multiple service boundaries.
- Reset credentials for the user who granted consent, and review their account for additional compromise indicators (other suspicious consents, unusual authentication patterns, mailbox rules).
- Review and enforce consent policies: require admin approval for blueprints requesting agent identity permissions, restrict which users can consent to external applications, and implement conditional access policies for consent events.
- Implement monitoring for blueprint consent and agent identity creation. Add these event types to SOC dashboards and alerting workflows.
- Educate users about AI agent consent phishing risks. Traditional OAuth consent training should be updated to include blueprint consent scenarios.

## Pitfalls
- This is a proof-of-concept technique disclosed by Proofpoint researchers; no real-world campaigns have been publicly reported yet. Treat it as an emerging threat and prepare detections proactively, but do not over-prioritize over known active threats. [e114f7dc9842221b]
- Not all organizations have AI agent capabilities enabled or in use. Check whether your Entra ID tenant has access to blueprint features before investing heavily in agent-specific detections. The technique only applies to environments with AI agent adoption.
- Agent identity API activity may have different behavioral patterns than user or service principal activity. Build baselines specific to agent identities rather than applying user behavior analytics directly; agents are expected to be more automated and higher-volume.
- Blueprint consent alone does not prove compromise. Organizations may legitimately adopt AI agent blueprints; correlate consent with application metadata (creation date, publisher, consent volume) and post-consent activity before escalating.
- Governance gaps in AI agent identity management are often due to rapid adoption of emerging technology. Lack of policies is not necessarily negligence; it may reflect that the feature is new and security processes are catching up. Work with IT/engineering to establish controls rather than blocking adoption entirely.

## Open questions
- What specific Entra ID permissions or scopes can be requested through malicious blueprint consent? The card does not list permission types.
- Are there current detection capabilities in Entra ID audit logs that distinguish legitimate vs suspicious blueprint consent events beyond volume-based heuristics?
- What is the actual implementation of the proof-of-concept phishing delivery mechanism—email, link, embedded consent flow, or other vector?
- How do agent identities created via blueprint consent appear in Entra ID telemetry compared to service principals or managed identities? Are there unique audit event codes or fields?
- What is the timeline for when AI agent blueprint features become generally available vs currently in preview? Threat model may change based on adoption rate.
- Are there existing real-world campaigns attempting this technique or is it purely theoretical at this stage?
- What API endpoints or Microsoft Graph calls are used by agent identities, and can these be used for detection?

## Sources
- e114f7dc9842221b-threat: https://infosec.exchange/@threatinsight.rss#3240ad89dbed
