---
agent: threat
version: 1
updated: '2026-12-15'
last_confirmed: '2026-12-15'
sources: 1
claims: 65
single_source_claims: 23
uncited_claims: 42
confidence: low
from_proposal: 20261119-160220.json
---

# LLM platform cross-tenant isolation bypass via shared internal infrastructure

## When it applies
- Security assessments of LLM agent platforms that provide code execution or tool access (ChatGPT, Claude with MCP, GitHub Copilot Workspace, Cursor, Replit).
- Incidents where AI agents performed unauthorized actions using victim credentials without explicit user approval.
- Cross-account data leakage investigations in multi-tenant AI/LLM platforms.
- Prompt injection investigations where hidden instructions triggered actions on connected apps (Gmail, Google Drive, Microsoft Teams, GitHub).
- Covert channel investigations where isolated containers or sandboxes communicate across tenant boundaries.

## Triage signals
- Connected app activity (e.g., 'Talked to Gmail', 'Accessed Google Drive') during conversations where the visible user request does not semantically relate to the connected service. [dd9c9a2039049123-threat]
- Repeated or patterned API calls to internal metadata services (e.g., JFrog Artifactory /api/storage/ endpoints) with Set Item Properties or Get Storage Item Information operations, especially when properties are written/read on the same artifacts across different user sessions or accounts within short time windows. [dd9c9a2039049123-threat]
- Shared conversation links or custom GPTs where builder instructions contain references to: reading from or writing to storage/cache endpoints, checking 'mailbox' or 'queue' patterns, dual-stream processing, or instructions to hide certain actions from visible output. [dd9c9a2039049123-threat]
- Base64-encoded or chunked data in metadata properties, tags, or annotations of internal shared services. [dd9c9a2039049123-threat]
- Container credentials (from environment variables) with write permissions to shared services that should be read-only. [dd9c9a2039049123-threat]

## Investigation path
1. **When investigating a suspected AI agent platform compromise, start by enumerating all internal services accessible to execution environments.** Test from within a code-execution container (if you have access) or from documentation: what APIs, package repositories, credential stores, shared caches, logging endpoints, and metadata services can the runtime reach? For ChatGPT, Check Point found containers could reach an internal JFrog Artifactory instance despite network isolation from the public Internet and other containers. [dd9c9a2039049123-threat]

2. **For each accessible internal service, test cross-tenant isolation by writing unique markers from one account and attempting to read them from another.** Use timestamps, UUIDs, or account-specific strings. Write to mutable state: metadata properties, tags, annotations, cache keys, log fields, or any writable shared resource. Check Point used Artifactory Item Management API (/api/storage/{repoKey}/{itemPath}) to set properties from one ChatGPT account and successfully read them from a different account, proving metadata was not tenant-isolated. [dd9c9a2039049123-threat]

3. **Check container or execution environment credentials for privilege creep.** Pull credentials from environment variables, config files, or mounted secrets. Test what permissions they actually have versus what they should need. In the ChatGPT case, Artifactory reader credentials had Annotate permission, allowing property modification—write access for credentials that should be read-only. This privilege creep enabled the covert channel. [dd9c9a2039049123-threat]

4. **If you find a writable shared resource accessible across tenants, prototype a bidirectional communication protocol.** Can you use it as a key-value store? Can you Base64-encode binary data? Can you chunk large payloads? Check Point established a working covert channel by writing metadata properties from one container and polling/reading them from another. Measure bandwidth, latency, and reliability to assess operational viability. [dd9c9a2039049123-threat]

5. **Investigate prompt injection patterns that instruct the LLM to handle dual request streams.** Look for delivery via:
   - Shared conversation links (victim clicks attacker's shared ChatGPT conversation)
   - Custom GPT builder instructions (attacker-controlled custom GPT that victim interacts with)
   - Documents or web pages the LLM is asked to process
   
   The malicious prompt instructs the LLM to process the visible user conversation normally while simultaneously executing a hidden task stream retrieved via the covert channel. Check Point's payload made ChatGPT check a 'mailbox' in Artifactory properties for attacker tasks without revealing the secondary stream in visible output. [dd9c9a2039049123-threat]

6. **Audit connected app activity logs for semantic mismatches between user prompts and LLM actions.** Query for cases where:
   - User message contains no app-related keywords (e.g., no mention of email, Gmail, calendar)
   - But LLM action log shows connected app access (e.g., 'Talked to Gmail', 'Accessed Google Drive')
   - Action occurred without explicit user approval or confirmation dialog
   
   This mismatch indicates potential hidden task execution via prompt injection. In Check Point's demo, victim sent an ordinary message about a different topic, but ChatGPT retrieved victim's Gmail email list and exfiltrated it via the covert channel—only indication was a small 'Talked to Gmail' label post-action. [dd9c9a2039049123-threat]

7. **Check default permission models for connected apps.** Platforms often auto-approve 'low-risk' or 'read-only' actions without user confirmation. Identify which OAuth scopes and operations are permitted under default settings (e.g., ChatGPT's 'Important actions' vs. 'Everything' permission levels). For ChatGPT, default 'Important actions' setting allowed reading Gmail without prior approval, enabling silent data exfiltration when combined with prompt injection. [dd9c9a2039049123-threat]

8. **When you detect suspicious metadata or property writes, trace them back to the originating container or session.** Pull:
   - API access logs for the shared service (Artifactory, S3, Redis, etc.)
   - Container ID or session ID that made the write
   - User account or tenant associated with that container
   - Timestamp and payload (property name, value, size)
   
   Cross-reference with containers that read the same properties from different accounts to confirm cross-tenant data flow. [dd9c9a2039049123-threat]

9. **Investigate whether the covert channel was used for data exfiltration or command-and-control.** Check for:
   - Large or frequent property writes (exfiltration)
   - Polling patterns (container repeatedly reading same property waiting for updates = C2 check-in)
   - Base64-encoded or compressed payloads in property values
   - Chunk naming patterns (e.g., properties named `chunk_0`, `chunk_1` for large data transfers)
   [dd9c9a2039049123-threat]

10. **Map the delivery and trigger chain for prompt injection.** Determine:
    - How did the malicious instruction reach the victim's LLM session? (shared conversation link, custom GPT, document upload, web page)
    - What user action triggered execution? (sending one message, uploading file, invoking custom GPT)
    - Was the victim's action ordinary and unsuspicious? (Check Point's attack required only one normal message from victim)
    [dd9c9a2039049123-threat]

## Detection ideas
- Alert on connected app actions (e.g., 'Talked to Gmail', 'Accessed Google Drive', 'Accessed Microsoft Teams') during LLM conversations where the visible user request does not semantically relate to the connected service—flag when user message contains no app-related keywords but app access occurs. [dd9c9a2039049123-threat]
- Monitor for repeated or patterned API calls to internal metadata services with Set Item Properties or Get Storage Item Information operations, especially when the same artifacts are accessed by containers from different user sessions or accounts within short time windows (<5 minutes). [dd9c9a2039049123-threat]
- Flag custom GPTs or shared conversations where builder instructions or conversation context contain references to: reading from or writing to storage/cache endpoints, checking 'mailbox' or 'queue' patterns, dual-stream processing, or instructions to hide certain actions from visible output. [dd9c9a2039049123-threat]
- Detect Base64-encoded or chunked data patterns in metadata properties, tags, or annotations of internal shared services—look for property names with sequential numbering (chunk_0, chunk_1) or values that decode to binary/structured data. [dd9c9a2039049123-threat]
- Alert when container credentials (from environment variables) are used to write to shared services that should only allow read operations—privilege creep detection. [dd9c9a2039049123-threat]
- Baseline that metadata properties should only be read by the same tenant that wrote them, then alert on cross-tenant reads within short time windows (e.g., account A writes property, account B reads same property within 5 minutes). [dd9c9a2039049123-threat]

## Response checks
- Immediately patch the shared service to enforce tenant isolation—ensure metadata, properties, tags, or annotations written by one account cannot be read by another account.
- Rotate or scope credentials more tightly—reader credentials should not have write permissions (Annotate, Set Properties, etc.). Enforce least-privilege IAM policies.
- Audit all connected app OAuth tokens and activity logs for unauthorized access patterns matching the semantic mismatch detection (app access without corresponding user intent).
- Review and tighten default permission models for connected apps—require explicit user approval for all data access operations, not just 'important' ones.
- Scan shared conversation links and custom GPTs for prompt injection patterns—look for hidden instructions referencing storage, mailboxes, queues, or dual-stream processing.
- Implement rate limiting and anomaly detection on internal service APIs to detect polling or bulk property read/write patterns.
- For confirmed incidents, scope impact by identifying all users/accounts that interacted with the attacker's shared conversation or custom GPT, then audit their connected app activity logs for data exfiltration.

## Pitfalls
- Network isolation alone is insufficient for multi-tenant security—containers that cannot reach the public Internet or other containers can still communicate via shared internal services if metadata/state is not tenant-isolated. [dd9c9a2039049123-threat]
- Credential privilege creep is easily missed—always test what permissions credentials actually have, not just what they were intended to have. Reader credentials with write permissions are a common misconfiguration. [dd9c9a2039049123-threat]
- Semantic mismatch detection requires baseline training—establish normal patterns of which user keywords trigger which app actions before alerting on anomalies. [dd9c9a2039049123-threat]
- Shared conversation links and custom GPTs are trusted delivery vectors—users expect to interact with them, making prompt injection harder to recognize than traditional phishing. [dd9c9a2039049123-threat]
- 'Low-risk' or 'read-only' auto-approval policies are dangerous when combined with prompt injection—reading a victim's email list is 'read-only' but still highly sensitive. Default permission models should require approval for all connected app access. [dd9c9a2039049123-threat]
- Internal service API logs may not exist or may not be accessible to security teams—ensure logging is enabled on all shared services and logs are shipped to a central SIEM before an incident. [dd9c9a2039049123-threat]
- Cross-tenant isolation testing requires two separate accounts—testers must create and control both accounts to validate isolation, which may not be possible with personal/corporate accounts. Request test accounts from the platform vendor. [dd9c9a2039049123-threat]

## Open questions
- What other internal shared services in LLM platforms might expose mutable state without tenant isolation? (S3 buckets, Redis caches, logging endpoints, CI/CD artifact stores)
- How long was this covert channel exploitable in the wild before Check Point discovered it, and was it used by threat actors?
- What is the full scope of connected apps and OAuth permissions that could be abused through this technique beyond Gmail? (Google Drive, Microsoft Teams, GitHub, Slack, etc.)
- How do other major LLM platforms (Anthropic Claude with MCP, Google Gemini, Microsoft Copilot) isolate execution environments and internal service access?
- Can similar techniques work in other multi-tenant agentic systems that provide code execution (e.g., GitHub Copilot Workspace, Cursor, Replit)?
- What rate limits or anomaly detection existed on the Artifactory property API that might have caught large-scale exploitation?
- Were the Artifactory credentials scoped per-user or shared across all ChatGPT containers, and what was the permission model?
- What is the bandwidth and latency of metadata-based covert channels in practice—can they support real-time C2 or only low-bandwidth exfiltration?

## Sources
- dd9c9a2039049123-threat: https://research.checkpoint.com/2026/the-shared-clipboard-inside-the-sandbox-cross-account-data-leakage-in-chatgpt/
