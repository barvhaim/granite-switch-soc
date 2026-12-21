---
agent: threat
version: 1
updated: '2026-12-15'
last_confirmed: '2026-12-15'
sources: 1
claims: 73
single_source_claims: 18
uncited_claims: 55
confidence: low
from_proposal: 20261130-192427.json
---

# Zimbra identity boundary bypass: email impersonation via SaveDraftRequest, GraphQL rate limit bypass for credential stuffing

## When it applies
- Zimbra Collaboration Suite (ZCS) investigations where authenticated users send email as other mailboxes without proper delegation.
- Email impersonation attacks where messages appear in victim Sent folders but were not sent by the victim.
- Authentication brute-force or credential stuffing campaigns targeting Zimbra Network Edition that evade rate limiting.
- Enterprise email system authorization bypass investigations where SOAP and GraphQL endpoints have divergent security controls.

## Triage signals
- Sent folder messages where the authenticated session user does not match the From address. [13f70c40072aac4d]
- SaveDraftRequest SOAP API calls where the authenticated user identity differs from the sender address in the draft, especially when no delegation grant exists between accounts. [13f70c40072aac4d]
- Batched GraphQL authentication requests from single source IPs exceeding normal rate limits without triggering IP lockout counters. [13f70c40072aac4d]
- GraphQL authentication volume significantly exceeding SOAP login path volume from the same source IP. [13f70c40072aac4d]
- Zimbra Network Edition instances showing credential stuffing patterns (many failed logins from same IP without lockout). [13f70c40072aac4d]
- Authorization bypass evidence in Zimbra SOAP logs where low-privilege accounts successfully invoke operations requiring delegation or administrative rights. [13f70c40072aac4d]

## Investigation path
1. **When investigating Zimbra email impersonation, check victim Sent folders for messages the victim did not send.** CVE-2026-73571 exploits Zimbra SaveDraftRequest SOAP handling to send email as another local mailbox without proper delegation grant validation. The key artifact is that impersonated messages appear in the *victim's* Sent folder, not the attacker's—this proves the flaw affects internal mailbox writes. Query Zimbra logs for SaveDraftRequest calls where `AuthenticatedUser != SenderAddress` and correlate with Sent folder contents. [13f70c40072aac4d]

2. **Trace the SaveDraftRequest SOAP API authorization chain.** For CVE-2026-73571 exploitation:
   - Pull Zimbra SOAP audit logs for SaveDraftRequest API calls
   - Extract authenticated user identity from SOAP session
   - Extract sender address from draft message parameters
   - Check if delegation grant exists between authenticated user and sender mailbox
   - Confirm whether authorization check executed before draft save operation
   
   The vulnerability occurs when authorization checks are missing or incomplete in the draft-saving function—authorization may exist for direct send operations but not for SaveDraftRequest. [13f70c40072aac4d]

3. **For GraphQL rate limit bypass (CVE-2026-93637), compare lockout behavior between SOAP and GraphQL authentication endpoints.** Zimbra Network Edition's GraphQL endpoint allows batched authentication requests that bypass source-IP lockout counters protecting the SOAP login path. To investigate:
   - Pull authentication logs for both SOAP login and GraphQL authentication endpoints
   - Count failed authentication attempts per source IP for each endpoint
   - Check if IP lockout triggers at expected thresholds for SOAP but not GraphQL
   - Identify whether GraphQL batch operations aggregate lockout counts or reset per-batch
   - Correlate successful credential stuffing attempts with GraphQL usage patterns
   [13f70c40072aac4d]

4. **Reconstruct credential stuffing campaigns using GraphQL batch requests.** For CVE-2026-93637 exploitation:
   - Identify source IPs sending batched GraphQL authentication requests
   - Extract username lists and attempt counts per batch
   - Measure authentication attempt rate (attempts per minute) compared to SOAP login rate limits
   - Check if any batched attempts succeeded (credential stuffing hit)
   - Pivot on successful authentication sessions to identify compromised accounts
   [13f70c40072aac4d]

5. **Develop detection and hunting queries using the Msf::Exploit::Remote::HTTP::Zimbra mixin patterns.** Metasploit Framework's Zimbra mixin provides canonical identity resolution, mailbox-server lookup, and version parsing. When building Zimbra detections:
   - Use SOAP authentication patterns from the mixin for baseline expected behavior
   - Implement mailbox-server lookup to identify which backend server handled the request
   - Parse Zimbra version strings to determine affected vs. patched versions
   - Apply canonical identity resolution to normalize usernames across different formats (@domain, local-part, email address)
   [13f70c40072aac4d]

6. **Hunt for other Zimbra SOAP endpoints with similar authorization bypass weaknesses.** CVE-2026-73571 affects SaveDraftRequest; similar gaps may exist in related endpoints. Check:
   - ForwardRequest (forwarding as another user)
   - BounceMsg (bouncing messages as another mailbox)
   - SendMsg (direct send operations—likely protected but verify)
   - Any endpoint accepting sender/mailbox identity parameters
   
   Test whether delegation/permission checks execute before each operation. Missing checks in draft handlers often indicate similar gaps elsewhere. [13f70c40072aac4d]

7. **For SaveDraftRequest exploitation, determine if impersonated sends are distinguishable from legitimate delegated sends post-exploitation.** Check Zimbra audit logs for:
   - Presence/absence of delegation grant at time of send
   - SOAP request source IP and authenticated session details
   - Any flags or metadata distinguishing SaveDraftRequest calls from normal delegated operations
   
   This determines whether forensic artifacts can retroactively identify exploitation vs. legitimate use. [13f70c40072aac4d]

8. **Assess GraphQL endpoint implementation differences across Zimbra versions.** CVE-2026-93637 affects Zimbra Network Edition; check if:
   - Open Source Edition has GraphQL authentication endpoint
   - Rate limiting implementation differs between editions
   - Batch request handling has changed across versions
   - Other Zimbra GraphQL endpoints (not authentication) have similar bypass patterns
   [13f70c40072aac4d]

## Detection ideas
- **SaveDraftRequest authorization bypass (CVE-2026-73571):** Alert on Zimbra SaveDraftRequest SOAP API calls where authenticated user identity differs from sender address in the draft, especially when no delegation grant exists between accounts. Cross-reference with Sent folder queries to detect messages where sender does not match authenticated session user. [13f70c40072aac4d]

- **GraphQL rate limit bypass (CVE-2026-93637):** Monitor Zimbra GraphQL authentication endpoint for batched authentication requests from single source IPs. Alert when batch authentication attempts exceed normal rate limits without triggering IP lockout counters. Compare GraphQL authentication volume against SOAP login path for anomalies—flag when GraphQL volume is 2×+ SOAP volume from same IP. [13f70c40072aac4d]

- **Credential stuffing via GraphQL:** Detect high-frequency batched GraphQL authentication requests (>50 attempts per minute) from single source IPs, especially when SOAP login rate limits would have blocked equivalent traffic. Alert on successful authentication following failed batch attempts. [13f70c40072aac4d]

- **Email impersonation post-exploitation:** Query Sent folders for messages where message metadata (authenticated user, source IP) does not align with From address. Flag messages sent via SaveDraftRequest API with no matching delegation grant in Zimbra's permission database. [13f70c40072aac4d]

- **SOAP endpoint authorization anomalies:** Alert on SOAP API calls to privileged operations (SaveDraftRequest, ForwardRequest, BounceMsg, SendMsg) where authenticated user lacks necessary permissions or delegation grants. Baseline normal delegated-send patterns and flag deviations. [13f70c40072aac4d]

## Response checks
- Immediately audit all Sent folders in Zimbra for messages where sender does not match authenticated session user during the suspected exploitation window. Reset passwords for any accounts used in impersonation.
- Review and enforce delegation grant requirements on all SOAP endpoints that accept sender/mailbox identity parameters (SaveDraftRequest, ForwardRequest, BounceMsg, SendMsg). Ensure authorization checks execute before operations, not just at submission.
- Implement consistent rate limiting across SOAP and GraphQL authentication endpoints. Ensure batch request lockout counters aggregate correctly across all requests in a batch.
- Deploy Metasploit-style logging and monitoring that captures authenticated user identity, sender address, delegation grants, and operation type for all SOAP/GraphQL email operations.
- Rotate credentials for accounts that may have been compromised via GraphQL credential stuffing campaigns. Check for follow-on activity (email forwarding rules, inbox access, data exfiltration) from successfully stuffed accounts.
- Audit Zimbra version and patch status—ensure CVE-2026-73571 and CVE-2026-93637 patches are applied. Version-specific behavior may differ; validate fixes in test environments before production deployment.

## Pitfalls
- **SaveDraftRequest vs. SendMsg authorization differences are a common pattern.** Draft-saving functions often lack the same authorization controls as direct send operations. When auditing email systems, test every endpoint that modifies mailbox state, not just user-facing send operations. [13f70c40072aac4d]

- **Impersonated messages landing in victim's Sent folder is stronger evidence than recipient delivery.** This proves the flaw affects internal mailbox writes and is not just a spoofing or relay issue. Use Sent folder artifacts as primary forensic evidence. [13f70c40072aac4d]

- **GraphQL and SOAP endpoints may have divergent security controls despite serving the same function.** When mapping attack surface, enumerate GraphQL batch capabilities and compare rate limiting, authentication, and authorization against traditional SOAP/REST APIs. GraphQL batch operations may aggregate or reset counters incorrectly. [13f70c40072aac4d]

- **Delegation grant presence/absence is the decisive factor for distinguishing legitimate vs. exploitation.** A low-privileged user requesting to send as a high-privilege account is benign if delegation exists; it's privilege escalation if not. Cross-reference SOAP logs with Zimbra's delegation database. [13f70c40072aac4d]

- **Zimbra SOAP response timing or error messages may differ between authorized and unauthorized operations.** When hunting for authorization bypasses, baseline normal delegated-send response patterns and flag deviations—timing anomalies or unexpected success codes can indicate exploitation. [13f70c40072aac4d]

- **Metasploit modules for Zimbra provide reusable patterns for authentication, session management, and identity resolution.** Leverage the Msf::Exploit::Remote::HTTP::Zimbra mixin approach when building detections or investigative tooling—don't reimplement SOAP plumbing from scratch. [13f70c40072aac4d]

## Open questions
- What is the full scope of Rapid7's 'Breaking Zimbra Identity Boundaries, Part One' research—are there additional vulnerabilities not yet disclosed in subsequent parts?
- What specific authentication patterns or batch sizes trigger the GraphQL rate limit bypass most reliably for hunting?
- What are the observable differences in Zimbra SOAP response timing or error messages when SaveDraftRequest authorization checks are bypassed versus legitimate delegation?
- Are there other Zimbra SOAP endpoints beyond SaveDraftRequest that share similar authorization bypass weaknesses?
- What forensic artifacts remain in Zimbra logs when CVE-2026-73571 is exploited—can impersonated sends be distinguished from legitimate delegated sends post-exploitation?
- What is the lockout counter reset logic for GraphQL batch requests—does each batch reset the counter or do failures aggregate across batches?
- Does Zimbra Open Source Edition have a GraphQL authentication endpoint, and if so, is it similarly vulnerable?
- What percentage of Zimbra installations use delegation features, and how common are legitimate SaveDraftRequest calls for non-owner mailboxes?

## Sources
- 13f70c40072aac4d-threat: https://www.rapid7.com/blog/post/pt-metasploit-wrap-up-breaking-zimbra-s-identity-boundaries