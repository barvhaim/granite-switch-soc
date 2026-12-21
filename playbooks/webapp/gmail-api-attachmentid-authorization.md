---
agent: webapp
version: 1
updated: '2026-12-15'
last_confirmed: '2026-12-15'
sources: 1
claims: 43
single_source_claims: 20
uncited_claims: 23
confidence: low
from_proposal: 20261129-081407.json
---

# Gmail API Attachment Authorization Bypass via Non-Deterministic IDs

The Gmail API's users.messages.attachments.get method can expose authorization flaws when attachment identifiers are non-deterministic (changing on each request) and long-lived. If the API generates new valid attachmentIds each time a message is accessed, and these IDs grant access without re-validating authorization, attackers can collect IDs from their own account and use them to access attachments from other accounts—especially problematic when third-party apps store these IDs.

## When this applies

- Gmail API integrations
- Google Workspace applications with email access
- Third-party apps with gmail.readonly or gmail.modify scopes
- Any API where sub-resource identifiers (attachmentIds, fileIds) are treated as bearer tokens
- Multi-parameter endpoints with resource and sub-resource IDs

## Triage signals

- API methods returning different identifiers on repeated calls to the same resource
- Sub-resource identifiers (attachmentId, fileId) used in separate API calls from parent resource (messageId)
- Long-lived API tokens or identifiers that don't expire
- Third-party applications storing resource identifiers rather than re-fetching them
- Multi-parameter endpoints where some parameters may not be validated

## Investigation path

1. **Call parent resource method multiple times** → Request users.messages.get for the same message repeatedly *(via Gmail API)* → Observe if attachmentId values change between calls [cbb2bfaff8c95bd8-webapp]
2. **Test historical attachment identifiers** → Save attachmentIds from days or weeks ago *(via API response logging)* → Attempt to access attachments using old IDs to test longevity [cbb2bfaff8c95bd8-webapp]
3. **Test cross-parameter validation** → Use valid messageId from your account with attachmentId from different account *(via users.messages.attachments.get API)* → Check if request succeeds [cbb2bfaff8c95bd8-webapp]
4. **Test parameter necessity** → Replace messageId with arbitrary value like 'foo' while keeping valid attachmentId *(via API manipulation)* → If attachment still returns, messageId is not being validated [cbb2bfaff8c95bd8-webapp]
5. **Test attachmentId as bearer token** → Use attachmentId obtained from one account to access from different account *(via Cross-account API testing)* → If successful, attachmentId alone grants access without authorization checks [cbb2bfaff8c95bd8-webapp]

## Common vulnerable patterns

- **Non-deterministic identifiers**: Same resource returns different valid IDs on each access [cbb2bfaff8c95bd8-webapp]
- **Missing cross-parameter validation**: API validates one parameter (messageId) but not whether sub-resource (attachmentId) belongs to it [cbb2bfaff8c95bd8-webapp]
- **Bearer token identifiers**: Sub-resource IDs grant access without re-checking caller authorization [cbb2bfaff8c95bd8-webapp]
- **Long-lived IDs**: Identifiers remain valid for extended periods (year+) expanding exploitation window [cbb2bfaff8c95bd8-webapp]

## Proof of impact

- **Cross-account access**: Demonstrate retrieving attachment content from account you don't have access to
- **ID longevity**: Show that old attachmentIds (months/years) remain valid
- **Parameter validation**: Prove messageId is not validated by using arbitrary values
- **Third-party risk**: Document OAuth apps that have stored attachmentIds and could exploit them

## Detection ideas

```heuristic
Monitor users.messages.attachments.get API calls where: 1) The attachmentId was generated more than 30 days ago, 2) The calling account differs from the message owner, 3) The messageId parameter contains invalid or arbitrary values
```

```query
Alert on Gmail API audit logs showing users.messages.attachments.get requests with high frequency from single caller accessing attachments across multiple mailboxes, or where messageId parameter validation fails but attachment is still returned.
```

## Pitfalls

- Brute-forcing attachmentIds is typically infeasible due to high entropy
- Testing requires legitimate access to multiple accounts
- Third-party app abuse may be hard to prove without cooperation from app developers
- Some multi-account access may be legitimate (delegated access, shared mailboxes)
- Authorization may be checked in some paths but not others

## Related techniques

- IDOR via UUID enumeration
- Bearer token theft and replay
- OAuth token abuse
- Multi-tenant authorization bypass

## Takeaways

- When an API returns different identifiers for the same resource on repeated calls, test whether all historical identifiers remain valid—this suggests a backend association table that may have authorization gaps [cbb2bfaff8c95bd8-webapp]
- On multi-parameter API endpoints (especially those with resource IDs like messageId and sub-resource IDs like attachmentId), systematically test which parameters are actually validated: try arbitrary values like 'foo', wrong-but-valid IDs, and cross-account IDs for each parameter independently [cbb2bfaff8c95bd8-webapp]
- When one API method correctly enforces authorization (like users.messages.get returning only accessible attachmentIds) but another method accepts those IDs as input (like users.messages.attachments.get), test whether the second method re-validates authorization or trusts that the caller legitimately obtained the ID [cbb2bfaff8c95bd8-webapp]
- For APIs that handle sensitive data via indirect references (IDs, tokens, handles), consider that third-party apps may store these references; if the references themselves grant access without authorization checks, they are functionally equivalent to the raw data and create a long-lived risk [cbb2bfaff8c95bd8-webapp]
- Test the longevity of API tokens and identifiers—replay old IDs from historical responses to check if they still grant access, as this extends the exploitation window and may reveal persistent authorization bypasses [cbb2bfaff8c95bd8-webapp]
- When testing Google or Microsoft APIs for bounties, unexpected API behavior (like non-immutable IDs) is a strong signal to investigate further for authorization issues [cbb2bfaff8c95bd8-webapp]

## Real-world cases

- Gmail API Attachment Bypass (Google VRP): Material Security engineers discovered that calling users.messages.get multiple times on the same message returned different valid attachmentIds each time, and all historical IDs (year+) remained valid. The users.messages.attachments.get method accepted arbitrary messageId values (including 'foo') as long as a valid attachmentId was provided, proving the messageId parameter was not validated. Any authenticated Google user could access any Gmail attachment if they possessed a valid attachmentId, with no authorization check on whether they had permission to access that mailbox. Third-party apps with Gmail access that stored attachmentIds created a persistent exploitation risk. [cbb2bfaff8c95bd8-webapp]

## Open questions

- What is the actual expiration time for attachmentIds, if any? Testing showed at least one year validity. [cbb2bfaff8c95bd8-webapp]
- How many third-party applications stored attachmentIds during the vulnerability window? [cbb2bfaff8c95bd8-webapp]
- Were there any indicators in Google's logs that this vulnerability was exploited before disclosure? [cbb2bfaff8c95bd8-webapp]
- What is the exact format and entropy of attachmentId values that made brute-forcing impractical? [cbb2bfaff8c95bd8-webapp]

## Sources

- [cbb2bfaff8c95bd8-webapp](https://material.security/blog/how-material-security-uncovered-a-vulnerability-in-gmail-api)
