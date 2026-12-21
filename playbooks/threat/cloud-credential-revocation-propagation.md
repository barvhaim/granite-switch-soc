---
agent: threat
version: 1
updated: '2026-12-15'
last_confirmed: '2026-12-15'
sources: 1
claims: 52
single_source_claims: 18
uncited_claims: 34
confidence: low
from_proposal: 20261209-165358.json
---

# AWS credential revocation propagation delays and incident response timing

## When it applies
- Incident response to AWS IAM access key or credential leaks (GitHub commits, stolen laptops, insider threats, compromised CI/CD)
- Investigating unauthorized AWS API activity after credential revocation
- Threat modeling for cloud credential exposure scenarios
- Security architecture design for credential rotation and emergency response procedures
- Post-incident timeline reconstruction when credentials were revoked but activity continued

## Triage signals
- CloudTrail events using revoked accessKeyId continuing 5-10 minutes after revocation API call returned
- Lambda Invoke or DynamoDB operations with revoked credentials succeeding for approximately 285 seconds post-revocation (100% consistency observed)
- S3, EC2, or DynamoDB operations with revoked credentials showing request/denial alternation pattern for 5-10 minutes (median 78 flip-flops per connection, up to 390 observed)
- AssumeRole sessions created from compromised keys continuing to work after source key deletion (up to 12-hour session lifetime)
- Presigned S3 URLs signed with compromised credentials remaining valid ~9 minutes post-revocation (median with new connections)
- Regional timing differences: us-east-1 showing faster denials (70s S3 median) versus 460-583s in ap-southeast-1/sa-east-1

## Investigation path
1. **When responding to credential leak, establish incident timeline assuming at least 11 minutes of residual access post-revocation.** The measured worst case was 10 minutes 46 seconds across 410 trials. Community folklore of "~4 seconds" is empirically false. Plan containment actions with this window in mind. [0229788f2b3230b3]

2. **Document revocation timestamp from CloudTrail (DeleteAccessKey, PutUserPolicy, AttachUserPolicy, PutUserPermissionsBoundary, or SetSecurityTokenServicePreferences API calls) synchronized against time.aws.com via NTP.** This becomes your time-zero for measuring the residual access window. First denials arrive quickly (2-8 seconds median), but last successful requests occur much later. [0229788f2b3230b3]

3. **Query CloudTrail for AssumeRole events where requestParameters.accessKeyId equals the compromised key during the exposure window.** Each AssumeRole creates a downstream session that survives source key deletion unless separately revoked. These sessions remain valid for their full lifetime (up to 12 hours for role sessions, 36 hours for GetSessionToken/GetFederationToken). [0229788f2b3230b3]

4. **For each role identified in step 3, apply the AWSRevokeOlderSessions managed policy pattern to that role.** Set the revocation timestamp to just before the compromise window. The source key deletion does NOT terminate downstream role sessions—you must revoke sessions on each assumed role separately. This is the most commonly missed containment step. [0229788f2b3230b3]

5. **If the compromised credential was an IAM user (not role), apply AWSRevokeOlderSessions to the user itself for GetSessionToken and GetFederationToken sessions.** These sessions are created directly from the user, aren't tied to roles, and survive key deletion. Keep the policy in place for up to 36 hours (maximum session lifetime). [0229788f2b3230b3]

6. **Analyze post-revocation CloudTrail activity by service to understand per-service cache behavior:**
   - **IAM and STS:** Fastest denial (9-44s median last success). These services check authorization state most frequently.
   - **Lambda and DynamoDB (kept connections):** Fixed ~285-second cache window (100% consistency across all trials). Expect all requests to succeed for approximately 4-5 minutes regardless of revocation method, then abruptly stop.
   - **S3, EC2, DynamoDB (new connections):** Long propagation tails (279-585s median). Requests alternate between success/denial as they hit different front-end hosts with unsynchronized caches. Median 78 flip-flops observed, up to 390 in worst case.
   [0229788f2b3230b3]

7. **Correlate activity by AWS region.** us-east-1 shows significantly faster propagation (70s S3 median, 202s DynamoDB) versus other regions (460-583s S3, 525-594s DynamoDB). First denials arrive uniformly (~7.5s), so regional differences come from service fleet cache TTLs, not IAM replication lag. When scoping impact, do not assume us-east-1 timing represents global behavior. [0229788f2b3230b3]

8. **Search CloudTrail for presigned URL generation (GetObject with presign, PutObject with presign) by the compromised key before revocation.** Presigned URLs follow similar revocation timing to normal API calls: ~549s median with new connections, ~17s with kept connections. URLs signed before revocation remain valid for approximately 9 minutes regardless of revocation method. Regional patterns match normal S3 access (149s us-east-1 vs 537-585s elsewhere). [0229788f2b3230b3]

9. **When reconstructing attacker access window, search for connection keep-alive patterns.** Services like DynamoDB with persistent connections allow revoked credentials for the full cache window (285s). New connections cause alternating success/denial as requests distribute across the service fleet. Count flip-flop events in CloudTrail (errorCode="AccessDenied" interleaved with successful requests from same accessKeyId) to identify this pattern. [0229788f2b3230b3]

10. **Document which revocation method was used, but do not use it to estimate residual access duration.** Testing showed no meaningful timing difference between: delete key, inline deny policy, attach AWSDenyAll, AWSDenyAll permission boundary, revoke older sessions, or SCP deny. All methods show the same ~285s Lambda/DynamoDB cache and ~5-10 minute S3/EC2/DynamoDB tail. Choose revocation method based on operational reversibility and coverage needs, not speed. [0229788f2b3230b3]

11. **For role-chaining scenarios (role A assumes role B), trace the full chain.** If an attacker used the compromised key to assume role A, then used role A to assume role B, you must revoke sessions on both role A and role B separately. The chain breaks the direct relationship between the initial key and downstream access. Query CloudTrail for nested AssumeRole events using userIdentity.arn from earlier AssumeRole responses. [0229788f2b3230b3]

## Detection ideas
- **Post-revocation activity by service (high-confidence compromise indicator):** Alert when CloudTrail shows Lambda Invoke, DynamoDB GetItem/PutItem/Query/Scan, S3 GetObject/PutObject, or EC2 RunInstances events where userIdentity.accessKeyId matches a revoked key AND eventTime is 300+ seconds (5 minutes) after the revocation timestamp. The 5-minute cache window makes this a high-confidence indicator that the key was actively used during the compromise window.
- **AssumeRole chain without revocation:** Flag AssumeRole events where requestParameters.accessKeyId was revoked within past 12 hours, but the assumed role has not had AWSRevokeOlderSessions applied. This detects the most commonly missed containment step.
- **Presigned URL abuse post-revocation:** When a key is revoked, search CloudTrail for prior GetObject/PutObject presign operations and monitor S3 access logs for requests to those URLs continuing 5-10 minutes post-revocation.
- **Regional timing anomaly:** When investigating suspected stolen credentials, compare last-seen activity timestamp across regions. If activity in non-us-east-1 regions continues 3-8 minutes longer than us-east-1, this matches expected cache propagation delays and suggests the credential was broadly used.

## Response checks
- When revoking credentials, immediately search for and document all AssumeRole events using that accessKeyId, then separately revoke sessions on every role that was assumed—do not assume deleting the source key is sufficient.
- Keep AWSRevokeOlderSessions policies in place for minimum 12 hours (role sessions) or 36 hours (user sessions) after revocation to cover maximum session lifetimes.
- In post-incident reports, document the actual observed residual access window (last successful CloudTrail event post-revocation), not the theoretical ~4 seconds from community folklore. This data point is evidence quality for incident scope.
- For high-value credentials (production admin, billing access, security tooling), test revocation propagation timing in your own environment and regions using the open-source harness at github.com/tokarev-artem/aws-credential-revocation-measured before you need it in an incident.
- Rotate credentials that may have been used to generate presigned URLs separately from API key rotation—the URLs remain valid independently of the key's revocation state for approximately 9 minutes.
- In environments where connection keep-alive is common (Lambda functions with persistent backends, long-running EC2 worker processes), plan for full 285-second Lambda/DynamoDB cache windows even after revocation.

## Pitfalls
- **The "4 seconds" folklore is false.** It likely originated from early anecdotal testing or IAM/STS-only observations (which do show 9-44s medians). Actual worst-case across services is 10 minutes 46 seconds. Do not use 4 seconds in runbooks or incident response plans. [0229788f2b3230b3]
- **Deleting the source key does NOT terminate AssumeRole sessions.** This is the most critical operational gap. 100% of trials confirmed STS sessions retained full access for the entire 30-minute test period after source key deletion. You must separately revoke sessions on each assumed role. [0229788f2b3230b3]
- **Regional timing is NOT uniform.** us-east-1 is NOT representative of global behavior. If you test in us-east-1 and see 70-second S3 propagation, do not assume the same timing in ap-southeast-1 (median 557s) or sa-east-1 (583s). Test in the regions you defend or assume worst-case 10+ minutes. [0229788f2b3230b3]
- **No AWS-native revocation method is faster than others.** Testing showed delete key, inline deny, managed policy attachment, permission boundary, session revocation, and SCP all have the same propagation delays. Do not waste incident time debating which method to use for speed—they are equivalent. Focus on coverage (did you revoke all role sessions?) and reversibility (can you restore if needed?). [0229788f2b3230b3]
- **Connection keep-alive extends the access window for some services.** DynamoDB in particular accepts revoked credentials for the full ~285-second cache window when connections are kept alive. New connections cause the alternating success/denial pattern. If investigating a DynamoDB-heavy intrusion, assume full cache window, not just first-denial time. [0229788f2b3230b3]
- **Presigned URLs are independent of API key state.** The URLs themselves contain the signature; revoking the key that signed them does not immediately invalidate the URLs. They follow service-level cache timing (~9 minutes for S3). If the compromised key was used to sign URLs, treat those URLs as separate revocable artifacts and monitor for their use. [0229788f2b3230b3]
- **Write operations were not tested.** The research measured read-only operations (GetObject, Invoke, GetItem, etc.). PutObject, RunInstances, and other write operations may have different cache behavior. Assume similar timing in the absence of evidence, but note the gap in measurement. [0229788f2b3230b3]
- **The test was conducted November 26-28, 2024.** AWS caching behavior may change over time. For high-stakes environments, periodically re-run measurements using the open-source harness to detect behavioral changes. [0229788f2b3230b3]

## Open questions
- Do write operations (PutObject, RunInstances, CreateVolume, etc.) have different revocation propagation times than the read-only operations tested?
- How do resource-based policies (S3 bucket policies, KMS key policies naming the user ARN directly) behave during revocation compared to identity-based policies?
- What is the revocation behavior for KMS grants, VPC endpoint policies, and AWS Identity Center (SSO) sessions?
- Do requests originating from outside AWS (Internet-based API calls, not Lambda) show different timing patterns than the Lambda-probe architecture tested?
- Have revocation delays improved or changed since the November 2024 test period?
- Do higher request rates (above the 10 requests/second tested) affect cache expiration timing?
- What is the presigned URL revocation timing for services other than S3 GetObject (e.g., DynamoDB, Lambda, CloudFront signed URLs)?
- Why does DynamoDB show such consistent ~288-second cache behavior (100% of trials, all regions) while other services show high variance?
- What is the cache architecture difference between IAM/STS (fast, 9-44s) and Lambda/DynamoDB (fixed 285s) and S3/EC2 (variable, 279-585s)?

## Sources
- 0229788f2b3230b3-threat: https://hackernoon.com/i-revoked-aws-credentials-410-times-heres-what-i-found?source=rss
