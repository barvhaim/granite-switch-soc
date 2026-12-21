---
agent: hunter
version: 1
updated: '2026-12-15'
last_confirmed: '2026-12-15'
sources: 2
claims: 42
single_source_claims: 9
uncited_claims: 8
confidence: medium
from_proposal: 20261205-215537.json
---

# Cross-account vendor IAM role abuse after a SaaS vendor compromise (AWS AssumeRole with valid External ID)

## When it applies
- A third-party vendor's AWS account or credentials are compromised. The attacker uses the vendor's trust relationship (sts:AssumeRole with valid External IDs) to enter many customer accounts. Qubole case: vendor account 805246085872, 14–26 Oct 2026 [ee49f6e1570520e7][ee5e2ceda03abe1e].
- Customer-owned access keys created for a vendor integration are abused separately. In the Qubole case they were bulk-tested on 8 Oct within one hour, with activity over 8–11 Oct [ee49f6e1570520e7][ee5e2ceda03abe1e].
- Multiple customers see the same anomaly in one window. In the Qubole case, Sentra telemetry across customers revealed a campaign rather than isolated incidents [ee49f6e1570520e7][ee5e2ceda03abe1e].

## Triage signals
- AssumeRole from a vendor account where the source IP is outside the vendor's cloud ranges, e.g. VPN (Mullvad) or budget VPS (OVH). Legitimate vendor traffic came only from AWS [ee49f6e1570520e7][ee5e2ceda03abe1e].
- An IAM principal ID (AIDA…) never seen in legitimate vendor traffic, or a legitimate principal used from a non-cloud IP [ee49f6e1570520e7][ee5e2ceda03abe1e].
- Role session names that don't match vendor conventions. Attacker names were enumeration-flavoured (`quiam-enum`, `quiam-scope-full`) [ee49f6e1570520e7].
- A dormant role (no legitimate assumption in 30–90+ days) suddenly assumed. Most victim roles were unused but still trusted the vendor, and none had source-IP conditions [ee49f6e1570520e7][ee5e2ceda03abe1e].
- Broad enumeration right after assumption: ListBuckets, ListRoles, ListKeys, GetDatabases, DescribeClusters [ee49f6e1570520e7].
- Credential harvesting: GetFunctionConfiguration (Lambda env vars), ListSecrets/GetSecretValue, GetParameter(s)/GetParametersByPath, KMS ListKeys/GetKeyPolicy [ee49f6e1570520e7][ee5e2ceda03abe1e].
- GetCallerIdentity with a TruffleHog user-agent, which means stolen keys are being validated. The same tool validated Entra ID service principals and Okta OAuth credentials [ee49f6e1570520e7][ee5e2ceda03abe1e].
- Bulk S3 sequence ListObjects → HeadObject → GetObject, sometimes whole buckets in one session [ee49f6e1570520e7][ee5e2ceda03abe1e].

## Investigation path
1. **Filter AssumeRole by the vendor account ID** (userIdentity.accountId, or the role ARN's trust principal) across all accounts. Use org-wide CloudTrail; don't wait for self-reports [ee49f6e1570520e7][ee5e2ceda03abe1e].
2. **Split by source network.** Build the vendor's legitimate source set from history (AWS ip-ranges.json plus the vendor's documented ranges). Everything else is a lead [ee49f6e1570520e7][ee5e2ceda03abe1e].
3. **Track source IPs and principals over time as a timeline, not a list.** In Qubole the first activity came from one Mullvad IP (14 Oct), shifted mostly to an OVH VPS (from 15 Oct), and then on 18 Oct a second IAM user and a second Mullvad IP appeared. Each new principal or IP is a new pivot. Re-run the hunt for it, and note that a legitimate principal used from attacker IPs needs the IP condition [ee49f6e1570520e7].
4. **Session-name pattern analysis:** group all API calls by role session name, then cluster names. The prefix pattern reveals operator workflow (enum vs full-scope) and catches sessions that came from other IPs [ee49f6e1570520e7].
5. **Per-session activity:** enumeration → secrets/params/Lambda env → KMS → S3. List every secret, parameter and env var the role could read; all are presumed exposed [ee49f6e1570520e7][ee5e2ceda03abe1e].
6. **Credential validation trail:** GetCallerIdentity with TruffleHog UA in AWS. Then query Entra ID sign-in logs and Okta System Log for the same UA and IPs to find stolen app credentials being tried outside AWS [ee49f6e1570520e7][ee5e2ceda03abe1e].
7. **S3 scope:** use data events or S3 server access logs. Without them only ListBuckets/ListObjects-level management events exist, and object-level access can't be scoped [ee49f6e1570520e7][ee5e2ceda03abe1e].
8. **Threat intel on attacker IPs:** query Validin (or similar passive DNS/HTTP-content platforms) for artifacts hosted on the attacker VPS. Wiz found a bootable Linux ISO (`sso_agent.iso`) built for remote system compromise. It collects system info, uploads it, polls for commands, and self-destructs or reboots after 90 min. Hunt for its hash and for unexplained boot-media sessions [ee49f6e1570520e7].
9. **Parallel track: customer-owned keys.** Separately review CloudTrail for the long-term access keys created for the vendor integration. Look for many keys first used, or used from new IPs, within a short window (bulk test). Treat it as possibly related, not proven [ee49f6e1570520e7][ee5e2ceda03abe1e].
10. **Exposure hunt:** enumerate every role whose trust policy names the vendor account (AWS Config / IAM Access Analyzer / org-wide query). Record the last-assumed time per role, then backfill CloudTrail queries per role [ee5e2ceda03abe1e][ee49f6e1570520e7].
11. **Containment:**
   - Remove or restrict the trust: add aws:SourceIp / aws:SourceVpc conditions, and rotate External IDs to unique values per role.
   - Rotate every reachable secret.
   - Revoke live STS sessions by attaching the revoke-older-sessions deny policy (aws:TokenIssueTime condition, the console's "Revoke active sessions"). Rotating the underlying secrets doesn't kill issued tokens [ee49f6e1570520e7][ee5e2ceda03abe1e].

## Detection ideas
- **Vendor AssumeRole from outside vendor ranges (Sigma, generalised).** Populate vendor account IDs, then filter with a CIDR list built from AWS ip-ranges.json. Low FP for vendors that run purely in cloud. Breaks if the attacker operates from inside AWS (e.g. a compromised EC2), so pair with the dormant-role and principal checks [ee49f6e1570520e7][ee5e2ceda03abe1e].
```sigma
title: Trusted Vendor AssumeRole from Non-Vendor Network
status: experimental
logsource:
  product: aws
  service: cloudtrail
detection:
  selection:
    eventName: AssumeRole
    userIdentity.accountId: '<vendor_account_ids>'
  filter_vendor_ranges:
    sourceIPAddress|cidr: '<vendor and AWS ip-ranges.json CIDRs>'
  condition: selection and not filter_vendor_ranges
falsepositives:
  - Vendor support staff assuming roles from corporate networks (confirm with vendor)
level: high
```
- **Dormant vendor role assumed (KQL, reconstructed):** a role ARN assumed by an external account today with no assumption in the prior 90 days. Cheap, one table, easy yes/no [ee49f6e1570520e7][ee5e2ceda03abe1e].
```kql
let hist = AWSCloudTrail | where TimeGenerated between (ago(90d)..ago(1d)) | where EventName == "AssumeRole"
  | extend RoleArn = tostring(parse_json(RequestParameters).roleArn) | distinct RoleArn;
AWSCloudTrail | where TimeGenerated > ago(1d) | where EventName == "AssumeRole"
| extend RoleArn = tostring(parse_json(RequestParameters).roleArn), Session = tostring(parse_json(RequestParameters).roleSessionName)
| where UserIdentityAccountId != RecipientAccountId
| where RoleArn !in (hist)
| project TimeGenerated, UserIdentityAccountId, RoleArn, Session, SourceIpAddress, UserAgent
```
- **Assume → harvest chain:** any anomalous AssumeRole followed within 10 min by 5+ GetSecretValue/GetParameter*/GetFunctionConfiguration calls in the same session. FP: automation reading many secrets; baseline per role [ee5e2ceda03abe1e][ee49f6e1570520e7].
- **TruffleHog validation:** GetCallerIdentity with UserAgent containing TruffleHog from outside your security team's scanners. Mirror the hunt in Entra and Okta [ee49f6e1570520e7][ee5e2ceda03abe1e].
- **Bulk S3 read:** more than 50 GetObject per 10 min per session from a cross-account role. Requires data events [ee49f6e1570520e7].
- **Principal-ID watchlist:** principal IDs seen only in attacker activity are high confidence. Principals that are also used legitimately need the IP condition [ee49f6e1570520e7][ee5e2ceda03abe1e].

## Pitfalls
- External IDs aren't secrets. They appear in CloudTrail, IaC and vendor docs, and every attacker assumption here carried a valid one. Don't rely on External ID mismatches [ee49f6e1570520e7][ee5e2ceda03abe1e].
- The card queries disagree on how to recognise AWS traffic: `sourceIPAddress startswith 'AWS'` [ee5e2ceda03abe1e] vs hard-coded 52./54./3. prefixes [ee49f6e1570520e7]. Both are wrong.
  - The 'AWS' string appears only for calls made by AWS services on your behalf.
  - A vendor's EC2 workloads log their public EC2 IPs.
  - Prefix lists both miss AWS ranges and include non-AWS space.
  - Use ip-ranges.json CIDRs. This is my own reasoning, not stated in either card.
- One card suggests `aws iam revoke-session-credentials`. That is not a real CLI command; use the revoke-older-sessions policy approach [ee49f6e1570520e7].
- Mullvad exits are shared. IP matches alone produce FPs from unrelated users, so combine them with the vendor account, principal or session name [ee49f6e1570520e7].
- Missing S3 data events make exfil scope unknowable after the fact. Enable them on sensitive buckets before you need them [ee49f6e1570520e7][ee5e2ceda03abe1e].
- Mind the time window: the KQL in one card hard-codes 2024 dates, while the activity is October 2026 [ee5e2ceda03abe1e].

## Sources
- ee49f6e1570520e7-hunter: https://www.wiz.io/blog/qubole-cross-account-access-abused-in-the-wild
- ee5e2ceda03abe1e-hunter: https://thehackernews.com/2026/11/hackers-exploit-quboles-trusted-aws.html
