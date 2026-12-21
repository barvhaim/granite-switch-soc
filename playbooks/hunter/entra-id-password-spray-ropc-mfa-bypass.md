---
agent: hunter
version: 1
updated: '2026-12-15'
last_confirmed: '2026-12-15'
sources: 2
claims: 24
single_source_claims: 24
uncited_claims: 0
confidence: medium
from_proposal: 20261205-164824.json
---

# Entra ID password spray with ROPC / first-party app abuse (MFA bypass)

## When it applies
- Many failed Entra ID sign-ins from one or a few source IPs across many users (and, from a vendor's multi-tenant view, many tenants), later followed by successes [1c76ec7f4977e907].
- Successful sign-ins through Microsoft first-party apps (Office, Azure PowerShell, Azure CLI) that use the Resource Owner Password Credentials (ROPC) flow. ROPC swaps username and password for a token without an interactive prompt or MFA [1c76ec7f4977e907].
- Example: UNK_RopcRain (Proofpoint). One IP made 2,140 sign-ins against 1,310 users in 306 tenants between Sep 18 and Oct 8, 2026. 123 of 137 successes were in one education tenant [1c76ec7f4977e907].

## Triage signals
- One IP, many distinct users, low success rate overall but a sharp per-tenant concentration: more than 20% success in one tenant [1c76ec7f4977e907].
- Waves of activity over time. Failed peaks (Sep 23, Oct 1) were followed by a switch of app or flow and then successes (Oct 7–8) [1c76ec7f4977e907].
- `AuthenticationProtocol == "ropc"`, or Azure PowerShell/CLI successes with single-factor authentication [1c76ec7f4977e907].
- The actor changes app (Office → Azure PowerShell → Azure CLI). Changing technique against the same targets points to an adaptive operator [1c76ec7f4977e907].

## Investigation path (ordered)
1. Query sign-in logs for source IPs with high distinct-user counts. Do not filter on success yet [1c76ec7f4977e907].
2. Plot attempts per day for each suspect IP. Mark the failed waves and the first success. The gap between waves often shows where the actor changed technique [1c76ec7f4977e907].
3. For the successes, read `AppDisplayName`, `AuthenticationProtocol`, `AuthenticationRequirement` and `ConditionalAccessStatus`. Confirm whether ROPC or single-factor was used and which CA policy, if any, applied [1c76ec7f4977e907].
4. Catalogue every app the IP used across the whole campaign (Office, Azure PowerShell, Azure CLI). Then check that your CA/MFA policies actually cover those first-party apps [1c76ec7f4977e907].
5. Segment success rate by tenant, department or OU. A concentration points to a shared weak password or password reuse [1c76ec7f4977e907].
6. For compromised accounts, review token use after sign-in: Graph/ARM calls, mailbox access, new OAuth consents, mailbox rules. Revoke sessions and reset passwords. The card does not say what post-compromise activity happened [1c76ec7f4977e907].
7. Related flow: device-code phishing combined with AiTM (Kali365 + VoidProxy behind fake AI-company event pages) bypasses MFA in a different way. Correlate a successful device-code sign-in with an interactive sign-in from a different IP within 10 minutes [2ae34dc126e9b640].

## Detection ideas
- **ROPC baseline (KQL, reconstructed; cheap, yes/no):** in most tenants legitimate ROPC is close to zero, so any non-allowlisted result is worth review [1c76ec7f4977e907].
```kql
SigninLogs
| where AuthenticationProtocol =~ "ropc"
| summarize Success=countif(ResultType==0), Fail=countif(ResultType!=0), Users=dcount(UserPrincipalName), Apps=make_set(AppDisplayName) by IPAddress, bin(TimeGenerated, 1d)
| order by Users desc
```
- **Single-factor Azure PowerShell/CLI clusters (KQL, reconstructed):** app display names vary ("Azure Active Directory PowerShell", "Microsoft Azure PowerShell", "Microsoft Azure CLI"), so match with `has "PowerShell"` / `has "Azure CLI"`. FP: DevOps automation that runs without MFA. Allowlist those IPs and service accounts [1c76ec7f4977e907].
```kql
SigninLogs
| where ResultType == 0
| where AppDisplayName has "PowerShell" or AppDisplayName has "Azure CLI"
| where AuthenticationRequirement == "singleFactorAuthentication"
| summarize Users=dcount(UserPrincipalName), UserList=make_set(UserPrincipalName, 50) by IPAddress, bin(TimeGenerated, 1h)
| where Users >= 5
```
- **Spray-then-succeed (heuristic, reconstructed):** for each IP over 30 days, many failures across distinct users followed by successes via a different app or flow. Breaks if the actor splits reconnaissance and exploitation across IPs, so add an ASN-level variant [1c76ec7f4977e907].
- **Device code + interactive within 10 min, different IPs (KQL from card, reconstructed):** baseline Azure CLI and PowerShell device-code use first [2ae34dc126e9b640].
- **Prevention check:** block legacy auth and ROPC through CA where possible, and scope MFA to include first-party Microsoft apps [1c76ec7f4977e907].

## Pitfalls
- CA policies that exempt or ignore first-party apps leave ROPC as a working MFA bypass. Test the policy, don't assume it covers these apps [1c76ec7f4977e907].
- Noisy failed sprays are less important than low-volume, high-success-rate clusters. Prioritise fewer than 200 successes at more than 20% success rate [1c76ec7f4977e907].
- An IOC hunt on a single IP breaks the moment the actor rotates infrastructure. Keep the behavioural ROPC query as the durable rule [1c76ec7f4977e907].
- Multi-tenant scale (306 tenants) is only visible to vendors. In your own tenant you see a slice, so the per-user and per-IP view is what you can actually query [1c76ec7f4977e907].
- Attribution and campaign details come from one source (Proofpoint) [1c76ec7f4977e907].

## Sources
- 1c76ec7f4977e907-hunter: https://infosec.exchange/@threatinsight.rss#a33d28888c1b
- 2ae34dc126e9b640-hunter: https://www.bleepingcomputer.com/news/security/fake-openai-spacex-events-used-to-steal-microsoft-google-accounts/
