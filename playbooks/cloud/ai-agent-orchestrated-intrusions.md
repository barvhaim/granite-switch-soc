---
agent: cloud
version: 6
updated: '2026-12-15'
last_confirmed: '2026-12-15'
sources: 4
claims: 71
single_source_claims: 55
uncited_claims: 13
confidence: medium
from_proposal: 20261212-084917.json
---

# AI-agent-orchestrated intrusions (ARTEX-style multi-agent frameworks)

## When it applies
- Intrusions in which LLM agents plan and execute while a human operator steps in at decision points. Example: VAPOR PANDA (China-nexus) used ARTEX with DeepSeek plus a second, unnamed commercial LLM against more than 200 organizations in 14 countries, starting 2026-10-17. Post-exploitation was confirmed at 9 organizations; spraying or scanning hit 12 more. [0bb7b569ed42d77c-cloud, 6c6aea21f91dfc2c-cloud]
- ARTEX has been used before: South Korean finance, Storm-0940 activity (treated as distinct), and an intrusion at DIVD that reached root in 12 minutes via a Zammad 0-day and an LPE 0-day. [6c6aea21f91dfc2c-cloud]
- **Multi-phase intrusions compressed into minutes by LLM-driven frameworks that autonomously chain reconnaissance, lateral movement, privilege escalation, and exfiltration across cloud and on-premises environments since late August 2026.** [9c6356c2fcb98f65-cloud]
- **Financially motivated extortion groups and suspected PRC-nexus actors using open-source agentic pentesting frameworks (ARTEX, PentAGI, Hexstrike, CAIRN) against organizations in technology, government, telecommunications, and manufacturing sectors globally.** [9c6356c2fcb98f65-cloud]
- **EU Commission breach (October 2024, detected October 2026) using ARTEX against European Commission internal networks, exposing EU Academy user database and demonstrating sustained lateral movement over at least one month.** [9e398eb237b80ec3-cloud]

## Triage signals
- Concurrency: one controller or infrastructure set running many "tasks" against different targets; very high request volume (DIVD saw 450k+ requests and 2,500 scripts); fast switching to another path after a failure. [0bb7b569ed42d77c-cloud, 6c6aea21f91dfc2c-cloud]
- Sensor-coverage recon: `tasklist` plus folder listings of EDR install paths, then execution only against hosts without the agent. The operator explicitly told the agents to skip Falcon-protected hosts. [0bb7b569ed42d77c-cloud]
- Tool fingerprints (they may change; check against current intel): command lines matching `(?i)artx|artex`, `C:\ProgramData\artx5v\`, cloud IAM roles prefixed `artx`, and admin-command comments containing `art18-`. [0bb7b569ed42d77c-cloud]
- **Compressed bursts of activity: 27 events in 23 seconds, ephemeral filenames with incremental markers (artex-probe-*, cl1217.jsp, f1219a.jsp), trial-and-error iteration patterns where similar operations repeat with slight variations.** [9c6356c2fcb98f65-cloud]
- **MySQL log poisoning: 240 events where ARTEX used SET GLOBAL general_log_file and SELECT statements to write JSP webshells, iterating through multiple failed attempts with different filenames.** [9c6356c2fcb98f65-cloud]
- **AWS permission probing: Rapid CloudTrail events (CreateAccessKey, GetCallerIdentity, AssumeRole, ListBuckets, DescribeSecurityGroups) across different security groups, adapting to errors ('script too large') and successfully deploying resources in ~10 seconds.** [9c6356c2fcb98f65-cloud]
- **Data-plane exfiltration preparation: Service principal suddenly accesses 100x baseline volume of cloud storage objects OR accesses from hosting provider ASNs (AWS, GCP, Azure, DigitalOcean) not seen in prior 60 days.** [9c6356c2fcb98f65-cloud]
- **Sustained lateral movement: Attack remains active for a month after initial detection, with ongoing movement through internal systems despite containment efforts.** [9e398eb237b80ec3-cloud]

## Cloud and identity attack chains seen (check each one in your tenant)
- Unsigned SAML assertions accepted (T1606.002), and XXE in SAML/SSO endpoints used to reach IMDS and steal a cloud role credential (T1552.005). Check SAML signature enforcement and whether IMDSv1 is still on. [0bb7b569ed42d77c-cloud]
- A cloud role with administration-command rights used to run commands on thousands of instances (T1651; e.g. SSM SendCommand/RunCommand). Review who holds it and the command comments. [0bb7b569ed42d77c-cloud]
- Container orchestration root access; LAPS password reads; RBCD to impersonate privileged accounts. [0bb7b569ed42d77c-cloud]
- Stale key material: mail-server auth keys from a 2022 directory export, never rotated, used to forge an admin token and read mailboxes (Greek government entity). Also a VPN client key from a 2024 email leak, and VPN configs recovered from mail. [0bb7b569ed42d77c-cloud, 6c6aea21f91dfc2c-cloud]
- JSP and PHP web shells. BLOODALCHEMY sideloaded through a GameHook binary renamed to `svchost.exe` with a loader DLL and an encrypted config. Tor, SOCKS, and a compromised relay for multi-hop proxying; Chisel and SoftEther tunnels. [0bb7b569ed42d77c-cloud]
- **Valid Accounts as initial access: ARTEX and PentAGI frameworks provided with compromised credentials, authenticating as legitimate service principals and users to avoid static detection.** [9c6356c2fcb98f65-cloud]
- **Cloud API Abuse: ARTEX performing rapid AWS permission probing, deploying 17 EC2 snapshots in 10 seconds for exfiltration preparation.** [9c6356c2fcb98f65-cloud]
- **Server Software Component: Web Shell: ARTEX modifying MySQL general_log_file to write JSP webshells (cl1217.jsp, f1219a.jsp, z1219.jsp) to publicly accessible paths.** [9c6356c2fcb98f65-cloud]
- **SQL Stored Procedures: ARTEX using application-specific SQL API to execute SET GLOBAL commands for log poisoning and SELECT statements embedding JSP code.** [9c6356c2fcb98f65-cloud]
- **Cloud Storage Object Discovery: ARTEX enumerating Azure storage keys and AWS S3 objects, with service principals suddenly downloading thousands of objects from unfamiliar hosting providers.** [9c6356c2fcb98f65-cloud]
- **Supply-chain credential theft: TeamPCP used stolen AWS API key from Trivy supply-chain attack (March 2024) to access EU AWS environment, then used TruffleHog to discover additional credentials and created new access keys for persistence.** [9e398eb237b80ec3-cloud]

## Investigation path
1. Scope the concurrency. Do one source or identity's actions span many tenants or targets? Split confirmed post-exploitation from spray or scan only. [0bb7b569ed42d77c-cloud]
2. Identity entry: SAML/SSO logs for unsigned or anomalous assertions; IMDS access from web-server processes; password-spray patterns (many accounts, few attempts each).
3. Cloud control plane: role-credential use from outside the instance; admin-command executions at scale (who ran them, the comments, the fan-out count).
4. Stale artifacts: list old directory, mail and backup exports. Check whether their keys still validate. Look for admin-role tokens that have no matching admin sign-in. [6c6aea21f91dfc2c-cloud]
5. Mail collection: bulk `MailItemsAccessed` from scripted user agents (python, requests, curl, Go-http) in short windows. [6c6aea21f91dfc2c-cloud]
6. Endpoint: sensor-inventory recon, hosts without EDR showing activity spikes, web shells, sideloading via a renamed binary.
7. If transcripts or controller artifacts turn up, read the human instruction markers (language, time zone) for operator intent and attribution. [0bb7b569ed42d77c-cloud]
8. **Check for compressed activity bursts: Query CloudTrail/audit logs for 20+ distinct API calls from single identity within 30-second windows, especially CreateAccessKey, GetCallerIdentity, AssumeRole, ListBuckets, DescribeSecurityGroups.** [9c6356c2fcb98f65-cloud]
9. **Hunt for MySQL log poisoning: Search for SET GLOBAL general_log_file commands writing to web-accessible paths (.jsp, .aspx, .php), followed by SELECT statements containing code markers ('<% %>', '<?php ?>'), then correlate with HTTP requests to those file paths.** [9c6356c2fcb98f65-cloud]
10. **Enumerate ephemeral filenames: Search for files with incremental numeric patterns (artex-probe-[0-9]{5}, filename[0-9]{4}[a-z]?.jsp) created within 60-second windows by same process or identity.** [9c6356c2fcb98f65-cloud]
11. **Baseline service principal authentication sources: Track normal ASN, region, IP ranges for each programmatic identity over 30-60 days. Alert on first authentication from hosting provider infrastructure followed by permission enumeration within 5 minutes.** [9c6356c2fcb98f65-cloud]
12. **Check data-plane exfiltration: For cloud storage service principals, baseline normal object access count. Alert when same identity accesses >100x baseline volume OR accesses from hosting provider ASNs not seen in prior 60 days.** [9c6356c2fcb98f65-cloud]
13. **For supply-chain credential theft incidents: Immediately check CloudTrail for CreateAccessKey events within hours of a public leak becoming known, then pivot to reconnaissance calls (ListBuckets, DescribeInstances, GetCallerIdentity) from those new keys. The gap between credential leak (e.g., Trivy supply-chain attack) and first malicious use is your detection window.** [9e398eb237b80ec3-cloud]
14. **For long-running intrusions: If attack remains active beyond initial detection, check for internal applications taken offline as containment measure and correlate with cessation of anomalous API calls or lateral movement indicators. Measure actual containment window by when API abuse stopped, not when officials claimed containment.** [9e398eb237b80ec3-cloud]

## Detection ideas
- Reconstructed KQL heuristic: `CloudAppEvents` for Exchange Online `MailItemsAccessed` with an empty or scripting user agent, more than 50 reads per 15 minutes per account. [6c6aea21f91dfc2c-cloud]
- tasklist plus listings of EDR paths, followed by remote execution against hosts without the sensor. [0bb7b569ed42d77c-cloud]
- Admin-command executions that fan out to many instances, run by roles with unusual name prefixes.
- If you have AI-provider usage logs: parallel multi-target activity and very large token use (one intrusion reportedly used more than 1.4B input tokens, not backed by billing data). [0bb7b569ed42d77c-cloud]
- **Compressed activity bursts (ARTEX signature):**
```kql
CloudTrail
| where TimeGenerated > ago(5m)
| where EventName in ('CreateAccessKey', 'GetCallerIdentity', 'AssumeRole', 'ListBuckets', 'DescribeSecurityGroups')
| summarize EventCount=count(), DistinctEvents=dcount(EventName) by UserIdentityArn, SourceIpAddress, bin(TimeGenerated, 30s)
| where EventCount > 20 and DistinctEvents > 3
```
[9c6356c2fcb98f65-cloud]
- **MySQL log poisoning:**
```heuristic
Detect MySQL configuration changes: SET GLOBAL general_log_file = '<path>' followed by SET GLOBAL general_log = 1 where the log_file path contains web-accessible directories (.jsp, .aspx, .php extensions) and is followed by SELECT statements containing code patterns (e.g., '<% ... %>').
```
[9c6356c2fcb98f65-cloud]
- **Ephemeral filename patterns:**
```heuristic
Alert on creation of multiple ephemeral files with incremental numeric patterns (e.g., artex-probe-[0-9]{5}, filename[0-9]{4}[a-z]?.jsp) within short timeframes (under 60 seconds) from the same process or identity.
```
[9c6356c2fcb98f65-cloud]
- **Service principal authentication anomalies:**
```heuristic
Baseline normal authentication sources (ASN, cloud region, IP ranges) for each service principal. Alert when a service principal authenticates from infrastructure outside its historical 30-day pattern AND performs control-plane API calls within 5 minutes.
```
[9c6356c2fcb98f65-cloud]
- **Data-plane exfiltration preparation:**
```heuristic
For cloud storage service principals: baseline normal object access count (e.g., 10 objects/day from internal network). Alert when same identity accesses >100x baseline volume OR accesses from hosting provider ASNs (AWS, GCP, Azure, DigitalOcean, etc.) not seen in prior 60 days.
```
[9c6356c2fcb98f65-cloud]
- **Azure permission probing:**
```kql
AzureActivity
| where TimeGenerated > ago(10m)
| where OperationNameValue contains 'MICROSOFT.STORAGE' or OperationNameValue contains 'MICROSOFT.KEYVAULT' or OperationNameValue contains 'ROLEASSIGNMENTS'
| where Caller startswith 'app@' or Caller contains 'ServicePrincipal'
| summarize Operations=make_set(OperationNameValue), Count=count() by Caller, CallerIpAddress, bin(TimeGenerated, 30s)
| where Count > 15
```
[9c6356c2fcb98f65-cloud]
- **Supply-chain credential theft detection:**
```heuristic
Monitor for AWS API keys first seen in public repositories (GitHub, PyPI, NPM, Docker) followed by usage within 24-48 hours. Cross-reference key creation timestamps in CloudTrail with public leak timestamps from tools monitoring public code repositories. Flag keys used for CreateAccessKey, AssumeRole, or high-volume API calls within the window.
```
[9e398eb237b80ec3-cloud]
- **TruffleHog or secret-scanning tool usage:**
```kql
CloudTrail
| where UserAgent contains "TruffleHog" or UserAgent contains "gitleaks" or UserAgent contains "detect-secrets"
| project TimeGenerated, EventName, UserIdentityArn, SourceIPAddress, UserAgent
| summarize EventCount = count(), UniqueActions = dcount(EventName) by UserIdentityArn, SourceIPAddress
```
[9e398eb237b80ec3-cloud]

## Pitfalls
- Keep "likely" and "confirmed" compromise apart. Only 9 organizations were confirmed in one campaign. [0bb7b569ed42d77c-cloud]
- Date conflict: BleepingComputer dates the DIVD intrusion to September 2026, before the 2026-10-17 campaign start. Don't merge them into one operation without evidence. [6c6aea21f91dfc2c-cloud]
- Neither source gives query syntax. All the rules here are reconstructed.
- **Don't conclude manual operator based on timeline compression alone. ARTEX exhibits 2-25 second burst patterns that are highly irregular for human operators but normal for machine-speed iteration.** [9c6356c2fcb98f65-cloud]
- **Ephemeral filenames with incremental markers distinguish automated agents from human operators who would pause to troubleshoot. Look for trial-and-error sequences where similar operations repeat with slight variations.** [9c6356c2fcb98f65-cloud]
- **Baseline every service principal and programmatic identity's authentication sources over 30-60 days. The strongest signal for compromised credentials is valid authentication from new infrastructure immediately followed by permission enumeration—the activity is legitimate, the context is not.** [9c6356c2fcb98f65-cloud]
- **"No evidence of unauthorized access" during active investigation is not closure. For the EU Commission breach, the attack remained active for a month after initial detection despite containment efforts. Ask what log window and sources were covered, and when anomalous API calls or lateral movement actually stopped.** [9e398eb237b80ec3-cloud]
- **Supply-chain incidents may have extended preparation timelines. The March 2024 TeamPCP breach using a stolen Trivy API key preceded the October 2024 ARTEX breach by months. When you find one compromise, look backward through CloudTrail for earlier access using different techniques or credentials from the same infrastructure.** [9e398eb237b80ec3-cloud]

## Open questions
- What is the exact significance of the five-digit incremental numbers in ARTEX probe filenames and how do they increment across different operations? [9c6356c2fcb98f65-cloud]
- Which specific frontier and open-source LLM models and API endpoints are most commonly integrated into observed ARTEX and PentAGI deployments? [9c6356c2fcb98f65-cloud]
- What percentage of ARTEX operations progressed beyond reconnaissance to actual data exfiltration versus being detected during permission probing phases? [9c6356c2fcb98f65-cloud]
- How are threat actors adapting ARTEX to reduce forensic noise while maintaining speed—are there modified forks addressing the stealth limitations mentioned? [9c6356c2fcb98f65-cloud]
- What specific telemetry gaps exist in typical enterprise environments that allow the 240-event SQL injection sequence to go undetected in real-time? [9c6356c2fcb98f65-cloud]
- How prevalent is the use of ZeroHollow inference service and fully-custom agentic frameworks versus open-source tools like ARTEX? [9c6356c2fcb98f65-cloud]
- What is the window between credential leak and first malicious use by agentic frameworks when secrets are exposed in public repositories or CI/CD logs? [9c6356c2fcb98f65-cloud]
- What specific AWS CloudTrail events showed the initial access and lateral movement by TeamPCP in the March 2024 breach—were AssumeRole, GetSessionToken, or other credential-related calls logged? [9e398eb237b80ec3-cloud]
- What was the time gap between the Trivy supply-chain compromise exposing the API key and TeamPCP's first use of it on March 10, 2024? [9e398eb237b80ec3-cloud]
- What specific reconnaissance API calls did ARTEX make in the October 2024 EU Commission breach that CERT-EU detected on October 22, and were they distinguishable from legitimate penetration testing? [9e398eb237b80ec3-cloud]
- Were any AWS GuardDuty or CloudTrail Insights alerts triggered during the EU incidents, and if not, why? [9e398eb237b80ec3-cloud]
- What logging was enabled on the EU Academy platform that allowed confirmation of the data exposure? [9e398eb237b80ec3-cloud]
- How did TeamPCP's created access keys differ from legitimate keys in terms of usage patterns, permissions, or API call sequences? [9e398eb237b80ec3-cloud]

## Sources
- 0bb7b569ed42d77c-cloud: https://www.crowdstrike.com/en-us/blog/vapor-panda-uses-artex-to-scale-global-campaign/ (primary)
- 6c6aea21f91dfc2c-cloud: https://www.bleepingcomputer.com/news/security/chinese-hackers-use-artex-ai-in-automated-attacks-against-200-orgs/ (secondhand plus the DIVD account)
- 9c6356c2fcb98f65-cloud: https://cloud.google.com/blog/topics/threat-intelligence/artex-and-friends-enter-agentic-offensive-frameworks (primary)
- 9e398eb237b80ec3-cloud: https://securityaffairs.com/203900/data-breach/eu-academy-users-names-and-emails-exposed-in-eu-commission-hack.html (secondary; EU Commission breach October 2024, TeamPCP March 2024)