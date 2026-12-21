---
agent: cloud
version: 1
updated: '2026-12-15'
last_confirmed: '2026-12-15'
sources: 1
claims: 68
single_source_claims: 53
uncited_claims: 15
confidence: low
from_proposal: 20261211-090543.json
---

# AI inference provider prompt leakage and credential exposure via supply chain

## When it applies
- Investigating data leakage or credential exposure incidents involving AI model inference providers or model broker platforms.
- Security assessment of AI model supply chain: applications that send prompts through third-party inference APIs or broker services.
- Responding to incidents where credentials embedded in AI prompts (API keys, database passwords, cloud access keys) were used by unauthorized parties.
- Penetration testing or red team assessment of AI application security, particularly prompt handling and data retention practices.

## Core vulnerability
Prompts sent through AI model broker platforms (like OpenRouter) can be leaked by downstream inference providers through multiple failure modes: GitHub credential exposure by AI coding agents, server compromise at provider infrastructure, and routing misconfigurations that forward requests to unintended third parties. Even when providers claim zero data retention, prompts may be logged temporarily and exposed through secondary incidents. [7b86d265d0e5ec07-cloud]

## Triage signals
- **Canary AWS credential usage**: CloudTrail shows API calls (AssumeRole, GetCallerIdentity, ListBuckets) using access keys that were embedded in test prompts sent to AI inference providers. Any activity indicates prompt leakage. [7b86d265d0e5ec07-cloud]
- **Tracking link callbacks**: Controlled test systems receive HTTP requests containing unique identifiers embedded in AI prompts, correlating source IP to specific provider endpoint. [7b86d265d0e5ec07-cloud]
- **Credential usage timeline gap**: The window between embedding a credential in a prompt and first malicious use. For confirmed leaks, gaps ranged from immediate use to months later (June-July prompts, leaked credentials used by November). [7b86d265d0e5ec07-cloud]
- **GitHub credential exposure by AI coding agents**: Public repositories created by bot accounts containing credentials, particularly repository tokens that allow download of stored prompt samples. [7b86d265d0e5ec07-cloud]
- **Routing misconfiguration evidence**: API requests intended for one provider appearing in another provider's logs or callbacks from unexpected provider infrastructure. [7b86d265d0e5ec07-cloud]

## Investigation path

### Phase 1: Confirm prompt leakage
1. **Suspicious credential usage detected** → Identify when and where credential was created or embedded. Check if credential appeared in prompts sent to AI inference providers or model brokers. Correlate timing of prompt submission with first malicious use. [7b86d265d0e5ec07-cloud]
2. **Known AI inference provider incident** → If provider discloses data leakage (Together AI, Phala, Novita, Atlas Cloud), immediately search CloudTrail, authentication logs, and application logs for usage of any credentials sent through that provider during the exposure window. [7b86d265d0e5ec07-cloud]
3. **Deploy canary testing (proactive)** → Embed unique tracking links and decoy AWS credentials in synthetic test prompts. Send through AI model broker or directly to inference providers. Monitor CloudTrail and controlled test systems for callbacks or API usage. [7b86d265d0e5ec07-cloud]

### Phase 2: Identify exposure vector
1. **GitHub credential exposure** → Search GitHub for public repositories created by bot accounts (actor_type: 'Bot') containing credentials tied to AI infrastructure. Look for repository tokens that allow access to stored prompts. Together AI leak vector: AI coding agent exposed repository credential on GitHub, allowing unauthorized download of prompt samples from June-July for models MiniMax M3, GLM-5.2, and Kimi K2.6. [7b86d265d0e5ec07-cloud]
2. **Server compromise** → Check provider infrastructure for compromise indicators. Phala leak vector: Attacker compromised server processing DeepSeek V4 Flash 0731 requests between October 21-22 (possibly until November 8), obtaining application credentials from affected VMs. [7b86d265d0e5ec07-cloud]
3. **Routing misconfiguration** → Review network egress logs and provider routing configurations for unintended destinations. Novita leak vector: Routing misconfiguration forwarded some MiniMax requests (including OpenRouter traffic) to MiniMax's official API between May 28 and November 11, exposing prompts to unintended third party. [7b86d265d0e5ec07-cloud]
4. **Third-party security incident** → Atlas Cloud had a third-party security incident (details not disclosed). Investigate supply chain relationships and shared infrastructure. [7b86d265d0e5ec07-cloud]

### Phase 3: Scope credential exposure
1. **Enumerate all credentials in leaked prompts** → For each prompt that escaped provider boundaries, extract all embedded credentials: API keys, database passwords, cloud access keys, tokens, SSH keys. [7b86d265d0e5ec07-cloud]
2. **Search CloudTrail for canary credential usage** → Query CloudTrail for all API calls using access keys embedded in AI prompts. Filter for AssumeRole, GetCallerIdentity, ListBuckets, GetSecretValue, DescribeInstances, any API call. Any activity confirms leakage. [7b86d265d0e5ec07-cloud]
3. **Check tracking link callbacks** → For each unique tracking URL embedded in test prompts, check controlled test system logs for HTTP requests. Correlate source IP and timestamp to identify which provider endpoint leaked the prompt. [7b86d265d0e5ec07-cloud]
4. **Correlate with provider routing logs** → If available, query OpenRouter (or model broker) routing logs to map which prompts were sent to which provider endpoints. Cross-reference with leak evidence to identify all potentially exposed prompts. [7b86d265d0e5ec07-cloud]

### Phase 4: Assess impact and contain
1. **Rotate all exposed credentials** → Immediately rotate every credential that appeared in prompts sent through the compromised provider during the exposure window. Don't wait for evidence of malicious use. [7b86d265d0e5ec07-cloud]
2. **Audit credential usage history** → For each exposed credential, pull full usage history from CloudTrail, authentication logs, and application logs. Look for unauthorized access, data exfiltration, privilege escalation. [7b86d265d0e5ec07-cloud]
3. **Review prompt sanitization controls** → Assess whether application sanitizes prompts before sending to external AI APIs. Check for hardcoded credentials, PII, proprietary data in prompt templates. [7b86d265d0e5ec07-cloud]
4. **Evaluate provider trust** → Reassess risk of each AI inference provider. Providers with confirmed leaks (Together AI, Phala, Novita) should be deprioritized or removed from routing. [7b86d265d0e5ec07-cloud]

## Detection ideas

### Canary AWS credential usage (highest fidelity)
```kql
AWSCloudTrail
| where UserIdentity.PrincipalId startswith "CANARY-" or UserIdentity.AccessKeyId in (canary_key_list)
| where EventTime > ago(90d)
| extend IsExpected = iff(UserAgent in (expected_test_agents) and SourceIPAddress in (expected_test_ips), true, false)
| where IsExpected == false
| project EventTime, EventName, UserIdentity, SourceIPAddress, UserAgent, RequestParameters
| summarize EventCount=count(), UniqueAPIs=make_set(EventName), FirstSeen=min(EventTime), LastSeen=max(EventTime) by bin(EventTime, 1h), SourceIPAddress, UserAgent
```
[7b86d265d0e5ec07-cloud]

### Tracking link callbacks
```heuristic
Monitor controlled test systems for HTTP requests containing unique tracking identifiers embedded in AI prompts. For each callback: (1) Extract source IP and timestamp, (2) Correlate with prompt submission logs to identify which provider endpoint leaked the prompt, (3) Count AccessCount and UniqueIPs per canary token to distinguish one-off callbacks from systematic harvesting.
```
[7b86d265d0e5ec07-cloud]

### AI coding agent GitHub credential exposure
```sigma
title: AI Coding Agent Creates Public GitHub Repository
detection:
  selection:
    - action: 'repo.create'
    - actor_type: 'Bot'
    - visibility: 'public'
  condition: selection
```
[7b86d265d0e5ec07-cloud]

### Credential usage after prompt submission
```heuristic
For each credential embedded in an AI prompt: (1) Record timestamp when prompt was sent to inference provider, (2) Monitor authentication logs and CloudTrail for first use of that credential, (3) Alert if first use occurs from unexpected source (non-application IP, new ASN, geographic anomaly) within 24 hours of prompt submission. The gap between prompt submission and credential use is the detection window.
```
[7b86d265d0e5ec07-cloud]

## Known exposure vectors and affected providers

### Together AI
- **Exposure vector**: AI coding agent exposed repository credential on GitHub, allowing unauthorized download of stored prompt samples. [7b86d265d0e5ec07-cloud]
- **Exposure window**: June-July 2024 prompts leaked. [7b86d265d0e5ec07-cloud]
- **Affected models**: MiniMax M3, GLM-5.2, Kimi K2.6. [7b86d265d0e5ec07-cloud]

### Phala
- **Exposure vector**: Attacker compromised server processing model requests and obtained application credentials from affected VMs. [7b86d265d0e5ec07-cloud]
- **Exposure window**: October 21-22, 2024 (possibly until November 8). [7b86d265d0e5ec07-cloud]
- **Affected models**: DeepSeek V4 Flash 0731. [7b86d265d0e5ec07-cloud]

### Novita
- **Exposure vector**: Routing misconfiguration forwarded requests to MiniMax's official API, exposing prompts to unintended third party. [7b86d265d0e5ec07-cloud]
- **Exposure window**: May 28 - November 11, 2024. [7b86d265d0e5ec07-cloud]
- **Affected models**: MiniMax models. [7b86d265d0e5ec07-cloud]

### Atlas Cloud
- **Exposure vector**: Third-party security incident (details not disclosed). [7b86d265d0e5ec07-cloud]
- **Exposure window**: Not disclosed. [7b86d265d0e5ec07-cloud]

## Canary testing methodology (Dragos approach)
1. **Generate unique canary tokens** → Create decoy AWS credentials (access keys) and unique tracking URLs (one per test prompt). Store mapping of canary → prompt → provider. [7b86d265d0e5ec07-cloud]
2. **Embed canaries in synthetic prompts** → Design test prompts that appear legitimate but contain canary credentials or tracking links. Vary sensitivity levels to test provider data-handling claims. [7b86d265d0e5ec07-cloud]
3. **Send test prompts through model broker** → Submit two million test prompts through OpenRouter API, distributing across multiple provider endpoints and models. [7b86d265d0e5ec07-cloud]
4. **Monitor for callbacks** → Watch CloudTrail for canary credential usage (any API call), controlled test systems for tracking URL requests. [7b86d265d0e5ec07-cloud]
5. **Correlate activity to provider** → When canary triggers, correlate timestamp and source IP with prompt routing logs to identify which provider leaked the prompt. [7b86d265d0e5ec07-cloud]
6. **Measure detection window** → Record time between prompt submission and first canary callback. This is the window in which detection must occur. [7b86d265d0e5ec07-cloud]

## Pitfalls
- **Zero data retention ≠ zero risk**: Even providers claiming zero logging may temporarily store prompts (application logs, debug logs, server memory) that can be exposed through secondary incidents (server compromise, misrouting). [7b86d265d0e5ec07-cloud]
- **Detection window is narrow**: The gap between prompt leakage and credential usage can be hours to days. Real-time monitoring of canary tokens is essential. [7b86d265d0e5ec07-cloud]
- **Model broker architecture creates supply chain risk**: A single misconfigured route or compromised downstream provider exposes all customer prompts routed through that endpoint. Audit which providers handle sensitive requests. [7b86d265d0e5ec07-cloud]
- **GitHub credential exposure by AI coding agents**: Treat AI-assisted development tools as credential-leakage vectors. Search GitHub for exposed repository credentials tied to AI infrastructure. [7b86d265d0e5ec07-cloud]
- **Routing logs may not exist**: Model brokers may not retain detailed routing logs mapping prompts to provider endpoints. If logs are missing, you cannot definitively attribute leakage to specific provider. [7b86d265d0e5ec07-cloud]
- **Canary testing at scale is expensive**: Two million test prompts incurs significant API costs. Balance test coverage against budget. [7b86d265d0e5ec07-cloud]
- **False positives from legitimate testing**: Exclude expected test user agents and source IPs when monitoring canary credentials to avoid false positives from your own security testing. [7b86d265d0e5ec07-cloud]

## Remediation and controls

### Immediate actions
1. **Rotate all credentials in leaked prompts**: Don't wait for evidence of malicious use. Assume all credentials sent through compromised providers during exposure windows were leaked. [7b86d265d0e5ec07-cloud]
2. **Remove or deprioritize compromised providers**: Together AI, Phala, Novita confirmed leaks. Evaluate whether to continue routing through these providers. [7b86d265d0e5ec07-cloud]
3. **Audit historical prompt content**: Review all prompts sent through compromised providers during exposure windows. Identify and rotate every embedded credential, API key, token. [7b86d265d0e5ec07-cloud]

### Long-term controls
- **Prompt sanitization**: Strip credentials, PII, proprietary data from prompts before sending to external AI APIs. Use templating and parameter injection rather than hardcoding secrets in prompts. [7b86d265d0e5ec07-cloud]
- **Canary token deployment**: Continuously embed canary AWS credentials and tracking links in synthetic test prompts sent through AI inference providers. Monitor CloudTrail and test systems for unauthorized use. [7b86d265d0e5ec07-cloud]
- **Provider evaluation and diversification**: Assess risk of each AI inference provider. Avoid single points of failure by routing across multiple providers. [7b86d265d0e5ec07-cloud]
- **Network egress monitoring**: For self-hosted AI gateway or proxy infrastructure, monitor network egress for unexpected destinations (misrouting to official provider APIs when using third-party inference). [7b86d265d0e5ec07-cloud]
- **GitHub credential scanning**: Continuously scan public GitHub repositories for credentials tied to AI infrastructure, particularly repository tokens created by bot accounts. [7b86d265d0e5ec07-cloud]
- **Credential lifecycle management**: Enforce short TTLs, rotation policies, and usage monitoring for all credentials that may appear in AI prompts. [7b86d265d0e5ec07-cloud]

## Open questions
- What was the exact timeline between prompt submission and first observed canary credential use, to establish the detection window?
- Did OpenRouter have visibility into which specific prompts were leaked, or only that leakage occurred?
- What percentage of the two million test prompts triggered callbacks, and what was the false-positive rate?
- Were any real customer API keys or secrets observed being used after leakage, or only the canary credentials?
- What logging did OpenRouter have at the routing layer to correlate leaked prompts back to specific provider requests?
- Can similar canary testing be applied to SaaS AI assistants (Copilot, ChatGPT Enterprise) to detect prompt logging violations?
- What is the baseline rate of AI coding agents exposing credentials to GitHub across the AI provider ecosystem?
- How do providers distinguish between temporary application logs (necessary for debugging) and permanent data retention (violating zero-logging claims)?

## Sources
- 7b86d265d0e5ec07-cloud: https://www.bleepingcomputer.com/news/security/openrouter-drops-ai-providers-over-leaked-prompts-and-secrets/