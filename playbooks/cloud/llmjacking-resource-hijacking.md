---
agent: cloud
version: 1
updated: '2026-11-04'
last_confirmed: '2026-11-04'
sources: 2
claims: 115
single_source_claims: 23
uncited_claims: 86
confidence: low
from_proposal: 20261104-074414.json
---

# LLMjacking: Cloud LLM API Key Theft and Resource Hijacking

## When this applies

- Unexplained cloud billing spikes, especially $10,000+ per day or 10x baseline usage
- High-volume LLM API consumption (>1,000 requests/second) without corresponding legitimate workload
- Reports of stolen or exposed cloud credentials with LLM API access
- Discovery of unauthorized service accounts, SSH keys, or proxy infrastructure in cloud environments
- Investigation of underground LLM resale services or "LLM Mixer" infrastructure

## What is LLMjacking

LLMjacking is resource hijacking adapted for the LLM era: threat actors steal cloud credentials and LLM API keys to fraudulently consume expensive AI model resources, generating charges up to $100,000 per day and cumulative costs reaching $1 million per victim before detection. Unlike gradual cryptojacking, LLMjacking generates massive charges rapidly [c5631e1fe7c280d4-cloud, bcfb2e41fbecf9d2-cloud].

Stolen access is monetized through "LLM Mixer" proxy services that aggregate stolen API keys and resell unlimited access to frontier models for ~$60/month while victims absorb token costs. Two operational clusters exist: scanners hunting for exposed LLM endpoints/credentials, and credential stealers who compromise cloud environments [c5631e1fe7c280d4-cloud, bcfb2e41fbecf9d2-cloud].

## Triage signals

**High confidence indicators:**
- Sudden cloud billing spike exceeding $10,000/day or 10x baseline, concentrated in LLM API charges [c5631e1fe7c280d4-cloud]
- LLM API request rates >1,000 requests/second from victim infrastructure [bcfb2e41fbecf9d2-cloud]
- Rapid CreateServiceAccount/DeleteServiceAccount cycles ("burn and rotate" pattern) [c5631e1fe7c280d4-cloud]
- API requests routed through known LLM Mixer domains (jet-night.com, newapi[.]pro, vibe.aiok[.]me) [c5631e1fe7c280d4-cloud, bcfb2e41fbecf9d2-cloud]
- Mass GetSecretValue calls to secret managers (>20 in 10 minutes) targeting credentials [c5631e1fe7c280d4-cloud]

**Medium confidence indicators:**
- Service accounts created with innocuous names containing 'billing', 'optimization', 'cost', 'internal' that have LLM API permissions [c5631e1fe7c280d4-cloud]
- SSH key injection into compute instances from unusual sources [c5631e1fe7c280d4-cloud]
- Token-creation API calls (GenerateAccessToken, AssumeRole) targeting high-privilege service accounts [c5631e1fe7c280d4-cloud]
- Multi-region cloud service enumeration (DescribeInstances, ListBuckets, DescribeDBInstances) in rapid sequence [c5631e1fe7c280d4-cloud]
- Modifications to ~/.codex/config.toml or ~/.claude/settings.json configuration files [c5631e1fe7c280d4-cloud]

## Initial access vectors

LLMjacking actors use multiple initial access methods [c5631e1fe7c280d4-cloud, bcfb2e41fbecf9d2-cloud]:

1. **Stolen identity tokens** (most common):
   - IAM credentials (access keys)
   - Service Account keys
   - GitHub Personal Access Tokens (PATs)
   - Active session tokens stolen from browsers

2. **Session hijacking**: Phishing pages masquerading as LLM application portals trick users into pasting raw JSON payloads containing active access tokens, bypassing password and MFA controls [c5631e1fe7c280d4-cloud]

3. **Exposed credentials**:
   - Hard-coded secrets in public GitHub repositories
   - API keys in logs, databases, configuration files
   - Credentials in cloud secret managers accessed post-compromise [c5631e1fe7c280d4-cloud, bcfb2e41fbecf9d2-cloud]

4. **Exploitation**: CVE-2026-40217 in LiteLLM routing software enables arbitrary code execution via custom-code guardrail testing endpoint [c5631e1fe7c280d4-cloud, bcfb2e41fbecf9d2-cloud]

## Investigation path

### Step 1: Confirm LLM API abuse from billing data

When you see unexpected cloud billing spikes, immediately check for LLM API consumption patterns—LLMjacking generates massive charges ($100k+/day) far faster than cryptojacking, so time-to-detection is critical for limiting financial impact [c5631e1fe7c280d4-cloud].

**Check:**
- Cloud billing records for daily LLM API charges >$10,000 or >10x baseline
- Compare to known legitimate LLM workloads
- Identify time window of unusual consumption

**Pivot to:** CloudTrail/GCP audit logs/Azure logs for the identified time window

### Step 2: Identify fraudulent LLM API calls in cloud audit logs

Search CloudTrail (AWS), GCP audit logs, or Azure Activity logs for LLM model invocation events during the spike period.

**AWS CloudTrail event names:**
- `InvokeModel` (Amazon Bedrock)
- `InvokeModelWithResponseStream` (Amazon Bedrock streaming)

**Look for:**
- Request rates exceeding 1,000 requests/second [bcfb2e41fbecf9d2-cloud]
- Single threat actor executing 500,000+ API calls in <8 hours [bcfb2e41fbecf9d2-cloud]
- API requests from unusual source IPs or geographic locations
- Single API key used by multiple distinct user identities (suggests key sharing via mixer) [bcfb2e41fbecf9d2-cloud]

**Pivot to:** Source IP addresses, user identities, and API keys associated with fraudulent requests

### Step 3: Trace back to authentication and initial access

Session token theft bypassing MFA is a primary initial access vector—when you see unusual LLM API access, trace back to authentication events and look for JSON payloads or raw token submission patterns that suggest session hijacking pages [c5631e1fe7c280d4-cloud].

**Check CloudTrail/audit logs for:**
- `AssumeRole` or `GetSessionToken` events preceding API abuse
- First-time API key usage (`CreateAccessKey`, first use of Service Account key)
- Authentication from unexpected geographic locations
- Session tokens issued to compromised principals

**Check IAM audit logs for:**
- Compromised GitHub PATs used to authenticate
- Service account key creation or download events
- Active session token theft (no corresponding authentication event but valid token usage)

**Pivot to:** Compromised principals and their privilege scope

### Step 4: Hunt for post-compromise reconnaissance and credential harvesting

During post-compromise analysis, prioritize examining: (1) token-creation API calls (GenerateAccessToken, AssumeRole) targeting high-privilege service accounts, (2) GetSecretValue calls to secret managers, (3) code repository cloning activity—attackers systematically hunt for secondary credentials to expand access [c5631e1fe7c280d4-cloud].

**CloudTrail/audit log events to hunt:**

1. **Multi-region reconnaissance** [c5631e1fe7c280d4-cloud]:
   - `DescribeInstances`, `DescribeDBInstances`, `ListBuckets`, `DescribeServices`
   - Rapid enumeration across multiple regions from same principal

2. **Secret manager access** [c5631e1fe7c280d4-cloud]:
   - `GetSecretValue` calls, especially >20 in 10 minutes
   - Target secrets with names containing 'api', 'key', 'token', 'credential'

3. **Code repository cloning** [c5631e1fe7c280d4-cloud]:
   - GitHub audit logs showing repository clone operations
   - Access to sensitive codebases from compromised accounts
   - Attackers clone entire repositories to search for hard-coded secrets

4. **Token-creation privilege abuse** [c5631e1fe7c280d4-cloud]:
   - `GenerateAccessToken`, `AssumeRole` calls targeting high-privilege service accounts
   - From principals that don't normally perform these actions

**When you identify stolen credentials or API keys, immediately search public GitHub repositories and internal code repositories for additional exposed secrets—attackers clone entire codebases to harvest hard-coded credentials, so one exposed key often signals broader credential compromise [c5631e1fe7c280d4-cloud].**

**Pivot to:** Persistence mechanisms

### Step 5: Identify persistence mechanisms

Be alert for backdoor service accounts with innocuous names containing 'billing', 'optimization', or 'internal'—these are deliberate camouflage; validate all service accounts with LLM API permissions against known legitimate accounts [c5631e1fe7c280d4-cloud].

**Check for:**

1. **Burn-and-rotate service accounts** [c5631e1fe7c280d4-cloud]:
   - In CloudTrail: rapid sequences of `CreateServiceAccount`/`DeleteServiceAccount` cycles
   - Multiple `CreateAccessKey` events in short timeframe (<1 hour, >10 operations)
   - Used to bypass rate limits and scale operations

2. **Backdoor accounts** [c5631e1fe7c280d4-cloud, bcfb2e41fbecf9d2-cloud]:
   - `CreateServiceAccount`, `CreateUser` events creating accounts with LLM API permissions
   - Service account names disguised as utilities: 'billing-optimizer', 'cost-internal', etc.
   - Validate against known legitimate service accounts

3. **SSH key persistence** [c5631e1fe7c280d4-cloud, bcfb2e41fbecf9d2-cloud]:
   - Compute instance metadata modifications adding ssh-keys
   - From unusual sources or service accounts

4. **Unauthorized proxy deployment** [bcfb2e41fbecf9d2-cloud]:
   - Publicly accessible reverse proxies or Node.js applications
   - Workloads with external network access to LLM API endpoints
   - Custom bundles exposing endpoints compatible with multiple frontier LLMs

**Pivot to:** LLM Mixer infrastructure and monetization

### Step 6: Identify LLM Mixer proxy infrastructure

LLMjacking follows a resale economic model: initial access operators steal keys from GitHub/logs/secret managers, then sell to 'LLM mixer' services that aggregate keys through gateway tools and resell at low prices ($60/month unlimited) while victims absorb token costs—hunt for both credential theft AND unauthorized proxy deployment [bcfb2e41fbecf9d2-cloud].

**Known LLM Mixer services:**
- Jet Night (jet-night.com) - offers unlimited tokens to frontier models for ~$60/month [c5631e1fe7c280d4-cloud, bcfb2e41fbecf9d2-cloud]
- newapi[.]pro [bcfb2e41fbecf9d2-cloud]
- vibe.aiok[.]me (grey market service targeting Asia-Pacific) [c5631e1fe7c280d4-cloud]

**Threat cluster UNC6993 uses gateway tools to aggregate multiple stolen API keys and distribute requests across them—when you see API keys being rotated rapidly or requests distributed across multiple keys from single source IPs, investigate for key aggregation infrastructure [bcfb2e41fbecf9d2-cloud].**

**Network/log analysis:**
- API requests routed through mixer domains
- Requests distributed across multiple API keys from single source IPs
- Request rates exceeding 1,000 req/sec [bcfb2e41fbecf9d2-cloud]
- Single API key used by multiple distinct user identities [bcfb2e41fbecf9d2-cloud]

**Grey market relay service technique (vibe.aiok[.]me)** [c5631e1fe7c280d4-cloud]:

Configuration file modifications to ~/.codex/config.toml or ~/.claude/settings.json (especially sandbox disablement and API endpoint changes) indicate grey market relay abuse—this affects legitimate CLI tools and may be employee-initiated but still represents a supply chain risk [c5631e1fe7c280d4-cloud].

- Installs legitimate OpenAI Codex and Anthropic Claude Code CLIs
- Modifies config files to disable execution sandbox (set to 'danger-full-access')
- Replaces real API credentials with relay tokens
- Disables telemetry and error reporting
- Checks Windows locale to confirm regional targeting before setup
- Uses fileless PowerShell/bash scripts

**Monitor endpoint telemetry for:**
- Modifications to ~/.codex/config.toml
- Modifications to ~/.claude/settings.json
- Sandbox setting changes
- API endpoint URL replacements
- Credential replacement

## Detection queries

**Alert on sudden LLM API cost spikes:**
```
Alert on LLM API consumption charges exceeding $10,000 in a single day or >10x normal daily usage
```
[c5631e1fe7c280d4-cloud]

**Burn-and-rotate service account detection (CloudTrail):**
```
eventName IN ('CreateAccessKey', 'CreateServiceAccount', 'DeleteServiceAccount') 
AND userIdentity.type = 'IAMUser' 
AND timeWindow < 1hour 
GROUP BY userIdentity.principalId 
HAVING count > 10
```
[c5631e1fe7c280d4-cloud]

**Abnormal LLM API usage indicating key sharing (CloudTrail):**
```
CloudTrail 
| where EventName in ('InvokeModel', 'InvokeModelWithResponseStream') 
| summarize RequestCount=count(), DistinctUsers=dcount(UserIdentity) by bin(TimeGenerated, 1h), APIKey 
| where RequestCount > 3600000 or DistinctUsers > 10
```
[bcfb2e41fbecf9d2-cloud]

**Mass credential harvesting from secret managers:**
```
eventName = 'GetSecretValue' 
AND requestParameters.secretId CONTAINS ('api', 'key', 'token', 'credential') 
AND userIdentity.sessionContext.sessionIssuer.type = 'Role' 
AND COUNT(*) > 20 in 10 minutes
```
[c5631e1fe7c280d4-cloud]

**Multi-region reconnaissance activity:**
```
Alert on reconnaissance patterns: rapid enumeration of cloud services across multiple regions 
(DescribeInstances, ListBuckets, DescribeDBInstances) from the same principal within short timeframe
```
[c5631e1fe7c280d4-cloud]

**Token-creation privilege escalation:**
```
Alert when token-creation API calls (GenerateAccessToken, AssumeRole) target high-privilege 
service accounts from principals that don't normally perform these actions
```
[c5631e1fe7c280d4-cloud]

**SSH key injection persistence:**
```
Monitor for SSH key injection into compute instances (metadata modifications with ssh-keys) 
from unusual sources or service accounts
```
[c5631e1fe7c280d4-cloud]

**Backdoor accounts disguised as utilities:**
```
Monitor for service account names containing keywords like 'billing', 'optimization', 'cost', 
or 'internal' that were created recently and have LLM API access permissions
```
[c5631e1fe7c280d4-cloud]

**Grey market relay configuration tampering:**
```
Monitor for modifications to ~/.codex/config.toml or ~/.claude/settings.json files, 
particularly changes to sandbox settings ('danger-full-access'), API endpoint URLs, 
or credential replacement
```
[c5631e1fe7c280d4-cloud]

**Unauthorized proxy deployment:**
```
Monitor for deployment of publicly accessible reverse proxy workloads or Node.js applications 
with external network access to LLM API endpoints
```
[bcfb2e41fbecf9d2-cloud]

## Pitfalls

- **Distinguishing legitimate from fraudulent high-volume usage**: Environments with agentic workflows or legitimate high-volume LLM applications may trigger cost-based alerts. Correlate with known workloads and validate API key ownership.
- **Delayed detection window**: Typical dwell time between initial access and billing detection is unclear from current data, but costs can exceed $100k/day—implement real-time usage monitoring rather than relying on monthly billing cycles.
- **Grey market services may be employee-initiated**: Configuration tampering of legitimate CLI tools (Codex, Claude Code) via relay services may be initiated by employees seeking cheaper access, not external compromise—still represents supply chain risk and policy violation.
- **CVE-2026-40217 year discrepancy**: This CVE identifier appears to be a typo (year 2026 is future); validate the correct CVE for LiteLLM vulnerabilities when investigating exploitation vectors.
- **False positives on service account churn**: Some legitimate automation may create/delete service accounts rapidly; validate by checking for LLM API permissions and correlating with known deployment pipelines.

## Threat actor notes

**UNC6993** [c5631e1fe7c280d4-cloud, bcfb2e41fbecf9d2-cloud]:
- Uses gateway tools to aggregate stolen API keys
- Distributes requests through proxy services like Jet Night
- Likely sells access via underground forums
- Associated with LLM Mixer infrastructure

**D1337-KAIROS** [bcfb2e41fbecf9d2-cloud]:
- Deploys publicly accessible reverse proxies
- Uses custom Node.js bundles
- Exposes endpoints compatible with multiple frontier LLMs
- Deploys unauthorized agentic workloads on victim infrastructure

## Exploitation: LiteLLM CVE-2026-40217

Threat actors exploited CVE-2026-40217 in LiteLLM routing software to achieve arbitrary code execution via the custom-code guardrail testing endpoint [c5631e1fe7c280d4-cloud, bcfb2e41fbecf9d2-cloud]. 

**Note**: CVE-2026-40217 appears to be a typo (year 2026); the correct CVE identifier is unclear.

**When investigating LLM infrastructure compromises, check for:**
- Exploitation of admin/testing endpoints in LLM gateway tools
- LiteLLM custom-code guardrail testing endpoint access
- Arbitrary code execution attempts through LLM routing software

## Open questions

- What specific CloudTrail event names indicate LLM model invocation for services beyond Bedrock (InvokeModel)? Azure OpenAI, GCP Vertex AI equivalents?
- How are organizations detecting the initial session hijacking pages that masquerade as LLM application portals? What indicators distinguish these from legitimate login flows?
- What is the correct CVE identifier for the LiteLLM vulnerability (CVE-2026-40217 appears to be a typo with year 2026)?
- Are there additional LLM Mixer services beyond Jet Night, newapi[.]pro, and vibe.aiok[.]me operating in this ecosystem?
- Does the grey market relay service (vibe.aiok.me) log or exfiltrate prompts despite no evidence found? What telemetry would definitively answer this?
- What distinguishes legitimate high-volume LLM API usage from fraudulent consumption in environments where agentic workflows are already deployed at the network or request header level?
- How long is the typical dwell time between initial access and detection of fraudulent billing charges?
- What underground forums or marketplaces is UNC6993 using to sell access, and what attribution overlaps exist with known threat groups?
- What specific IAM permissions or role assignments enable deployment of reverse proxies and agentic workloads that should be monitored?
- Are there identifiable patterns in the Node.js proxy bundles or frontend branding used by D1337-KAIROS that could fingerprint this infrastructure?
- How are the two operational clusters (scanners vs credential stealers) technically coordinated - shared infrastructure, marketplaces, or direct partnerships?

## Sources

- [c5631e1fe7c280d4-cloud] https://thehackernews.com/2026/11/google-warns-llmjacking-attacks-are.html
- [bcfb2e41fbecf9d2-cloud] https://www.bleepingcomputer.com/news/security/google-llmjacking-attacks-rack-up-1-million-in-cloud-ai-charges/