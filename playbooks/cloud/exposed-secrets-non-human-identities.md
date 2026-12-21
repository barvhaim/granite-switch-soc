---
agent: cloud
version: 13
updated: '2026-12-15'
last_confirmed: '2026-12-15'
sources: 7
claims: 90
single_source_claims: 42
uncited_claims: 43
confidence: low
from_proposal: 20261214-082620.json
---

# Exposed / hardcoded secrets of non-human identities (repos, configs, backups, mobile apps)

## When it applies
- Customer data exposed with no credential theft from users, an attack chain that starts unauthenticated, or a cloud intrusion whose entry credential belongs to a service account or app.
- Cryptocurrency custody incidents where hot-wallet signing infrastructure is accessed without private key theft.
- **AI application credential theft incidents where AI service sessions, API keys, or authentication files are stolen from developer workstations, CI/CD agents, or containers, enabling unauthorized access to paid AI services.** [252d20ba57f6ec12-cloud, e59453f60e664209-cloud]
- **Supply chain attacks targeting developer accounts with repository access, where compromised accounts inject malicious code into production services to exfiltrate customer data or credentials.** [29838573f890e4f7-cloud]
- Armadin's vendor statistics (unverified; sample size not disclosed): 82% of attack chains started without credentials. Just under half of the unauthenticated chains used an exposed credential; 71% of those belonged to apps or service accounts, and about 90% needed no extraction (found in repos, configs, backups, logs, or cloud settings). [c0f7bb248783de51-cloud]
- Mobile example: a DB password hardcoded in the Applebee's Android app gave access to the customer DB (PII, last-login IPs). [9382d407381c1dc1-cloud]
- Custody example: compromised DevOps laptop reached internal service container that could submit withdrawal transactions to hot-wallet signing infrastructure, bypassing approval layer. [ddc0138176b2c10d-cloud]
- LLMJacking entry points (leaked LLM API keys and PATs on GitHub) follow the same pattern. See `playbooks/llmjacking-cloud-ai-service-abuse.md`. [098ee6ddbe901d2f-cloud]

## Triage signals
- Connection strings or secrets in client artifacts (`jdbc:`, `mongodb://`, `postgres://`, `password=`, high-entropy strings near db keywords in APK/IPA resources). [9382d407381c1dc1-cloud]
- Service-account credentials readable from places not built to hold secrets: CI config, backups, log output, cloud resource settings or metadata. [c0f7bb248783de51-cloud]
- **AI application authentication files accessed by processes that normally don't touch them: .claude/credentials.json, Cursor/Windsurf state.vscdb, .copilot/config.json, ChatGPT Desktop session storage, amazon-q/data.sqlite3, gemini-cli-workspace-token.json.** [252d20ba57f6ec12-cloud, e59453f60e664209-cloud]
- **Python startup hooks (cook.pth, sitecustomize.py) in site-packages that execute before application import and survive package removal.** [e59453f60e664209-cloud]
- **Compromised developer GitHub accounts with repository write access showing unusual commit patterns, code injection, or repository access outside normal working hours or geographic patterns.** [29838573f890e4f7-cloud]
- Internet-exposed vendor admin consoles (hypervisor manager, backup, identity UIs). Armadin attributes about 22–24% of severe findings that advisories missed to these. [c0f7bb248783de51-cloud]
- Valid signatures on unauthorized transactions without evidence of private key or HSM compromise. Indicates compromise of the approval/submission layer. [ddc0138176b2c10d-cloud]
- Multi-chain or multi-service exfiltration in short time windows (e.g., 10 blockchains in 20 minutes) suggests shared signing infrastructure or approval paths. [ddc0138176b2c10d-cloud]

## Investigation path
1. Find where the secret lives and since when (repo history, app version history, backup dates).
2. Identify the identity it belongs to, its permissions (read or write), and its owner.
3. Pull backend or data-store auth logs for that credential: source IPs outside the app's service hosts, and bulk SELECTs on customer tables, from the time the secret was first exposed until the fix. [9382d407381c1dc1-cloud]
4. **For AI application credential theft**: Check filesystem logs for access to .claude/credentials.json, state.vscdb (Cursor/Windsurf), .copilot/config.json, .aws/sso/cache, amazon-q/data.sqlite3, and gemini-cli-workspace-token.json. Then check AI service provider logs (if available) for the first API call with stolen session tokens. The gap between file access timestamp and first API usage is your detection window. For AWS Bedrock, check CloudTrail for InvokeModel calls; for GCP Vertex AI, check generateContent calls. [252d20ba57f6ec12-cloud, e59453f60e664209-cloud]
5. **For Python supply-chain compromises**: Check site-packages for startup files outside package namespaces (cook.pth, sitecustomize.py). Look for executable import statements in .pth files. Check for inline database queries in spawned child processes (python -c with query_raw, json.dumps, os.devnull suppression patterns). Trace procfs access on Linux (/proc/[pid]/environ) to identify credential leakage beyond the compromised process. [e59453f60e664209-cloud]
6. **For compromised developer GitHub accounts**: Review GitHub audit logs for the compromised account: authentication events (source IP, timestamp, user agent), repository access (which repos, when), and commit activity (author, timestamp, files modified). Analyze Git commit logs and source code diffs for injected malicious code, particularly in backend services. Check for code that introduces new network connections, data access patterns, or external data transfer capabilities. Review backend service logs to enumerate compromised data types and scope. [29838573f890e4f7-cloud]
7. **For custody/signing infrastructure incidents**: Trace backwards from 'who could submit a signing request' to 'what device or service has that access.' Check which internal services or containers could submit privileged requests (withdrawal transactions, signing calls) and what device compromise paths reach them (DevOps laptops, CI runners, admin workstations). [ddc0138176b2c10d-cloud]
8. **Check for approval-layer bypass**: If HSM/MPC signers produced valid signatures without private key theft, the approval process was bypassed. Look for access to internal APIs, service containers, or policy engines that HSMs trust. Example: EIP-7702 authorization signatures submitted from within trusted zone. [ddc0138176b2c10d-cloud]
9. Validate exposure safely with a test account or canary record, as TechCrunch did with a dummy account. [9382d407381c1dc1-cloud]
10. Treat backup infrastructure as a credential store. In one chain, a backup-software flaw yielded stored credentials, which led to the hypervisor manager, then a DC backup, then domain admin hashes. Treat DC backups as equivalent to NTDS. [c0f7bb248783de51-cloud]
11. **For CI/CD credential exposure**: Check CI/CD logs and credential management systems for exposed infrastructure credentials. Review which credentials were accessible to the compromised environment and require rotation. [29838573f890e4f7-cloud]
12. Remediate: rotate the credential, remove it from the client or config, and move access behind a server-side broker. Fixes often need code, configuration and rotation together. [c0f7bb248783de51-cloud]

## Detection ideas
- Static secret scanning of mobile builds and repos in CI. Block on hits. [9382d407381c1dc1-cloud]
- DB or cloud logins with app or service-account credentials from non-workload IPs; bulk reads shortly after. [9382d407381c1dc1-cloud]
- An inventory of non-human identities with owner and rotation age; alert on long-lived keys used from new networks.
- **AI application credential file access: Alert when processes access 5+ distinct credential stores within 60 seconds, including: browser profile databases (Login Data, cookies.sqlite, logins.json), .aws/credentials, .ssh directory, AI app configs (.claude/credentials.json, Cursor/Windsurf state.vscdb, .copilot/config.json, gemini-cli-workspace-token.json, amazon-q/data.sqlite3), password manager files, VPN configs, Git credentials.** [252d20ba57f6ec12-cloud, e59453f60e664209-cloud]
- **Python startup hook monitoring: Alert on .pth files with executable import statements or sitecustomize.py files in site-packages outside known package namespaces. Check site-packages after every pip install in CI/CD.** [e59453f60e664209-cloud]
- **OpenSSL encryption staging: Alert on openssl processes with command lines containing .pc_e_ or similar temp directories combined with 'enc -aes-256-cbc', 'pkeyutl', or 'rsautl' operations, especially from Python parent processes.** [e59453f60e664209-cloud]
- **GitHub account anomaly detection: Alert on GitHub account activity from unusual IP addresses or geolocations, commits outside normal working hours, or repository access patterns inconsistent with baseline behavior, especially for accounts with write access to production repositories.** [29838573f890e4f7-cloud]
- **Backend service anomaly detection: Monitor for unusual bulk reads of customer account metadata from backend databases, especially when triggered by recently modified code paths or deployments.** [29838573f890e4f7-cloud]
- **Custody-specific**: Alert on any signing infrastructure access (HSM, MPC signer, internal signing API) from non-standard sources (DevOps laptops, unexpected containers). Baseline: only specific, hardened service identities should reach signing infrastructure. [ddc0138176b2c10d-cloud]
- **Multi-chain velocity**: Alert on hot wallet or treasury outflows exceeding hourly cap or to previously unseen addresses across multiple chains in short time window. Correlate with customer withdrawal requests. [ddc0138176b2c10d-cloud]
- **Single service, multiple chains**: Alert when a single internal service or credential submits high volume of requests across multiple chains/wallets within short time (e.g., >10 requests in <5 minutes spanning multiple networks). [ddc0138176b2c10d-cloud]

## AI application credential files to protect
Treat these as crown jewels equivalent to .aws/credentials: [252d20ba57f6ec12-cloud, e59453f60e664209-cloud]

- **AI service sessions**:
  - Claude: `~/.claude/credentials.json`
  - Cursor/Windsurf: `state.vscdb` in `Cursor/User/globalStorage` or `Windsurf/User/globalStorage`
  - GitHub Copilot: `~/.copilot/config.json`, `hosts.json`
  - ChatGPT Desktop: session storage files
  - Amazon Q: `amazon-q/data.sqlite3`
  - Gemini CLI: `gemini-cli-workspace-token.json`
  - Kiro: `kiro-auth-token.json`
  - Codex: config files

- **Cloud credentials** (overlap with main credential stores):
  - AWS: `~/.aws/credentials`, `~/.aws/config`, `~/.aws/sso/cache`
  - Azure CLI: config and token cache
  - GCP: credential files
  - Kubernetes: service-account tokens in `/var/run/secrets`

- **Developer environment**:
  - Git: `.gitconfig`, credential helpers
  - SSH: `~/.ssh/` directory (private keys)
  - GPG: key material
  - Docker: `~/.docker/config.json`

## Python supply-chain compromise patterns
When investigating Python package compromises targeting AI/cloud credentials: [e59453f60e664209-cloud]

1. **Never invoke Python during investigation**: Site initialization re-triggers startup hooks. Use external tooling or mount filesystems read-only.
2. **Check site-packages for startup files**: Look for cook.pth, sitecustomize.py, or similar files outside legitimate package directories.
3. **Hunt for inline database queries**: Pattern: `python -c` with `query_raw`, `json.dumps`, `os.devnull` suppression. For AI gateways like LiteLLM, check for queries against credential tables (LiteLLM_CredentialsTable.credential_values, LiteLLM_ProxyModelTable.litellm_params).
4. **Encryption staging directories**: Look for temp directories with predictable prefixes (e.g., .pc_e_) combined with OpenSSL operations. These are high-fidelity behavioral signals even when file hashes or network IOCs rotate.
5. **Dead-drop resolvers**: Check for GitHub-hosted text files or similar mutable pointers to C2 infrastructure. Archive resolver content immediately—it may have been populated earlier or could be re-armed.
6. **Scope identity exposure**: Check CloudTrail, Entra, or GCP audit logs for API calls from the compromised identity in the window between package installation and investigation start.

## Developer GitHub account compromise patterns
When investigating compromised developer accounts with repository access: [29838573f890e4f7-cloud]

1. **Check GitHub Enterprise audit logs**: Track login events (source IP, timestamp, user agent), repository access (which repos, when), and commit activity (author, timestamp, files modified). Baseline normal developer patterns to spot anomalies.
2. **Analyze Git commit history**: Review all commits from the compromised account during the suspected compromise window. Look for injected code that introduces new network connections, data access patterns, or external data transfer capabilities.
3. **Review backend service changes**: For any modified backend services, trace the deployment pipeline from code commit through CI/CD to production. Check if malicious code reached production.
4. **Enumerate data exposure**: Query backend service logs to determine what customer data was accessed by the injected code. Types to check: customer names, emails, account IDs, timestamps, cryptographic keys, tokens.
5. **Check CI/CD credential exposure**: Review which infrastructure credentials were accessible to the CI/CD environment during the compromise. All credentials accessible to pipelines should be rotated.
6. **Code review gates**: Determine if malicious commits bypassed code review or approval gates. If they passed through review, examine the review process and reviewer accounts.

## Custody-specific patterns

### Compromise of the approval layer, not the keys
In cryptocurrency custody incidents, attackers may compromise the layer that *tells* the HSM/MPC signer to sign, rather than stealing private keys. Valid signatures are produced because the signing infrastructure trusts the submission source. [ddc0138176b2c10d-cloud]

**Investigation checklist**:
- What device or service can submit signing requests to HSMs/MPC nodes?
- Does that device/service require hardware-backed auth, or is it a general-purpose workstation/container?
- Are signing requests authenticated and authorized separately from the signing operation itself?
- Check logs: internal API calls to signing endpoints, service container activity, DevOps laptop access to production networks. [ddc0138176b2c10d-cloud]

### Multi-chain signing paths
If assets across multiple blockchains (e.g., Ethereum, Bitcoin, Solana, Tron) are drained simultaneously, the attacker likely had access to shared signing infrastructure or a common approval path. [ddc0138176b2c10d-cloud]

**Investigation checklist**:
- Do chains share HSM clusters, MPC nodes, or approval services?
- Are per-chain rate limits enforced?
- Is signing infrastructure isolated per chain, or is there a common service layer? [ddc0138176b2c10d-cloud]

### Preparation timeline and sustained access
If attacker wallets were funded days before the theft (e.g., via Tornado Cash 36+ hours prior), the initial compromise happened even earlier. Map the gap between access and exploitation—it's your detection window. [ddc0138176b2c10d-cloud]

**Investigation checklist**:
- Check cloud logs, endpoint telemetry, signing-request logs for the full intrusion timeline.
- Look for reconnaissance activity: access to signing documentation, API probing, test transactions.
- Check if attacker tested signing paths with small amounts before full exfiltration. [ddc0138176b2c10d-cloud]

### Blockchain-specific attack techniques
Some attacks exploit smart contract features to bypass custody controls:
- **EIP-7702 authorization abuse** (Ethereum): Attacker submits transaction with multiple sequential nonce authorizations, delegating wallet control to sweeper contract. This bypasses approval process while HSM signs normally. Single transaction with 50+ sequential authorizations is preparation for narrow attack window and should page immediately. [ddc0138176b2c10d-cloud]

## Pitfalls
- "No evidence of unauthorized access" while the investigation is still open is not closure. Ask what log window and sources were covered. [9382d407381c1dc1-cloud]
- Don't stop at CVE or advisory checks. Armadin says 88% of critical and high findings were outside advisories (unverified secondary reporting). [c0f7bb248783de51-cloud]
- A missing VDP or security.txt pushes researchers to the press. Factor that into timeline assessments. [9382d407381c1dc1-cloud]
- **AI service provider logs may not exist**: Not all AI providers offer authentication logs showing stolen session token usage from new locations/devices. When you can't confirm abuse via provider logs, rely on filesystem access timestamps and correlate with billing spikes or API usage anomalies. [252d20ba57f6ec12-cloud, e59453f60e664209-cloud]
- **Python startup hooks survive package removal**: Removing the main package directory doesn't delete cook.pth or sitecustomize.py from site-packages. Always check the environment library path after remediation. [e59453f60e664209-cloud]
- **GitHub account compromise timeline**: The initial account compromise often occurs days before detected unauthorized activity. Check authentication anomalies (new device, location, MFA changes) in the days preceding malicious commits or repository access. [29838573f890e4f7-cloud]
- **Code review as a control**: Malicious code may pass through code review if reviewers don't recognize the attack pattern or if the reviewer account is also compromised. Don't assume code review prevented malicious deployment. [29838573f890e4f7-cloud]
- **Custody incidents**: Don't assume "no private key leak" means no compromise. The weak point is often what *tells* the HSM to sign, not the HSM itself. A DevOps laptop reaching production signing infrastructure is a policy failure; those paths should require dedicated, hardware-key-backed, ephemeral credentials. [ddc0138176b2c10d-cloud]
- **Stablecoin freezes**: USDT, USDC freezes are fastest recovery mechanism for crypto thefts, typically coordinated with law enforcement within hours. Non-custodial assets (BTC, ETH) have no such recourse. Measure the window between first malicious signature and issuer freeze—that's your response SLA. [ddc0138176b2c10d-cloud]

## Sources
- c0f7bb248783de51-cloud: https://www.infosecurity-magazine.com/news/armadin-severe-exposures-missed/
- 9382d407381c1dc1-cloud: https://www.malwarebytes.com/blog/news/2026/11/applebees-customer-data-exposed-by-password-left-in-app
- 098ee6ddbe901d2f-cloud: https://cloud.google.com/blog/topics/threat-intelligence/llmjacking-monetizing-compromised-cloud-models/
- ddc0138176b2c10d-cloud: https://hackernoon.com/binance-lost-$63-billion-to-its-own-signing-machine?source=rss
- 252d20ba57f6ec12-cloud: https://research.checkpoint.com/2026/infostealer-riding-the-ai-train/
- e59453f60e664209-cloud: https://www.microsoft.com/en-us/security/blog/2026/10/23/inside-the-litellm-1-107-0-supply-chain-compromise-credential-theft-through-python-startup-hooks/
- 29838573f890e4f7-cloud: https://www.bleepingcomputer.com/news/security/1password-customer-data-stolen-after-employee-github-account-breach/
