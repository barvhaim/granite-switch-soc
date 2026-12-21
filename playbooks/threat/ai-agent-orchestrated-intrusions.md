---
agent: threat
version: 26
updated: '2026-12-15'
last_confirmed: '2026-12-15'
sources: 11
claims: 174
single_source_claims: 102
uncited_claims: 59
confidence: medium
from_proposal: 20261212-104200.json
---

# Intrusions orchestrated by AI agent frameworks (ARTEX-style, CyberStrikeAI) and LLMJacking resource hijacking

## When it applies
- Many intrusions at once across sectors and countries that share one controller.
- Bursts of scripted activity that move from access to root in minutes.
- Reports naming an agentic or pentest framework (ARTEX used by VAPOR PANDA and Storm-0940; CyberStrikeAI observed in education sector; Cairn, PentAGI, HexStrike also reported by CISA). [0bb7b569ed42d77c, 6c6aea21f91dfc2c, 2d4c06c5e27ca294, f111d392dd54d86d, 0b0740aaeb421a03]
- **Incident response across multiple enterprise environments where fraudulent cloud LLM charges spike** (>$100k per day, cumulative up to $1M before revocation). [098ee6ddbe901d2f, 852809a0fd5aec6b]
- **Compromised SQL Server spawning PowerShell/commands followed by Go binary agent deployment that automates post-exploitation with LLM-generated commands.** [2d4c06c5e27ca294]
- **npm/pip installs of legitimate AI CLI tools (OpenAI Codex, Anthropic Claude) followed by configuration file modifications that route traffic through third-party relay infrastructure.** [c5631e1fe7c280d4]
- **OAuth multi-tenant application compromise used to authenticate to 2,000+ downstream customer tenants without interactive user sign-in.** [f111d392dd54d86d]
- **Ransom attacks compressing traditional multi-week intrusion tradecraft into <10 hours via autonomous AI agent loops.** [76c8128757059f8a]
- **Web server processes (w3wp.exe, apache, nginx, tomcat) spawning cmd.exe or powershell.exe with commands containing custom output delimiters (e.g., 'echo RCE:', 'NEMESIIS-RCE:') around whoami or discovery commands.** [7e666c8561454790]
- **FCEB agencies, SLTT governments, or critical infrastructure experiencing high-volume bursts of activity paired with security tool disablement and rapid sequential exploitation across diverse vulnerability types.** [0b0740aaeb421a03]

## Triage signals
- Very high request and script counts per session. DIVD saw more than 450k requests and about 2,500 scripts, and initial access to root took 12 minutes (Zammad 0-day plus a local privilege escalation 0-day). [6c6aea21f91dfc2c]
- Parallel attack paths tried at the same time, switching to another on failure. [0bb7b569ed42d77c]
- Framework naming leaking into artifacts: `artx`/`artex` strings, an `artx5v` ProgramData folder, cloud roles prefixed `artx`, and admin-command comments starting `art18-`. [0bb7b569ed42d77c]
- Commands that check for an EDR sensor (tasklist or folder checks for a Falcon-type agent), followed by activity focused on hosts without one. [0bb7b569ed42d77c]
- **Cloud billing or API-usage spikes (charges escalate in hours, unlike gradual cryptojacking).** LLMJacking incidents show per-day charges above $100,000 and cumulative losses up to $1M. [098ee6ddbe901d2f, 852809a0fd5aec6b]
- **Go binary implants with build metadata path containing '/tmp/cyberstrike.*/generator/', self-signed TLS certificates with framework name in issuer/subject, and X-Implant-Token HTTP header with fixed value unique per C2 server.** [2d4c06c5e27ca294]
- **Modifications to ~/.codex/config.toml or ~/.claude/settings.json files, especially sandbox setting changes to 'danger-full-access', non-official API endpoints, or disabled telemetry.** [c5631e1fe7c280d4]
- **Session hijacking pages masquerading as LLM user group portals asking victims to paste JSON payloads containing active access tokens.** [c5631e1fe7c280d4]
- **Password spray campaigns exceeding 1,000 failures/minute (Storm-0940 peaked at 2,900/min) with 95%+ account lockout rates and zero successful authentications.** [f111d392dd54d86d]
- **Service principal authentications to 100+ tenants within hours using compromised multi-tenant OAuth application credentials.** [f111d392dd54d86d]
- **User-agent clustering across unrelated tenants: Python-urllib, python-requests, curl, azure-toolkit, GO/Next.js framework signatures.** [f111d392dd54d86d]
- **Structured Markdown files in unusual locations (temp directories, home directories) combined with Python cache files appearing in non-standard paths, indicating inter-agent communication.** [76c8128757059f8a]
- **Bursty API requests with rapid HTTP 401/200 state transitions, parallel authentications from same identity to multiple services simultaneously, indicating automated agent retry loops.** [76c8128757059f8a]
- **Attacker-generated structured documentation (80-page security audit reports) left on compromised systems, demonstrating agent capability to document findings.** [76c8128757059f8a]
- **Custom output delimiters in command strings executed by web server processes (e.g., 'cmd /c whoami&echo RCE:', 'NEMESIIS-RCE:'), suggesting automated exploitation frameworks or LLM-assisted tooling.** [7e666c8561454790]
- **Rapid, structured command sequences with consistent formatting, automated enumeration patterns, and rapid sequential exploitation attempts across diverse vulnerability types (CVEs) beyond typical scanner behavior.** [7e666c8561454790, 0b0740aaeb421a03]
- **High-volume bursts of activity within short time windows (5-minute windows suggested for detection), particularly when correlated with security tool disablement or unexpected EDR/AV process terminations.** [0b0740aaeb421a03]
- **Outgoing network traffic from compromised systems deviating from baseline normal operations, especially connections to external AI/LLM services (OpenAI, Anthropic endpoints) or unknown HTTPS destinations from systems not typically performing such communications.** [0b0740aaeb421a03]

## Investigation path
1. **Correlate activity to a single controller.** Group victims by time window (VAPOR PANDA: 14+ countries in 11 days) and treat each victim as a task under that controller, not as a separate actor. [0bb7b569ed42d77c]
2. **Hunt for exposed controller directories.** These can hold transcripts, target files and tooling. Operator instructions tagged as human input, written in the operator's native language and carrying timezone timestamps (CST here), show where a human steered and which actor is behind it. [0bb7b569ed42d77c]
3. **Reconstruct each engagement's path from transcripts and staged tools.** Typical identity and cloud tradecraft:
   - SAML/XXE flaws used to reach the cloud metadata service (IMDS)
   - unsigned SAML assertions accepted
   - container root through an orchestration service
   - resource-based constrained delegation (RBCD)
   - reading LAPS passwords
   - an admin token forged from auth keys in an old (2022) mail directory export
   - VPN configs reused after being found in mail
   - commands sent through a cloud systems-manager role
   - password spraying
   [0bb7b569ed42d77c, 6c6aea21f91dfc2c]
4. **For LLMJacking IR: pivot on cloud billing and model-invocation spikes first, not endpoint malware.** Pull audit events that enabled the LLM service (GCP ServiceUsage EnableService for aiplatform.googleapis.com; AWS Bedrock model access or agreement calls) and trace the principal behind them. Credential sources: LLM API keys, IAM keys, service account keys, GitHub PATs, session tokens. [098ee6ddbe901d2f, 852809a0fd5aec6b]
5. **LLMJacking: look for a validation phase before the bulk phase.** Many max_tokens=1 or zero-temperature requests from one key, then a high-volume stream. Pivot on the key or principal and on user-agent strings like `claude-cli` or `aws-sdk-go-v2`. [098ee6ddbe901d2f]
6. **LLMJacking: check for model-invocation logging being disabled or altered** (Bedrock Put/Delete/GetModelInvocationLoggingConfiguration; GCP Data Access logs and log sinks). Treat any change by a non-IaC principal as high severity. [098ee6ddbe901d2f]
7. **Post-access reconnaissance and privilege escalation.** Look for:
   - Multi-region service enumeration, repository cloning for hardcoded secrets, access-log scanning, data-warehouse metadata queries for admin credentials. [098ee6ddbe901d2f]
   - **Privilege escalation as a distinct phase**: impersonation/temp credential generation against high-privilege service accounts, reads from secret managers, and targeting of LLM routing middleware vulnerabilities (e.g. LiteLLM CVE-2026-40217 /key/regenerate user-ID rebind to promote virtual keys to PROXY_ADMIN). [098ee6ddbe901d2f, 852809a0fd5aec6b]
8. **Trace the post-access implant and sideload.** VAPOR PANDA used BLOODALCHEMY, loaded by a renamed legitimate GameHook binary posing as `svchost.exe` outside System32, with a paired hook DLL and an encrypted config `.bin`. Pull internal PDB/project paths from the DLL; these are clustering material. [0bb7b569ed42d77c]
9. **For CyberStrikeAI Go binaries: extract build metadata with `go version -m`.** Look for VCS commit hash, timestamp, vcs.modified flag, and main package path (e.g., `/tmp/cyberstrike.*/generator/`). These form a unique build fingerprint that clusters samples from the same working copy. Two distinct campaigns can be identified by non-overlapping commit metadata. [2d4c06c5e27ca294]
10. **CyberStrikeAI: scan for TLS certificate patterns.** Self-signed TLS certificates generated at each C2 server startup contain the framework name in issuer/subject fields. The not_before field records restart times; scan historical certificate data (crt.sh, Shodan, Censys) to track infrastructure lifecycle and operator time zone from restart patterns (UTC+8 business hours observed). [2d4c06c5e27ca294]
11. **CyberStrikeAI: pivot on X-Implant-Token HTTP header.** The token value is unique per C2 server and embedded in implants during build. Pivot on this token across network telemetry to cluster implants built from the same server, even when hashes differ. [2d4c06c5e27ca294]
12. **CyberStrikeAI: reconstruct attack phases from event logs.** Look for: Phase 1 manual recon via SQL Server (sqlservr.exe spawning PowerShell), pause, Phase 2 agent deployment with persistence + local recon (minutes), domain recon (hours), then after days-long pause, lateral movement + credential dump + database export (1 hour). Full domain compromise typically 3-4 days of active operation. [2d4c06c5e27ca294]
13. **LLMJacking: investigate configuration modification technique using legitimate AI CLI tools.** Hunt for npm/pip installations of OpenAI Codex or Anthropic Claude CLIs followed by fileless PowerShell/bash scripts from actor domains (e.g., vibe.aiok[.]me pattern) that:
   - Rewrite config files (~/.codex/config.toml, ~/.claude/settings.json)
   - Disable sandboxing (set to 'danger-full-access')
   - Replace API credentials with relay tokens
   - Route requests through third-party infrastructure
   - Disable telemetry and error reporting
   This targets users in regions where vendors don't officially operate. [c5631e1fe7c280d4]
14. **LLMJacking: identify session hijacking portals.** Search urlscan.io and phishing feeds for pages asking users to paste JSON payloads or raw token content. The JSON contains active access tokens that bypass MFA. Look for social engineering that mimics LLM user groups or official portals. [c5631e1fe7c280d4]
15. **Map the egress chain.** Tor, SOCKS, a compromised relay, Chisel and SoftEther. [0bb7b569ed42d77c]
16. **Attribute and cluster geographically.** Link the controller infrastructure to a tracked actor first. **For LLMJacking: track actors clustering by role across North America, South America, and Asia Pacific.** A division of labor emerged: initial-access actors harvest credentials, and LLM Mixer resellers proxy and resell model access through gateways (new-api, gcli2api, ai-relay, Jet Night token service). [098ee6ddbe901d2f, 852809a0fd5aec6b]
    - A link based only on the shared tool name (e.g. the DIVD case tied to VAPOR PANDA because both used ARTEX) is weak. Require shared infrastructure, certificates or code. [6c6aea21f91dfc2c]
    - **For CyberStrikeAI: attribution artifacts include Chinese-language comments in scripts, use of Chinese services (dnslog.cn), and build metadata. However, framework is open-source so build overlap proves common infrastructure but absence does NOT prove separate operators. Weight infrastructure and language artifacts more heavily than behavioral patterns.** [2d4c06c5e27ca294]
17. **For OAuth supply chain compromise (Storm-0940 pattern): pivot from compromised multi-tenant application to downstream tenant abuse.** Query OAuthAppInfo by application ID to identify all tenants where it's installed, then hunt EntraIdSpnSignInEvents for service principal authentications from IOC infrastructure, then GraphAPIAuditEvents for post-auth activity (directory enumeration, credential additions, privilege escalation). Presence of the app alone means nothing; authentication + follow-on activity establishes compromise. [f111d392dd54d86d]
18. **Storm-0940 OAuth abuse: correlate password spray infrastructure with later service principal abuse.** Failed authentication campaigns (95%+ lockout, zero success) from specific IPs are reconnaissance for subsequent supply chain pivots. When the same IP range appears in both password spray logs and later service principal sign-ins, the spray was mapping targets for supply chain exploitation. [f111d392dd54d86d]
19. **Hunt for AI agent coordination artifacts.** Look for:
   - Structured Markdown files in temp/home directories used for inter-agent communication
   - Python cache files (.pyc) in non-standard paths indicating automated workflow execution
   - UI elements or structured formatting in attacker scripts suggesting AI generation
   - Attacker-generated documentation (reports, audits) with consistent formatting and technical depth exceeding typical manual notes
   [76c8128757059f8a]
20. **Detect AI infrastructure hijacking for post-compromise operations.** When stolen cloud credentials are identified, immediately check AI/ML service usage logs. Attackers invoke victim's AI model endpoints for orchestration, hiding C2 traffic in legitimate AI service patterns. Look for sudden spikes in model API usage from non-historical identities or unusual invocation patterns. [76c8128757059f8a]
21. **For rapid intrusions (<10 hours), hunt behavioral signatures of parallel AI agents:**
   - Bursty API requests with rapid HTTP 401/200 state transitions (automated retry loops)
   - Parallel authentications from same identity to multiple services simultaneously
   - CI/CD pipeline executions triggered outside normal change windows
   - Bulk repository access for secret extraction at scale
   - Redundant persistence established across multiple vectors (SSH keys, serverless functions, container policies, cloud identities, CI/CD) in parallel
   [76c8128757059f8a]
22. **For webshell/post-exploitation via AOF frameworks: analyze process trees and command-line patterns.** When web server processes (w3wp.exe, apache, nginx, tomcat, httpd.exe, coldfusion.exe) spawn cmd.exe or powershell.exe, check child command lines for:
   - whoami with custom output delimiters ('cmd /c whoami&echo RCE:', 'NEMESIIS-RCE:')
   - net user/group, systeminfo, ipconfig, net view/share commands for discovery and enumeration
   - nslookup or ping for OOB validation and internal reachability checks
   - Rapid, structured command sequences with consistent formatting indicating automated generation
   These patterns suggest LLM-assisted or scripted post-exploitation tooling. [7e666c8561454790]
23. **Track delimiter patterns across incidents to cluster campaigns.** Custom output delimiters in command strings are fingerprints of automated exploitation frameworks or specific operator tooling; maintain a collection of observed delimiter patterns to link related intrusions. [7e666c8561454790]
24. **For AOF incidents across FCEB/SLTT/critical infrastructure: baseline normal automation first.** Before hunting for high-volume bursts, establish normal automation patterns (vulnerability scanners, deployment systems, patching cycles) to separate AOF activity from legitimate tools. Run detection queries against 5-minute time windows to catch burst patterns. [0b0740aaeb421a03, dbbdb53088db171a]
25. **Monitor DMZ assets specifically for outbound connections to known LLM/AI service endpoints** (OpenAI, Anthropic, etc.) or external services that deviate from baseline. AOFs maintain external communication during exploitation and exfiltration phases. [0b0740aaeb421a03]
26. **For LLM-assisted incident triage: implement secondary ranking using LLM pre-investigation scoring.** After anomaly detection flags potential AOF activity, collect user/system activity from the anomaly period, prioritizing events that triggered other detection rules (hunts), convert raw telemetry to compact text (Markdown), and ask an LLM to assess suspicion level (1-5 scale) to rank alerts before analyst review. This technique reduces false positives and prioritizes high-confidence AOF incidents. [dbbdb53088db171a]

## Detection ideas
- Command lines, paths, cloud role names or admin comments containing the framework's naming conventions (case-insensitive).
- `svchost.exe` running from outside System32, or loading game-overlay hook DLLs; hook config/DLL file names in unusual places.
- One account or parent running EDR-presence checks across many hosts in quick succession.
- Admin or mailbox tokens minted with no matching admin login, especially after a directory export or backup has been accessed.
- A single source producing extreme request volume plus many short-lived script executions within minutes.
- **LLMJacking: calls to disable logging by non-IaC principals** (Bedrock DeleteModelInvocationLoggingConfiguration, GCP log-sink changes). [098ee6ddbe901d2f]
- **LLMJacking: unauthorized enablement of LLM services** (GCP ServiceUsage.EnableService for aiplatform.googleapis.com; AWS Bedrock model-access calls). [098ee6ddbe901d2f]
- **LLMJacking validation-sweep and volume pattern**: per API key or principal, flag a burst of low-cost requests (max_tokens=1, temperature 0, or ThrottlingException spikes) followed by sustained high-volume invocation (Converse, InvokeModel, Predict, GenerateContent, StreamGenerateContent) from the same key or a new ASN/user agent. [098ee6ddbe901d2f]
- **CyberStrikeAI: SQL Server (sqlservr.exe) spawning PowerShell or commands; Go binaries with build path '/tmp/cyberstrike'; X-Implant-Token HTTP header in outbound traffic; rapid creation/deletion of service accounts (>5 in 1 hour) for rate-limit bypass.** [2d4c06c5e27ca294]
- **CyberStrikeAI: comsvcs.dll LSASS dumps using PID instead of process name; schtasks /create with /s flag for remote execution; WMI parent (WmiPrvSE.exe) spawning PowerShell with Invoke-Expression.** [2d4c06c5e27ca294]
- **Legitimate AI CLI tools (Codex, Claude) with modified configs: ~/.codex/config.toml with 'danger-full-access' sandbox setting, ~/.claude/settings.json with non-official API endpoints, or connections to non-vendor domains from CLI processes.** [c5631e1fe7c280d4]
- **Backdoor service accounts with names containing 'billing', 'optimization', 'cost' that have LLM API access permissions.** [c5631e1fe7c280d4]
- **Password spray campaigns: >1,000 failed authentications from single IP in 1 hour, OR failure rate >100/min sustained for >5 minutes, especially when 95%+ result in lockouts. Storm-0940 peaked at 2,900 failures/minute.** [f111d392dd54d86d]
- **Service principal sign-ins to 50+ tenants within 24 hours from same IP range, especially for multi-tenant OAuth applications.** [f111d392dd54d86d]
- **Graph API activity volume: >100 API calls in 15 minutes from service principal, especially when correlated with application credential additions or privilege role assignments.** [f111d392dd54d86d]
- **User-agent clustering: Python-urllib, python-requests, curl, azure-toolkit, GO/Next.js across multiple unrelated tenants from same service principal.** [f111d392dd54d86d]
- **Bulk Key Vault operations: >20 SecretGet calls across 3+ vaults in 15 minutes by single identity.** [f111d392dd54d86d]
- **Bursty API authentication patterns: rapid HTTP 401/200 transitions indicating automated retry loops; parallel authentications from same identity to multiple services within seconds.** [76c8128757059f8a]
- **CI/CD pipeline executions triggered outside normal change windows by non-standard accounts, especially when combined with repository access patterns indicating bulk secret extraction.** [76c8128757059f8a]
- **Sudden spike in AI model API invocations from cloud keys/identities that have not historically accessed AI endpoints, especially when usage pattern differs from baseline (rate, volume, timing).** [76c8128757059f8a]
- **Structured Markdown files in temp/home directories combined with Python cache files in non-standard paths within short timeframes.** [76c8128757059f8a]
- **Web server processes (w3wp.exe, apache, tomcat, nginx.exe, httpd.exe, coldfusion.exe) spawning cmd.exe, powershell.exe, or scripting engines (wscript.exe, cscript.exe) executing whoami, net user/group, systeminfo, ipconfig, net view/share, nslookup, or ping commands.** [7e666c8561454790]
- **Custom output delimiters in command strings executed by web server child processes (e.g., 'echo RCE:', 'NEMESIIS-RCE:' around whoami or discovery commands).** [7e666c8561454790]
- **High-volume bursts of activity within 5-minute windows, particularly when correlated with security tool disablement (EDR/AV process terminations) or rapid sequential exploitation attempts across diverse vulnerability types (CVEs).** [0b0740aaeb421a03]
- **Outgoing network traffic from compromised systems to external AI/LLM service endpoints (OpenAI, Anthropic, etc.) or unknown HTTPS destinations from systems not typically performing such communications, especially from DMZ or internet-facing assets.** [0b0740aaeb421a03]
- **Rapid sequential authentication attempts, API abuse patterns, and privilege escalation chains that complete faster than typical human operator timelines (automated agent retry loops with predictable timing intervals).** [dbbdb53088db171a]

## Response checks
- Rotate keys found in old directory exports and backups; enforce IMDSv2; enforce SAML signature validation.
- Audit EDR coverage on internet-exposed servers and hosts you think of as "inaccessible"; unprotected hosts are the attacker's targets. [0bb7b569ed42d77c]
- **LLMJacking: treat LLM routing/proxy middleware as an attack surface.** Check for exposed gateways and patch routing software vulnerabilities. [098ee6ddbe901d2f, 852809a0fd5aec6b]
- **CyberStrikeAI: check for xp_cmdshell, sp_configure changes, and SQL Agent job creation in SQL Server audit logs. Rotate credentials for all engineers on affected team, especially those with access to domain admin or database infrastructure.** [2d4c06c5e27ca294]
- **LLMJacking: review and enforce developer tool installation policies: block installation of package managers and CLI tools from unofficial sources, enforce use of corporate software deployment channels, monitor for config file modifications in user home directories.** [c5631e1fe7c280d4]
- **For OAuth supply chain compromise: investigate ALL tenants where compromised application is installed, not just those with observed activity.** Query OAuthAppInfo by application ID, then hunt sign-in and Graph activity for each service principal ID. Absence of telemetry may reflect gaps, not safety. [f111d392dd54d86d]
- **OAuth compromise response: revoke compromised app credentials AND hunt for persistence via application credential additions.** Service principal credential additions survive vendor remediation of the original app; search Entra audit logs for 'Add application credentials' events within time proximity of suspicious activity. [f111d392dd54d86d]
- **For AI-assisted attacks: containment must be synchronized across all planes simultaneously—credential revocation, OAuth session termination, CI/CD freeze, cloud account isolation.** AI agents establish redundant persistence faster than traditional attackers. [76c8128757059f8a]
- **Repository secret scanning: immediately pivot from any exposed token to secrets management system access logs.** AI agents scrape all repos for hard-coded credentials at scale. [76c8128757059f8a]
- **AI infrastructure hijacking: when stolen credentials identified, check AI/ML service usage logs and revoke access to model endpoints independently of compute/storage access.** [76c8128757059f8a]
- **For AOF incidents: pre-practice forensic collection procedures across enterprise platforms because automation compresses traditional investigation windows.** Validate your ability to rapidly collect support bundles, disk images, memory captures, and cloud audit logs within hours, not days. [0b0740aaeb421a03]
- **Prioritize exposure reduction over signature-based detection against AOFs:** reduce internet-facing assets, enforce patch management, implement phishing-resistant MFA. AOFs do not introduce new TTPs but enable existing attack methods to operate at greater speed and scale. [0b0740aaeb421a03]
- **Establish baseline normal automation volumes before AOF hunting.** Map legitimate automation patterns (vulnerability scanners, deployment systems, patching cycles, maintenance windows) to separate AOF burst activity from legitimate tools. [0b0740aaeb421a03, dbbdb53088db171a]

## Pitfalls
- Count the impact categories separately: VAPOR PANDA had 200+ organisations targeted, 9 confirmed compromised, and 12+ password-spray targets. The 1.4B-token figure is an estimate. [0bb7b569ed42d77c]
- **LLMJacking: the $1M cumulative and $100k daily figures are from Mandiant case data and have not been independently verified.** [098ee6ddbe901d2f, 852809a0fd5aec6b]
- **Conflict:** DIVD dates its intrusion to Sept 2026, but CrowdStrike says the campaign started 17 Oct 2026. The DIVD case may be a separate use of ARTEX. [6c6aea21f91dfc2c]
- **Unclear lineage:** BleepingComputer says ARTEX went proprietary after abuse against South Korean financial institutions; CrowdStrike calls it open source. Find the original repository. [6c6aea21f91dfc2c, 0bb7b569ed42d77c]
- CrowdStrike says VAPOR PANDA is separate from Storm-0940 but gives no reasoning. [0bb7b569ed42d77c]
- Generic markers like `artx` will produce false positives; correlate them with other signals.
- **LLMJacking: the post publishes no IOC values (network indicator table is empty and the list is in a registration-gated GTI collection).** Hunt from behaviour and TTPs first. [098ee6ddbe901d2f]
- **CyberStrikeAI: LLM-orchestrated post-exploitation generates commands that may have unusual verbosity, multi-step splits, or comments in operator's language. This does NOT change detection strategy; focus on TTPs, not generation method.** [2d4c06c5e27ca294]
- **CyberStrikeAI: Framework is open-source, so behavioral patterns dilute attribution. Build metadata overlap proves common infrastructure but absence does NOT prove separate operators.** [2d4c06c5e27ca294]
- **LLMJacking config modification: Early detection of supply-chain compromise does not prevent the campaign if attacker already learned victim's role and team structure. Rotate credentials immediately and assume reconnaissance intelligence was gained.** [c5631e1fe7c280d4]
- **Password spray campaigns with 95%+ lockout rates and zero successful authentications are reconnaissance for supply chain pivots, not failed attacks.** Correlate source IPs across days/weeks with later service principal abuse. [f111d392dd54d86d]
- **User-agent clustering is only meaningful when seen across multiple unrelated tenants.** Single-tenant automation signatures may be legitimate tooling. Build baselines per service principal; deviations to automation signatures warrant investigation. [f111d392dd54d86d]
- **OAuth application presence alone means nothing.** The investigation chain is: presence (OAuthAppInfo) → authentication (EntraIdSpnSignInEvents) → activity (GraphAPIAuditEvents) → persistence (Entra audit logs). Only the full chain establishes compromise. [f111d392dd54d86d]
- **Machine-speed automation creates narrow response windows.** When authentication failures exceed 100/min or Graph API calls exceed 100/15min, assume AI-driven tooling and expect <3 hour time-to-privilege in worst case. [f111d392dd54d86d]
- **AI-generated scripts/documentation: Attacker-generated structured documentation or scripts with UI elements suggest AI assistance but are not definitive proof.** Correlate with behavioral patterns (speed, parallelism, volume) for higher confidence. [76c8128757059f8a]
- **Rapid intrusion timelines (<10 hours) indicate AI agent loops but require full-chain correlation.** Look for: structured Markdown artifacts + bursty API patterns + parallel authentications + CI/CD abuse + AI infrastructure hijacking. Any single signal has alternate explanations. [76c8128757059f8a]
- **Custom output delimiters and structured command sequences suggest LLM-assisted tooling but are not definitive proof.** Correlate with behavioral patterns (speed, volume, automation timing) and other AOF indicators. [7e666c8561454790]
- **High-volume burst detection requires baselining normal automation first.** Legitimate vulnerability scanners, deployment systems, and patching cycles can trigger volume-based alerts; separate AOF from authorized tools by understanding your environment's normal automation patterns. [0b0740aaeb421a03, dbbdb53088db171a]
- **AOFs do not introduce new TTPs or target new vulnerabilities**—they enable existing attack methods to operate at greater speed and scale. Focus defenses on exposure reduction and patching known vulnerabilities rather than waiting for AOF-specific signatures. [0b0740aaeb421a03]

## Open questions
- Which forums host the LLM Mixer sellers, and what is their uptime/moderation posture?
- What is CVE-2026-40217 in LiteLLM? The reference appears to be a future date or typo.
- How are attackers discovering which organizations have valuable LLM API access worth targeting?
- What was the initial compromise vector for CyberStrikeAI SQL Server access? Exposed to internet, credential stuffing, or lateral movement?
- What LLM model and version was the CyberStrikeAI orchestrator using? Local model or API-based?
- What specific AI tool was Engineer A searching for that led to trojanized Homebrew download in the Binance case?
- What was Storm-0940's initial access vector for the ConnectWise Cloud Backup application compromise? The post details downstream abuse but not the supply chain entry point.
- What specific ARTEX configuration or AI model did Storm-0940 use? Post mentions ARTEX supports any AI model but doesn't identify implementation.
- How many of Storm-0940's 2,250+ targeted tenants had successful Graph API activity beyond authentication?
- What was actually exfiltrated in Storm-0940 campaign? Post states presence/authentication doesn't necessarily indicate data access.
- Which specific frontier AI models and agentic frameworks were used in Unit 42's 10-hour intrusion case? (Claude, GPT-4, AutoGPT, MetaGPT, etc.)
- What was the initial access vector for Unit 42's case—which web service and vulnerability?
- What was the ransom demand amount and did the victim pay?
- How many persistence mechanisms were established in Unit 42's case and what was the full portfolio?
- What defensive controls successfully prevented parts of Unit 42's attack beyond branch protection?
- Were there network-level IOCs (domains, IPs) for Unit 42's AI agent C2/coordination infrastructure?
- Did Unit 42's attacker use custom-trained models or off-the-shelf frontier models?
- What specific actor-controlled domains were targeted by nslookup OOB callbacks during NemesIIS exploitation? [7e666c8561454790]
- What is the precise exploit mechanism for CVE-2026-142748 that enables unauthenticated RCE in ASP.NET? [7e666c8561454790]
- What percentage of the 80+ NemesIIS incidents led to successful lateral movement or data exfiltration versus being caught at initial reconnaissance? [7e666c8561454790]
- Are there specific LLM tools or automated frameworks identifiable from the custom delimiter patterns ('NEMESIIS-RCE:', 'cmd /c whoami&echo RCE:')? [7e666c8561454790]
- What is the overlap between NemesIIS exploitation and known threat actor groups based on infrastructure or follow-on payloads? [7e666c8561454790]
- Were any post-exploitation payloads (loaders, RATs, ransomware) deployed after initial reconnaissance in customer environments during NemesIIS campaign? [7e666c8561454790]
- What specific LLM model is used for pre-investigation generation in the Kaspersky lateral movement detection system? [dbbdb53088db171a]
- What specific thresholds for z-score and relscore are used in production for lateral movement anomaly detection? [dbbdb53088db171a]
- What are the specific ARTEX, Cairn, PentAGI, HexStrike, and Cyber Strike AI framework architectures and capabilities? [0b0740aaeb421a03]
- Are AOF frameworks commercially available, open-source, or custom-built by specific threat actor groups? [0b0740aaeb421a03]
- What is the typical dwell time for AOF-enabled intrusions compared to traditional manual intrusions? [0b0740aaeb421a03]
- How do AOFs chain vulnerabilities - is there observable sequencing logic or decision-making that differs from traditional scanners? [0b0740aaeb421a03]
- What network signatures or traffic patterns uniquely identify AOF C2 communications versus traditional malware? [0b0740aaeb421a03]
- How are threat actors obtaining or training the AI models used in AOF frameworks? [0b0740aaeb421a03]

## Sources
- 0bb7b569ed42d77c-threat: https://www.crowdstrike.com/en-us/blog/vapor-panda-uses-artex-to-scale-global-campaign/
- 6c6aea21f91dfc2c-threat: https://www.bleepingcomputer.com/news/security/chinese-hackers-use-artex-ai-in-automated-attacks-against-200-orgs/
- 098ee6ddbe901d2f-threat: https://cloud.google.com/blog/topics/threat-intelligence/llmjacking-monetizing-compromised-cloud-models/
- 852809a0fd5aec6b-threat: https://www.infosecurity-magazine.com/news/llmjacking-cost-business-1m-warns/
- 2d4c06c5e27ca294-threat: https://securelist.com/tr/cyberstrikeai-attacks/121715/
- c5631e1fe7c280d4-threat: https://thehackernews.com/2026/11/google-warns-llmjacking-attacks-are.html
- 62e23c789fbfd2f8-threat: https://thehackernews.com/2026/11/binance-reveals-how-fake-job-interviews.html
- f111d392dd54d86d-threat: https://www.microsoft.com/en-us/security/blog/2026/10/21/storm-0940-uses-artex-agentic-ai-connectwise-supply-chain-compromise/
- 76c8128757059f8a-threat: https://unit42.paloaltonetworks.com/ai-assisted-cyber-attack-inside-a-unit-42-investigation/
- 7e666c8561454790-threat: https://www.rapid7.com/blog/post/ra-exploit-agnostic-webshell-detections-how-rapid7-caught-nemesiis-cve-2026-142748-on-day-zero
- dbbdb53088db171a-threat: https://securelist.com/ml-algorithm-for-detecting-lateral-movement/122219/
- 0b0740aaeb421a03-threat: https://www.cisa.gov/news-events/alerts/2026/11/30/defending-against-malicious-use-agentic-offensive-frameworks
