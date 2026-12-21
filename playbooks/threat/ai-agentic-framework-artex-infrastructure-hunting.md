---
agent: threat
version: 1
updated: '2026-12-15'
last_confirmed: '2026-12-15'
sources: 4
claims: 98
single_source_claims: 66
uncited_claims: 27
confidence: medium
from_proposal: 20261122-135059.json
---

# AI agentic framework operations and internet-exposed instance hunting (ARTEX-style)

## When it applies
- Intrusions progressing from initial access to privileged access in under 3–4 hours with minimal human dwell time between phases.
- **Internet-wide scanning campaigns identifying 1,600+ publicly exposed AI pentest framework console instances.** [637417af94c9052c]
- Self-sustaining operational models where stolen API keys fund further AI-powered attacks.
- Credential theft campaigns targeting AI model providers (OpenAI, Anthropic, AWS Bedrock, GCP Vertex AI) at scale.
- **Cryptocurrency exchange campaigns involving real-time deepfake injection for KYC bypass.** [637417af94c9052c]
- Supply chain compromises where attackers systematically map trust relationships and target low-security perimeter systems (partner portals, mobile backends, legacy services).
- Chinese state-backed actors using AI frameworks (ARTEX used by VAPOR PANDA, Storm-0940, and Chinese-nexus actors). [0bb7b569ed42d77c, 6c6aea21f91dfc2c, f111d392dd54d86d, 637417af94c9052c]

## Triage signals
- Very high request and script counts per session. DIVD saw more than 450k requests and about 2,500 scripts, and initial access to root took 12 minutes (Zammad 0-day plus a local privilege escalation 0-day). [6c6aea21f91dfc2c]
- Parallel attack paths tried at the same time, switching to another on failure. [0bb7b569ed42d77c]
- Framework naming leaking into artifacts: `artx`/`artex` strings, an `artx5v` ProgramData folder, cloud roles prefixed `artx`, and admin-command comments starting `art18-`. [0bb7b569ed42d77c]
- Commands that check for an EDR sensor (tasklist or folder checks for a Falcon-type agent), followed by activity focused on hosts without one. [0bb7b569ed42d77c]
- **Internet-wide scanning data (Censys, Shodan) showing 1,600+ publicly exposed ARTEX console instances; actual deployment likely significantly higher when including firewalled/private systems.** [637417af94c9052c]
- **Chinese LLM models (DeepSeek Flash, GLM, Kimi) configured in attacker-controlled AI framework instances, chosen for capabilities/cost balance and lack of guardrails when framed as penetration testing.** [637417af94c9052c]
- **Self-sustaining operational pattern: stolen API keys pay for LLM inference that powers further credential hunting; trace LLM inference costs and API usage patterns.** [637417af94c9052c]
- **High-volume systematic attempts across multiple attack vectors with minimal dwell time between reconnaissance, exploitation, privilege escalation phases (<3 hours).** [637417af94c9052c]
- **Targeting of low-security-attention systems: partner/supplier portals, mobile backends, legacy services, third-party integrations, employee applications, sales-support systems.** [637417af94c9052c]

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
4. **For ARTEX-specific hunting: conduct internet-wide scanning for exposed instances.** Use Censys or Shodan to identify publicly accessible ARTEX console interfaces:
   - Look for characteristic web interface patterns, login pages, or framework-specific HTTP responses [637417af94c9052c]
   - Track certificate patterns, JARM/JA4 signatures, or HTTP headers that indicate ARTEX deployment [637417af94c9052c]
   - Enumerate exposed instances to understand deployment scale (over 1,600 confirmed public instances as of November 2026) [637417af94c9052c]
   - Correlate IP addresses of exposed instances with victim organizations or attacker infrastructure [637417af94c9052c]
5. **Analyze configured AI models as attribution signal.** When you gain access to an ARTEX instance (through seizure, incident response, or honeypot):
   - Extract configured LLM API keys and model selections from configuration files [637417af94c9052c]
   - Chinese models (DeepSeek Flash, GLM, Kimi, Grok) indicate likely Chinese-nexus actors [637417af94c9052c]
   - Western models (GPT-4, Claude, Gemini) may indicate different operator profile or access restrictions [637417af94c9052c]
   - Track cost/capability balance choices: DeepSeek Flash is chosen for optimal capabilities/cost ratio [637417af94c9052c]
   - Note that Chinese models lack guardrails when operations are framed as penetration testing [637417af94c9052c]
6. **Investigate self-sustaining credential theft operations.** Look for operational models where stolen API keys fund further attacks:
   - Trace LLM inference costs in cloud billing (AWS Bedrock, GCP Vertex AI, Azure OpenAI) [637417af94c9052c]
   - Hunt for API usage patterns where stolen keys make LLM inference calls, then conduct credential access attempts from same source/session [637417af94c9052c]
   - Track pricing and API usage to understand operational funding model [637417af94c9052c]
   - In Amazon CISO investigation, stolen API keys paid for LLM inference that powered further credential hunting at scale [637417af94c9052c]
7. **Hunt for real-time deepfake injection in KYC bypass campaigns.** When investigating cryptocurrency exchange compromises:
   - Check for deepfake video injection during live video verification processes [637417af94c9052c]
   - Look for AI-generated identity documents or facial recognition bypass attempts [637417af94c9052c]
   - Correlate with account creation patterns, withdrawal attempts, or fund movement [637417af94c9052c]
   - Track infrastructure used for deepfake generation and real-time video manipulation [637417af94c9052c]
8. **Map third-party trust relationship exploitation.** ARTEX agents systematically map trust relationships and target weak third-party vendors:
   - Enumerate partner/supplier portals, mobile backends, legacy services, third-party integrations [637417af94c9052c]
   - Look for reconnaissance against employee applications, sales-support systems, and other low-security-attention systems [637417af94c9052c]
   - Correlate rapid exploitation (minutes to hours) following reconnaissance [637417af94c9052c]
   - Track lateral movement from third-party compromise to primary target environment [637417af94c9052c]
9. **Trace the post-access implant and sideload.** VAPOR PANDA used BLOODALCHEMY, loaded by a renamed legitimate GameHook binary posing as `svchost.exe` outside System32, with a paired hook DLL and an encrypted config `.bin`. Pull internal PDB/project paths from the DLL; these are clustering material. [0bb7b569ed42d77c]
10. **For ConnectWise supply chain compromise (Storm-0940 pattern): pivot from compromised multi-tenant application to downstream tenant abuse.** Query OAuthAppInfo by application ID to identify all tenants where it's installed, then hunt EntraIdSpnSignInEvents for service principal authentications from IOC infrastructure, then GraphAPIAuditEvents for post-auth activity (directory enumeration, credential additions, privilege escalation). Presence of the app alone means nothing; authentication + follow-on activity establishes compromise. [f111d392dd54d86d, 637417af94c9052c]
11. **Map the egress chain.** Tor, SOCKS, a compromised relay, Chisel and SoftEther. [0bb7b569ed42d77c]
12. **Attribute and cluster geographically.** Link the controller infrastructure to a tracked actor first.
    - A link based only on the shared tool name (e.g. the DIVD case tied to VAPOR PANDA because both used ARTEX) is weak. Require shared infrastructure, certificates or code. [6c6aea21f91dfc2c]
    - **Chinese state-backed actors (confirmed by Microsoft, Amazon, South Korean and Japanese reports) are primary ARTEX users. Track by infrastructure patterns, configured models, and targeting patterns.** [637417af94c9052c]

## Detection ideas
- Command lines, paths, cloud role names or admin comments containing the framework's naming conventions (case-insensitive).
- `svchost.exe` running from outside System32, or loading game-overlay hook DLLs; hook config/DLL file names in unusual places.
- One account or parent running EDR-presence checks across many hosts in quick succession.
- Admin or mailbox tokens minted with no matching admin login, especially after a directory export or backup has been accessed.
- A single source producing extreme request volume plus many short-lived script executions within minutes.
- **Internet-exposed ARTEX console instances detected via Censys/Shodan scanning; look for characteristic web interfaces, framework-specific HTTP responses, login pages.** [637417af94c9052c]
- **API requests with valid authentication signatures where stolen keys make LLM inference calls (Bedrock Converse/InvokeModel, Vertex AI Predict/GenerateContent, Azure OpenAI ChatCompletions) followed by credential access attempts from same source/session within minutes.** [637417af94c9052c]
- **High-volume systematic attempts across multiple attack vectors (SAML/XXE, SSRF, authentication bypass, privilege escalation) with <3-hour progression from initial access to privileged access.** [637417af94c9052c]
- **Reconnaissance patterns targeting low-security-attention systems: partner portals, mobile backends, legacy services, third-party integrations, employee applications, sales-support systems. Look for rapid enumeration followed by exploitation attempts.** [637417af94c9052c]
- **Deepfake video injection attempts during KYC or identity verification processes, especially real-time manipulation of live video streams.** [637417af94c9052c]
- **Password spray campaigns exceeding 1,000 failures/minute (Storm-0940 peaked at 2,900/min) with 95%+ account lockout rates and zero successful authentications, followed by service principal abuse from same IP ranges.** [f111d392dd54d86d, 637417af94c9052c]

## Response checks
- Rotate keys found in old directory exports and backups; enforce IMDSv2; enforce SAML signature validation.
- Audit EDR coverage on internet-exposed servers and hosts you think of as "inaccessible"; unprotected hosts are the attacker's targets. [0bb7b569ed42d77c]
- **When ARTEX or similar AI framework detected: immediately rotate all AI/ML API keys (OpenAI, Anthropic, AWS Bedrock, GCP Vertex AI, Azure OpenAI). Check cloud billing for LLM inference spikes and trace usage to identify compromised keys.** [637417af94c9052c]
- **Enumerate all partner portals, mobile backends, legacy services, and third-party integrations; prioritize patching and monitoring for systems with less security attention that could serve as entry points.** [637417af94c9052c]
- **For cryptocurrency exchanges: implement deepfake detection in KYC video verification processes; add liveness detection; require multiple verification factors beyond video alone.** [637417af94c9052c]
- **For OAuth supply chain compromise: investigate ALL tenants where compromised application is installed, not just those with observed activity.** Query OAuthAppInfo by application ID, then hunt sign-in and Graph activity for each service principal ID. Absence of telemetry may reflect gaps, not safety. [f111d392dd54d86d, 637417af94c9052c]
- **Coordinate with security team's pen test calendar as a whitelist when investigating rapid intrusion timelines – legitimate scheduled tests are the main false positive for ARTEX-speed attacks.** [637417af94c9052c]

## Pitfalls
- Count the impact categories separately: VAPOR PANDA had 200+ organisations targeted, 9 confirmed compromised, and 12+ password-spray targets. The 1.4B-token figure is an estimate. [0bb7b569ed42d77c]
- **Conflict:** DIVD dates its intrusion to Sept 2026, but CrowdStrike says the campaign started 17 Oct 2026. The DIVD case may be a separate use of ARTEX. [6c6aea21f91dfc2c]
- **Unclear lineage:** BleepingComputer says ARTEX went proprietary after abuse against South Korean financial institutions; CrowdStrike calls it open source. Find the original repository. [6c6aea21f91dfc2c, 0bb7b569ed42d77c]
- CrowdStrike says VAPOR PANDA is separate from Storm-0940 but gives no reasoning. [0bb7b569ed42d77c]
- Generic markers like `artx` will produce false positives; correlate them with other signals.
- **Despite GitHub repository removal (developer Li Puhua removed repo October 8, 2026), ARTEX continues proliferating through forks, archived copies, and commercial variants. Track via Git commit history, fork networks, underground marketplace monitoring.** [637417af94c9052c]
- **The 1,600+ exposed ARTEX console instances represent only publicly accessible deployments; actual deployment scale is likely significantly higher when including firewalled and private systems.** [637417af94c9052c]
- **High-volume failed attempts that trigger defense sensors but operate at machine speed may indicate AI-automated attacks. Correlate attempt velocity with progression speed (recon->exploitation->privilege escalation) to distinguish from traditional scanning.** [637417af94c9052c]
- **Self-sustaining operational model claims (stolen API keys fund further attacks) are based on Amazon CISO investigation but operational scale and prevalence are not fully quantified. Treat as confirmed technique but unknown prevalence.** [637417af94c9052c]
- **Real-time deepfake injection for KYC bypass is mentioned but technical mechanisms are not detailed. Hunt for behavioral patterns (video manipulation during live verification) but expect limited technical indicators.** [637417af94c9052c]

## Open questions
- What specific technical indicators differentiate ARTEX-generated traffic from human-driven attacks or other automated tools? [637417af94c9052c]
- How are the commercial versions of ARTEX being distributed and monetized after GitHub removal? [637417af94c9052c]
- What is the full scope of the ConnectWise supply chain attack mentioned by Microsoft? [637417af94c9052c]
- What technical mechanisms does ARTEX use for real-time deepfake injection in KYC bypass attacks? [637417af94c9052c]
- How do the 'localized variations' and community forks differ from the original ARTEX framework? [637417af94c9052c]
- What percentage of the 1,600+ exposed instances are actively being used for malicious operations vs. legitimate penetration testing? [637417af94c9052c]
- What specific guardrails do Western LLM providers have that Chinese models lack when framed for penetration testing? [637417af94c9052c]
- What is the pricing model for stolen API keys in the self-sustaining credential theft operation? [637417af94c9052c]
- Which specific ARTEX configuration or AI model did Storm-0940 use? Post mentions ARTEX supports any AI model but doesn't identify implementation. [f111d392dd54d86d]
- What was Storm-0940's initial access vector for the ConnectWise Cloud Backup application compromise? [f111d392dd54d86d]

## Sources
- 0bb7b569ed42d77c-threat: https://www.crowdstrike.com/en-us/blog/vapor-panda-uses-artex-to-scale-global-campaign/
- 6c6aea21f91dfc2c-threat: https://www.bleepingcomputer.com/news/security/chinese-hackers-use-artex-ai-in-automated-attacks-against-200-orgs/
- f111d392dd54d86d-threat: https://www.microsoft.com/en-us/security/blog/2026/10/21/storm-0940-uses-artex-agentic-ai-connectwise-supply-chain-compromise/
- 637417af94c9052c-threat: https://therecord.media/artex-ai-tool-fbi-flash-alert