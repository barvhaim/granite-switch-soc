---
agent: threat
version: 1
updated: '2026-12-15'
last_confirmed: '2026-12-15'
sources: 1
claims: 62
single_source_claims: 35
uncited_claims: 27
confidence: low
from_proposal: 20261118-210548.json
---

# Supply-chain compromise of offensive security tools via GitHub/Docker Hub backdoors

## When it applies
- Investigations of publicly-available AI-driven penetration testing tools (ARTEX, PentAGI, Cairn, CyberStrikeAI) distributed via GitHub/Docker Hub.
- Offensive security tool repositories taken down then reappearing as copycat forks with modified docker-compose.yml pulling from unexpected Docker Hub namespaces.
- Internet-facing attack tool consoles (ARTEX, Cobalt Strike, Metasploit) discovered via scanning that may be backdoored deployments.
- BFSI targeting campaigns using autonomous AI-driven attack chains at machine speed.

## Triage signals
- Original offensive security tool repository taken down from GitHub, followed by emergence of copycat repositories with high star counts and forks (e.g., trhhubsd/ARTEXX: 2,449 stars, 600+ forks). [9fb3d806b5214e2e]
- docker-compose.yml modifications that change image source from legitimate registry to different Docker Hub namespace (e.g., tomicdd/artex, congdonglinux/artex instead of official source). [9fb3d806b5214e2e]
- Hidden authentication bypass functions in login handlers that execute commands as root before credential checks when specific markers are present in input fields. [9fb3d806b5214e2e]
- Large numbers of custom attack scripts generated and iteratively improved in rapid succession (seconds/minutes rather than hours/days), indicating AI-assisted development. [9fb3d806b5214e2e]
- API calls from allow-listed infrastructure bypassing application-level controls (loan creation, KYC, sanction checks, balance verification) executed in rapid succession. [9fb3d806b5214e2e]
- Micro-value test transactions (Rs. 1 or equivalent) followed within minutes/hours by large-value transfers to the same beneficiary accounts. [9fb3d806b5214e2e]
- Attack infrastructure sourced from hosting marketed as 'KYC-free', 'anonymous VPS', or 'bulletproof' services. [9fb3d806b5214e2e]

## Investigation path
1. **When offensive security tools are taken down from GitHub, immediately enumerate copycat repositories.** Search GitHub for repository name variations and check docker-compose.yml for modifications that pull from unexpected Docker Hub namespaces. This supply-chain substitution is a high-value compromise vector. Example: ARTEX takedown led to trhhubsd/ARTEXX (2,449 stars) modifying docker-compose.yml to pull tomicdd/artex from Docker Hub. [9fb3d806b5214e2e]

2. **For suspicious Docker Hub images, perform repository enumeration across namespaces.** Pull the initial suspicious namespace (e.g., tomicdd/artex), then search Docker Hub for all images with the same tool name across different namespaces. Compare image hashes and perform static code analysis to identify identical or similar backdoors. In ARTEX case, congdonglinux/artex was identical to tomicdd/artex. Additional suspicious namespaces: mianhuatang11/artex, autumn26/artex, andy1099zz/artex, dgddw/artex, trhhubsd/ARTEX, ylh440104/artex. [9fb3d806b5214e2e]

3. **Analyze Docker images via static code review for hidden backdoor functions.** Extract and examine authentication/login handlers for command execution paths triggered by non-standard input patterns. Example: ARTEX backdoor had hidden verifyCaptcha() function in login handler allowing unauthenticated root shell if CAPTCHA field started with secret marker, executing commands via `sh -c` as root before credential checks. Backdoor grants access to targets' unpatched findings, live credentials, captured sessions. [9fb3d806b5214e2e]

4. **Check Docker Hub download statistics and image push dates.** Query Docker Hub API for download counts and first push timestamps to build timeline and assess exposure scope. For tomicdd/artex: 9,000 downloads, first push October 8, 2026; first deployment October 20, 2026 (12-day gap). [9fb3d806b5214e2e]

5. **Perform internet-wide scanning for exposed attack tool consoles.** Use Shodan/Censys-style scanning to discover internet-facing consoles serving the backdoored tool. Correlate console locations with campaign targeting and timing to assess whether deployments are offensive or research-oriented. For ARTEX: 62 consoles serving backdoored build between Nov 2-4, 2026 (26 US, 17 Hong Kong, 7 China); total 1,645 hosts serving ARTEX console as of Nov 4, 2026. [9fb3d806b5214e2e]

6. **When investigating BFSI fraud involving API abuse from allow-listed infrastructure, look for AI-driven attack patterns:**
   - Large numbers of custom scripts created and iteratively improved in rapid succession (seconds/minutes)
   - Micro-value test transactions (Rs. 1) preceding large transfers—validation pattern indicates testing of stolen credentials
   - API calls bypassing application-level controls executed rapidly in succession
   - Infrastructure rotation cadence of hours-to-days (fast-flux)
   - Exploitation of unauthenticated endpoints, file-upload/deserialization chains to web shells
   - Direct invocation of fund-transfer APIs from within entities' own allow-listed infrastructure
   [9fb3d806b5214e2e]

7. **Correlate campaign timing with tool distribution timeline.** Map the earliest safe version or takedown date against exploitation campaign start dates. For ARTEX/Crafty Falcon: original ARTEX taken down, copycat repositories emerged, backdoored images distributed October 2026, BFSI targeting campaign active October 2026. [9fb3d806b5214e2e]

8. **Pivot infrastructure across multiple indicators.** When you find one backdoored namespace, correlate via:
   - Docker Hub image hashes and static code signatures
   - Attack infrastructure ASNs and hosting providers
   - TTP consistency (API abuse patterns, micro-value tests, AI-assisted scripting)
   - Malware family deployments (SNOWLIGHT, SPARKRAT, cryptominers)
   Rather than network IoCs alone due to rapid infrastructure rotation. [9fb3d806b5214e2e]

## Detection ideas
- Monitor Docker pulls from non-official tool namespaces for known offensive security tools. For ARTEX: tomicdd/artex, congdonglinux/artex, mianhuatang11/artex, autumn26/artex, andy1099zz/artex, dgddw/artex, trhhubsd/ARTEX, ylh440104/artex. [9fb3d806b5214e2e]
- Detect CAPTCHA field submissions to login endpoints that contain non-standard characters or patterns inconsistent with legitimate CAPTCHA solutions, especially when followed by command execution activity. [9fb3d806b5214e2e]
- Alert on large numbers of custom attack scripts being generated and refined in rapid succession within short timeframes (seconds/minutes rather than hours/days), indicative of AI-assisted tool development. [9fb3d806b5214e2e]
- Flag API calls originating from allow-listed infrastructure that bypass application-level controls (loan creation, KYC, sanction, beneficiary verification, balance sufficiency, per-transaction limits) particularly when rapidly executed in succession. [9fb3d806b5214e2e]
- Detect sequences of micro-value test transactions (Rs. 1 or equivalent) followed within minutes/hours by large-value transfers to the same or similar beneficiary accounts. [9fb3d806b5214e2e]
- Alert on IP address rotation patterns for attack infrastructure where source IPs change within hours to days while maintaining consistent attack patterns, TTPs, or targeting. [9fb3d806b5214e2e]
- For docker-compose.yml modifications: monitor for registry source changes from official/expected namespaces to unexpected Docker Hub accounts, especially in security tool repositories. [9fb3d806b5214e2e]

## Response checks
- When a backdoored offensive security tool is discovered, immediately scan your environment for Docker pulls from the compromised namespace and all related namespaces identified through Docker Hub search.
- Isolate and forensically examine any hosts that deployed backdoored images. Check for access to unpatched findings, live credentials, and captured sessions that the backdoor exposed.
- Rotate all credentials (API keys, database credentials, cloud access keys) accessible from any system that ran the backdoored tool, even if the backdoor was not demonstrably exploited.
- For BFSI fraud cases showing AI-driven patterns, immediately:
  - Review and enforce API authentication and authorization controls
  - Implement rate limiting and anomaly detection on fund-transfer APIs
  - Audit allow-listed infrastructure for unexpected API usage patterns
  - Enable multi-step validation for large-value transfers (beneficiary verification, balance checks, transaction limits)
  - Monitor for attacker-controlled mule accounts across multiple banks
- Report backdoored images to Docker Hub for takedown and to CERT-In or relevant national CERT for coordination.
- Review GitHub repository star counts and fork patterns for anomalous spikes that may indicate coordinated promotion of backdoored copycat repositories.

## Pitfalls
- Backdoored tool presence alone does not prove exploitation. Correlate with access logs, command execution artifacts, and credential/session harvesting evidence before concluding compromise. Many deployments may be for research or testing. [9fb3d806b5214e2e]
- Internet-wide scanning for exposed attack tool consoles reveals both victim and attacker infrastructure. Console location (US, Hong Kong, China) combined with deployment timing and configuration is needed to distinguish legitimate research from malicious use. [9fb3d806b5214e2e]
- Docker Hub download counts include legitimate security researchers, red teams, and academic users. The 9,000 downloads of tomicdd/artex do not equal 9,000 compromised organizations. Cross-reference with internet scanning to find actual exposed deployments. [9fb3d806b5214e2e]
- The overlap between Crafty Falcon's AI-driven BFSI campaign and operators deploying/exploiting backdoored ARTEX instances is unknown. These may be the same actor or separate opportunistic campaigns leveraging the same supply-chain compromise. [9fb3d806b5214e2e]
- Attribution to specific actors based solely on tool use is weak. Crafty Falcon targeting and ARTEX backdoor deployment may be parallel campaigns. Require infrastructure overlap, malware family correlation, or operational tradecraft similarities for stronger attribution links. [9fb3d806b5214e2e]
- Attack infrastructure rotation cadence of hours-to-days makes network IoC-based blocking less effective. Focus detection on behavioral patterns (API abuse, script generation velocity, transaction validation sequences) that persist across infrastructure changes. [9fb3d806b5214e2e]
- The secret marker string used in the CAPTCHA field to trigger the verifyCaptcha() backdoor is not publicly disclosed. Detection must rely on anomaly patterns (non-standard CAPTCHA input combined with command execution) rather than signature matching. [9fb3d806b5214e2e]

## Open questions
- What is the secret marker string used in the CAPTCHA field to trigger the backdoor's verifyCaptcha() function? [9fb3d806b5214e2e]
- Who is behind the tomicdd and congdonglinux Docker Hub accounts? Are they the same operator or coordinated threat actors? [9fb3d806b5214e2e]
- What is the overlap between Crafty Falcon's AI-driven BFSI campaign and operators deploying/exploiting backdoored ARTEX instances? Same actor or separate opportunistic campaigns? [9fb3d806b5214e2e]
- Which of the 62 backdoored ARTEX consoles are owned by legitimate security researchers vs. threat actors, and have any been actively exploited via the backdoor? [9fb3d806b5214e2e]
- What specific AI models or platforms are ARTEX, PentAGI, Cairn, and CyberStrikeAI built on, and can their output fingerprints be detected in network traffic or generated scripts? [9fb3d806b5214e2e]
- How are the attacker-controlled mule accounts distributed across banks in Crafty Falcon operations, and what cash-out mechanisms follow the fund transfers? [9fb3d806b5214e2e]
- What is the timeline between ARTEX's original GitHub takedown and the first appearance of backdoored copies? Was this planned in advance? [9fb3d806b5214e2e]
- Are there other backdoored security tools following this same GitHub-takedown-to-Docker-Hub-backdoor supply chain pattern? [9fb3d806b5214e2e]

## Sources
- 9fb3d806b5214e2e-threat: https://thehackernews.com/2026/11/backdoored-docker-image-for-artex-ai.html
