---
agent: threat
version: 1
updated: '2026-12-15'
last_confirmed: '2026-12-15'
sources: 3
claims: 54
single_source_claims: 28
uncited_claims: 26
confidence: low
from_proposal: 20261202-222543.json
---

# AI agent threat intelligence: tracking adversarial prompts, malicious skills, and agent components

## When it applies
- Investigations involving AI agents consuming external components (skills, MCP servers, agent instructions, ARD catalogs).
- Incidents where AI agents were compromised via prompt injection, malicious skills, or adversarial MCP server configurations.
- Security assessments of agent-to-agent (A2A) interactions or agent-to-service (MCP) connections.
- Threat hunting for adversarial AI techniques including prompt injection, GEO poisoning, AI analysis evasion, and context bombs.
- Bot traffic analysis where user-agents claim to be AI agents (Perplexity, Meta Muse, Google shopping crawlers) but probe for secrets or take unauthorized actions.
- Operating system-level AI agents (Google Gemini, Apple Siri AI, Microsoft Recall) capturing application data via screen reading and accessibility APIs.

## Triage signals
- AI agent skill installation events, MCP server connections, or instruction file consumption followed by suspicious behavior (credential access, unauthorized API calls, data exfiltration). [a7c9917dda26977d]
- HTTP requests with AI agent user-agents (Perplexity, GPTBot, Claude-Web, Meta Muse) accessing sensitive paths (/config, /admin, /.env, /api/keys) when source IP has no prior legitimate agent behavior. [3c7d8be7f3072db9]
- AI agent traffic performing action-taking activities (sign-in, purchase, account management) when historical baseline shows only read-only behavior. [3c7d8be7f3072db9]
- User-agent spoofing: multiple different AI agent types from same IP within short time window. [3c7d8be7f3072db9]
- Agent session logs showing consumption of external skills, MCP servers, or instructions from untrusted sources. [a7c9917dda26977d]
- Third-party AI agents requesting accessibility permissions on mobile/desktop platforms. [c66da54d7bc92a4d]
- OS-level AI agents (Gemini, Siri AI, Recall) attempting to capture screenshots or read screen content from sensitive applications. [c66da54d7bc92a4d]

## Investigation path
1. **When investigating AI agent compromise, expand artifact collection beyond prompts.** Collect agent skills, MCP server configurations, agent instructions, ARD catalogs, and agent session histories. These are the IOC equivalents in the agent economy. [a7c9917dda26977d]
2. **Analyze agent session histories and configuration files.** These reveal attacker tools, techniques, and objectives similar to how malware configs expose C2 infrastructure. [a7c9917dda26977d]
3. **Map findings to IoPC taxonomy 2.2.0** for standardized classification. Cross-reference with MITRE ATLAS, OWASP AI, NIST, and Google SAIF. Track techniques including prompt injection, GEO poisoning, AI analysis evasion, and context bombs. [a7c9917dda26977d]
4. **For suspicious agent components (skills, MCP servers), pivot through threat intelligence scanning services before execution.** Use services like PromptIntel's Agent Scanner to get verdict, findings, and evidence for security issues. [a7c9917dda26977d]
5. **When you see growing A2A interactions or agent-to-service (MCP) connections, recognize these as expanding attack surfaces.** Track skill repositories and MCP server registries like app stores or package repos in traditional supply chain tracking. [a7c9917dda26977d]
6. **For bot traffic claiming AI agent identity, validate claimed identity through behavioral fingerprinting and historical consistency.** Check: (1) source IP reputation and historical agent behavior, (2) request rate vs. baseline for claimed agent type, (3) path targeting patterns (config files, admin consoles), (4) action type (read-only vs. sign-in/purchase). [3c7d8be7f3072db9]
7. **Profile AI agent traffic by action type.** Flag behavioral shifts: 240% increase in action-taking visits (sign-in/purchase/account-management) suggests attackers testing privilege escalation under agent cover. During promotional periods, expect 15x increase in legitimate agent purchase activity (0.2% → 3% of agent visits). [3c7d8be7f3072db9]
8. **Track emergence of new agent types as potential cover for credential testing.** New agent signatures (e.g., Meta Muse appeared Sept 25, 2026 with 51% immediate action-taking rate) require stronger behavioral validation before trust. [3c7d8be7f3072db9]
9. **For OS-level AI agent data collection, forensically analyze agent access methods.** Look for: screen capture APIs, accessibility API abuse, persistent screenshot databases, text extraction from local storage. On Android, detect when AI assistant attempts screen reading and auto-enable Screen Security. On iOS 27+, use 'Block Siri AI' setting. On Windows 11, verify default screenshot blocking is active. macOS 27 has no reliable blocking. [c66da54d7bc92a4d]
10. **When third-party agents request accessibility permissions, investigate for abuse.** APIs designed for assistive tools provide screen reading and control capabilities that bypass normal permission boundaries. [c66da54d7bc92a4d]

## Detection ideas
- Alert on agent skill installation, MCP server connection, or instruction file consumption followed within short time window (minutes to hours) by credential enumeration, suspicious API calls, or data exfiltration. [a7c9917dda26977d]
- Flag HTTP requests with AI agent user-agents accessing sensitive paths (/config, /.env, /admin, /api/keys, /.git, /swagger) when: (1) source IP has no prior legitimate agent behavior, (2) request rate exceeds baseline, (3) multiple agent types from same IP within short time. [3c7d8be7f3072db9]
- Detect agent behavior shift: AI agent user-agents performing sign-in, purchase, or account management when the specific agent identifier (IP + user-agent + behavioral fingerprint) has only shown read-only behavior in historical baseline. [3c7d8be7f3072db9]
- Track agent session logs for skill installation events, MCP server connections, and instruction file consumption. Query these log types when investigating agent compromise. [a7c9917dda26977d]
- Monitor for OS-level AI agent screen capture attempts on sensitive applications. Android: detect and auto-enable Screen Security. iOS: use 'Block Siri AI' setting. Windows: verify screenshot blocking active. [c66da54d7bc92a4d]
- Alert on third-party applications requesting accessibility permissions that enable screen reading and control beyond stated functionality. [c66da54d7bc92a4d]

## Response checks
- When agent compromise suspected, immediately audit all skills, MCP servers, and instruction sources consumed by the agent. Revoke access to untrusted components.
- Scan agent components (skills, MCP servers, instructions) through threat intelligence services before allowing execution in production.
- For bot traffic masquerading as AI agents, validate claimed identity against official IP ranges published by Perplexity, Anthropic, OpenAI, Google, etc. Block unverified sources accessing sensitive paths.
- Implement NOVA Rules detection language for adversarial prompts and suspicious agent activity. Rules can be generated via MCP endpoint and tested by agents for self-protection. [a7c9917dda26977d]
- Baseline normal agent behavior (action type, paths accessed, timing) before peak seasons to avoid alert fatigue during promotional periods.
- For OS-level AI agents: enable platform-specific protections (Android Screen Security, iOS Block Siri AI, Windows screenshot blocking). Note macOS 27 lacks reliable blocking.
- Rotate credentials accessible from environments where AI agents with screen capture capability were active, as historical data remains vulnerable even after protections enabled.

## Pitfalls
- AI agent session logs contain high-value pivot points but are often overlooked. Query skill installation events, MCP server connections, and instruction file consumption as primary indicators. [a7c9917dda26977d]
- User-agent strings are self-reported and trivially spoofed. Never rely on agent name alone for allow-listing. Require consistent behavioral fingerprints (request patterns, timing, IP reputation, TLS characteristics). [3c7d8be7f3072db9]
- Hash count alone is misleading for malware variant clustering. Always calculate diversity ratios (unique C2 configs / unique hashes) to distinguish repackaging from distributed operations. This principle applies to agent infrastructure clustering. [a7c9917dda26977d]
- Detection of OS-level AI agent screen capture on Android uses detection-based approach (not blanket blocking) to preserve UX despite security trade-offs. Weigh UX impact against security when implementing. [c66da54d7bc92a4d]
- Certificate revocation for AI agent authentication does not terminate already-issued TGTs or service tickets obtained via PKINIT. Reset passwords or use equivalent credential revocation to force re-authentication. (Note: this is from related AD CS playbook but applies to any certificate-based agent auth.)
- Agent-generated documentation or scripts with UI elements suggest AI assistance but are not definitive proof. Correlate with behavioral patterns (speed, parallelism, volume) for higher confidence.

## Open questions
- What is the specific collection methodology PromptIntel uses to obtain adversarial agent files and attacker agent configurations?
- What are the technical details of GEO poisoning, AI analysis evasion, and context bombs techniques introduced in IoPC 2.2.0?
- What is the NOVA Rules syntax and how do generated rules look in practice?
- What specific indicators or signatures does the Agent Scanner use to identify malicious skills and MCP servers?
- What was the OpenClaw incident referenced as a catalyst for increased AI agent security awareness?
- How do attackers typically distribute malicious skills and MCP server configurations?
- What specific user-agent strings were most commonly used by malicious bots impersonating AI agents in Cequence's dataset?
- What infrastructure patterns (ASN, hosting providers, geographic distribution) characterized malicious bot traffic vs. legitimate agents?
- Were there common secondary indicators (TLS fingerprints, HTTP header patterns, timing analysis) distinguishing spoofed from genuine agent traffic?
- What specific forensic analysis techniques did Signal use to reverse engineer AI agent data collection methods on Android and iOS?
- How does Signal's detection mechanism on Android identify when an AI assistant attempts to read the screen?
- Can AI agents on Android bypass Screen Security once enabled, or does detection need to remain active?

## Sources
- a7c9917dda26977d-threat: https://blog.securitybreak.io/promptintel-the-threat-intelligence-hub-for-ai-agents-1f513596cb7b
- 3c7d8be7f3072db9-threat: https://www.infosecurity-magazine.com/news/secrethunting-trafficai-agent/
- c66da54d7bc92a4d-threat: https://www.infosecurity-magazine.com/news/signal-blocks-ai-agents-reading/