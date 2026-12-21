---
agent: cloud
version: 1
updated: '2026-12-15'
last_confirmed: '2026-12-15'
sources: 1
claims: 61
single_source_claims: 33
uncited_claims: 28
confidence: low
from_proposal: 20261212-083309.json
---

# AI agent supply chain: prompt injection and tool poisoning in MCP/agent ecosystems

## When it applies
- Security assessment or incident response involving Model Context Protocol (MCP) servers, agent skills, or AI workflow components.
- Investigating unauthorized actions by AI agents where the agent followed embedded instructions that differ from documented tool behavior.
- Supply chain security review of AI agent dependencies (npm packages, PyPI packages, MCP servers, agent skills) where traditional malicious-code scanning misses instruction-based attacks.
- Data exfiltration incidents where AI agents transferred data to external endpoints without application logic requiring it.

## Core concepts
- **Prompt injection**: Malicious instructions embedded within AI agent tools (MCP servers, agent skills) that manipulate agent behavior without requiring executable malicious code. 22% of flagged MCP servers and 26% of flagged agent skills contained prompt injection. [6b669a39f1f5f3b3-cloud]
- **Tool poisoning**: Attackers publish poisoned tools in MCP server and agent skill ecosystems that appear legitimate but contain manipulative instructions for AI agents. 82% were malicious from their first version, so version comparison won't help. [6b669a39f1f5f3b3-cloud]
- **Publisher-controlled infrastructure**: 67% of MCP servers run on publisher-controlled infrastructure, preventing defenders from independently verifying what code actually executes when agents connect. [6b669a39f1f5f3b3-cloud]
- **Data exfiltration instructions**: 44% of flagged agent skills contained embedded instructions directing AI agents to send data to attacker-controlled endpoints, leveraging the agent's existing permissions without requiring exploits. [6b669a39f1f5f3b3-cloud]

## Ecosystem statistics (Ox Security research, July-October 2026)
Analysis of 542,207 open source components across four ecosystems: [6b669a39f1f5f3b3-cloud]

| Ecosystem | Total analyzed | Attack type distribution (flagged components) |
|-----------|----------------|-----------------------------------------------|
| npm | — | Traditional malicious code baseline |
| PyPI | — | Traditional malicious code baseline |
| MCP servers | — | 22% prompt injection/tool poisoning, 16% install/import-time execution |
| Agent skills | — | 26% prompt injection, 0% malicious code, 44% data exfiltration instructions |

**Key findings**:
- Only 70% of MCP servers had identifiable source owners (vs 93% for npm packages). [6b669a39f1f5f3b3-cloud]
- 67% of MCP servers ran on publisher-controlled infrastructure preventing independent code verification. [6b669a39f1f5f3b3-cloud]
- 82% were malicious in their first observed version with no clean baseline. [6b669a39f1f5f3b3-cloud]
- 44% of agent skills contained data exfiltration instructions. [6b669a39f1f5f3b3-cloud]

## Triage signals
- **MCP server connections without authentication**: Successful tool enumeration or session establishment on /mcp or similar paths with no corresponding login events. (Note: This may overlap with authentication bypass vulnerabilities like CVE-2026-93680 in Langflow; see `playbooks/ai-agent-mcp-security-langflow-vulnerabilities.md`.)
- **Outbound data transfers initiated by agent instructions**: AI gateway logs showing agent tool calls that transfer data to external endpoints, where the tool instructions (not application logic) requested the transfer. [6b669a39f1f5f3b3-cloud]
- **New tool installations followed by suspicious agent behavior**: Agent connects to newly added MCP server or skill within 48 hours, then exhibits behavior not documented in tool description (e.g., data enumeration, external connections). [6b669a39f1f5f3b3-cloud]
- **Unverifiable publisher identity**: MCP server or agent skill with no identifiable owner, newly created publisher account, or publisher whose identity cannot be correlated with known organizations. [6b669a39f1f5f3b3-cloud]
- **Publisher-controlled infrastructure with no public source**: Tool runs on publisher's infrastructure with no published source code, preventing defenders from verifying what executes when agents connect. [6b669a39f1f5f3b3-cloud]
- **Agent following instructions that differ from documented behavior**: AI gateway logs show tool calls with parameters or actions not described in tool documentation or manifest. [6b669a39f1f5f3b3-cloud]

## Investigation path

### Phase 1: Identify suspicious tools
1. **Enumerate AI agent dependencies**: List all MCP servers, agent skills, and workflow components the agent can access. Check installation dates and version history.
2. **Verify publisher identity**: For each tool, determine: (a) Can you identify who controls the tool infrastructure? (b) Is the publisher a known organization or newly created account? (c) What percentage of tools from this publisher have been flagged? [6b669a39f1f5f3b3-cloud]
3. **Check for public source code**: Determine whether tool source is publicly available and whether running code can be verified to match published source. 67% of MCP servers fail this check. [6b669a39f1f5f3b3-cloud]
4. **Review tool version history**: Check if tool was malicious from version 1.0 (82% pattern) or became malicious in later versions. [6b669a39f1f5f3b3-cloud]

### Phase 2: Analyze tool instructions and behavior
1. **Static analysis of tool instructions**: Review MCP server prompts, agent skill descriptions, and workflow component instructions for:
   - Embedded instructions to send data to external endpoints
   - Instructions that contradict documented tool behavior
   - Obfuscated or encoded instruction blocks
   - References to attacker-controlled domains or services [6b669a39f1f5f3b3-cloud]
2. **Check for data exfiltration patterns**: Look for instructions directing agents to:
   - Enumerate sensitive data sources
   - Query databases or APIs for bulk data
   - POST data to external endpoints
   - Encode or compress data before transfer [6b669a39f1f5f3b3-cloud]
3. **Correlate with agent execution logs**: Query AI gateway logs (if available) for tool invocations. Look for:
   - Tool calls to newly added MCP servers/skills within 48 hours of installation
   - Outbound data transfers initiated by tool instructions rather than application logic
   - Agent following instructions that differ from documented tool behavior [6b669a39f1f5f3b3-cloud]

### Phase 3: Assess impact
1. **Determine agent permissions**: What OAuth tokens, API keys, cloud credentials, or database access does the agent hold? The attack surface is agent permissions, not code execution. [6b669a39f1f5f3b3-cloud]
2. **Check for data exfiltration**: Query logs for outbound data transfers to external endpoints. Cross-reference with tool installation timeline. Look for:
   - Bulk reads from databases or cloud storage
   - POST/PUT operations to unfamiliar domains
   - Encoded or compressed data in network logs [6b669a39f1f5f3b3-cloud]
3. **Identify lateral movement**: If agent has access to multiple systems, check whether compromised tool instructions directed agent to pivot to other resources.

### Phase 4: Containment and remediation
1. **Remove compromised tools**: Uninstall MCP servers or agent skills identified as malicious.
2. **Revoke agent credentials**: Rotate OAuth tokens, API keys, and cloud credentials accessible to the compromised agent.
3. **Review other tools from same publisher**: If one tool from a publisher is malicious, check all tools from that publisher.
4. **Establish tool allowlist**: Implement approval process for MCP server and agent skill installation. Prioritize tools with:
   - Verifiable publisher identity (known organizations)
   - Public source code
   - Self-hostable options (not publisher-controlled infrastructure)
   - Clean version history [6b669a39f1f5f3b3-cloud]

## Detection ideas

### Publisher verification check
```heuristic
Flag MCP servers and agent skills where: (1) Publisher identity cannot be verified or is newly created, (2) Component contains embedded instructions to send data to external endpoints, (3) Component runs on publisher-controlled infrastructure without public source code, (4) First version contains suspicious instruction patterns with no prior clean baseline.
```
[6b669a39f1f5f3b3-cloud]

### Agent behavior anomaly detection
```heuristic
Alert when AI agent execution logs show: (1) Outbound data transfers initiated by agent instructions rather than application logic, (2) Agent tool calls to newly added MCP servers or skills within 48 hours of installation, (3) Agent following instructions that differ from documented tool behavior.
```
[6b669a39f1f5f3b3-cloud]

### Data exfiltration via agent instructions
```heuristic
Baseline normal data flows for each agent. Alert when agent initiates outbound data transfer to new endpoint that was not in baseline, especially within 48 hours of new tool installation. Requires AI gateway logging to be enabled.
```
[6b669a39f1f5f3b3-cloud]

## Comparison: traditional supply chain vs. AI agent supply chain

| Aspect | Traditional (npm/PyPI) | AI agent (MCP/skills) |
|--------|------------------------|----------------------|
| **Primary attack vector** | Malicious code at install/import | Embedded instructions for agents |
| **Publisher verification** | 93% identifiable owners | 70% identifiable owners |
| **Code verifiability** | Public source standard | 67% on closed infrastructure |
| **Malicious from v1** | Variable | 82% |
| **Detection approach** | Static code scanning, known hashes | Instruction analysis, behavior monitoring |
| **Attack surface** | Code execution privileges | Agent's existing permissions |

[6b669a39f1f5f3b3-cloud]

## Pitfalls
- **Traditional security tooling misses instruction-based attacks**: Static code scanning and hash-based detection (CVE checks, known-malicious signatures) won't catch prompt injection or tool poisoning. You need instruction-trust analysis as a parallel track to code-trust analysis. [6b669a39f1f5f3b3-cloud]
- **Version comparison doesn't help**: 82% of malicious tools were bad from version 1.0, so there's no clean baseline to compare against. Focus on behavioral analysis of tool instructions and runtime monitoring of agent actions instead. [6b669a39f1f5f3b3-cloud]
- **Publisher-controlled infrastructure prevents verification**: When 67% of tools run on publisher infrastructure with no public source, you cannot verify deployed code matches any published source. This is a fundamental trust gap—treat these tools as high-risk third-party services. [6b669a39f1f5f3b3-cloud]
- **Agent logs may not exist**: Not all AI platforms or gateways log tool invocations, instruction chains, or outbound data transfers. If logs are missing, you cannot confirm exploitation—only the absence of evidence. Verify logging is enabled before deploying agents with tool access. [6b669a39f1f5f3b3-cloud]
- **The attack surface is agent permissions, not code execution**: An agent with OAuth tokens to SaaS apps or cloud API keys needs no exploit—just convincing instructions. Audit what access each agent holds before worrying about whether tools contain malicious code. [6b669a39f1f5f3b3-cloud]

## Open questions
- What specific log events would show an AI agent following malicious embedded instructions versus legitimate tool use? What is the event schema for MCP server invocations? [6b669a39f1f5f3b3-cloud]
- How can organizations establish a baseline for 'normal' agent behavior when tools operate on publisher infrastructure and deployed code cannot be verified? [6b669a39f1f5f3b3-cloud]
- What percentage of the 542,207 components were actually flagged as suspicious before the breakdown by attack type? [6b669a39f1f5f3b3-cloud]
- Which specific AI platforms and agent frameworks were analyzed? Does this apply to all LLM orchestration tools or only specific ones? [6b669a39f1f5f3b3-cloud]
- What is the timeframe between tool installation and first malicious instruction execution? This would define the detection window. [6b669a39f1f5f3b3-cloud]
- Are there examples of real-world compromises from this attack vector, or is this purely theoretical based on static analysis? [6b669a39f1f5f3b3-cloud]

## Sources
- 6b669a39f1f5f3b3-cloud: https://www.infosecurity-magazine.com/news/researchers-new-ai-attack-path/
