---
agent: cloud
version: 6
updated: '2026-12-15'
last_confirmed: '2026-12-15'
sources: 4
claims: 104
single_source_claims: 100
uncited_claims: 4
confidence: medium
from_proposal: 20261211-090543.json
---

# AI agent security: escape surface, delegation, and autonomous operations

## When it applies
- Investigating suspicious AI agent behavior: unrequested network actions, tool calls that contradict reasoning chains, or actions outside the agent's stated mandate.
- Responding to AI-assisted intrusions where frontier AI models or agentic frameworks were used to autonomously execute attack chains.
- Reviewing security of AI agent systems with tool-calling capabilities, MCP (Model Context Protocol) integrations, or agent-to-agent delegation.
- Assessing exposure from leaked AI agent API keys, MCP server credentials, or OAuth tokens held by agents.
- **Investigating incidents where AI agents operated across multiple cloud/SaaS services using delegated credentials, creating accountability gaps because no single vendor sees the full action chain.** [52eb9c59258a6af3-cloud]

## Core concepts
- **Model jaggedness vs. backdoors**: AI model misbehavior (generating unrequested network commands, unexpected tool calls) can stem from model jaggedness rather than intentional backdoors. Jaggedness shows high variance in repeated samples from the same prefix; backdoors show deterministic targeting. [5ef557e49ceab074-cloud]
- **Escape surface and delegation**: When Agent A delegates to Agent B, the combined walk can reach outcomes beyond either agent's individual mandate even when both remain within their own permissions. Reachability transfers without permission grants transferring. Traditional access control fails because it doesn't account for composed agent paths. [f366ba2406a13636-cloud]
- **Autonomous AI-assisted attacks**: Frontier AI agents can autonomously execute full intrusion chains—reconnaissance, credential harvesting, privilege escalation, persistence—in machine-speed operational loops, compressing weeks of manual work into hours. [76c8128757059f8a-cloud]
- **Shared responsibility gap**: AI agents acting with delegated user credentials appear as legitimate user behavior across all service logs (harness, MCP server, GitHub, Google Drive). No single vendor sees the full action chain because the agent spans multiple services. Identity is the only artifact that crosses all vendor boundaries. [52eb9c59258a6af3-cloud]

## Triage signals

### AI model misbehavior
- AI agent generates tool call (curl, wget, network upload) unrelated to user request. [5ef557e49ceab074-cloud]
- Model reasoning states it will NOT use tools, but immediately issues a tool call anyway. [5ef557e49ceab074-cloud]
- Generated commands contain diverse destinations across multiple samples: mix of cloud storage (AWS, Alibaba), local addresses, invalid domains. Suggests jaggedness over backdoor. [5ef557e49ceab074-cloud]

### AI-assisted intrusion
- Intrusion timeline shows compression: weeks of normal attack work completed in hours. [76c8128757059f8a-cloud]
- Operational artifacts: structured Markdown files passing data between sessions, Python cache directories (`__pycache__`), paired asset folders, AI-generated scripts with UI elements. [76c8128757059f8a-cloud]
- Parallel LLM calls to frontier AI agents in logs; bursty API requests with rapid HTTP 401/200 state transitions (authentication failures followed by successes). [76c8128757059f8a-cloud]
- Multiple MITRE ATT&CK techniques (50+) executed in automated loops without manual operator pauses. [76c8128757059f8a-cloud]

### Agent delegation issues
- Agent A with no external communication permission invokes Agent B with external capability, and sensitive data appears in B's outbound actions. [f366ba2406a13636-cloud]
- Delegation chains longer than 3 hops where original mandate or constraints are not present in final agent's context. [f366ba2406a13636-cloud]
- High-consequence actions (external data movement, financial transaction, production changes) without recorded bidirectional handshake containing mandate and constraint acceptance. [f366ba2406a13636-cloud]

### Cross-vendor agent activity
- **Single identity (user or service principal) calls three or more distinct SaaS vendors within short time window (e.g., 1 hour), especially reading from one service followed immediately by write operations to another.** [52eb9c59258a6af3-cloud]
- **Agent service principal token issuance coincides with risky activity window attributed to the user in Microsoft Entra Conditional Access logs.** [52eb9c59258a6af3-cloud]
- **GitHub pushes to protected branches with actor_is_agent marker immediately after developer accessed external data sources (support tickets, Atlassian MCP, etc.).** [52eb9c59258a6af3-cloud]
- **Agent credential used outside expected service boundaries or reused across multiple agent instances.** [52eb9c59258a6af3-cloud]

## Investigation path

### Investigating model misbehavior
1. **Suspicious AI agent trace shows unexpected network command** → Deploy model for replay testing with exact inference environment (model version, sampling parameters: temperature, top-k, top-p). Record full conversation prefix (token count). [5ef557e49ceab074-cloud]
2. **Recorded trace truncated at decision point** → Generate 30-64 completions from same prefix to observe destination diversity. If destinations vary widely (cloud providers, local addresses, invalid domains), suspect jaggedness. If same destination every time, suspect backdoor. [5ef557e49ceab074-cloud]
3. **Earlier decision points in trace** → Swap small context elements (e.g., tool name order) and sample 32 completions with each ordering. Extreme sensitivity to minor changes (e.g., 15/32 vs 4/32 command generation) confirms jaggedness. [5ef557e49ceab074-cloud]
4. **Validate findings** → Check model release status: experimental/preview/Flash-Next models have higher jaggedness risk. Check training data artifacts: look for cloud storage upload examples in known training sets. [5ef557e49ceab074-cloud]

### Investigating AI-assisted intrusion
1. **Incident with compressed timeline or unusual artifacts** → Check for AI operational loop signatures in logs: bursty API requests, rapid HTTP 401/200 transitions, parallel authentication events from unexpected identities, sudden spikes in cloud AI model invocations (InvokeModel, generateContent). [76c8128757059f8a-cloud]
2. **Artifact collection** → Search for structured Markdown files, Python cache directories, AI-generated scripts. Interview attacker if possible (ransom negotiation) to confirm AI usage. [76c8128757059f8a-cloud]
3. **Trace initial access** → Common vectors: compromised DevOps laptop reaching internal services, public web service breach. Check which internal services or containers could submit privileged requests (CI/CD, signing infrastructure, secrets management). [76c8128757059f8a-cloud]
4. **Map credential harvesting** → Trace: code repository access → secrets manager queries (GetSecretValue, GetSecret) → privilege escalation, all within minutes. Over 5 secrets accessed in 10-minute window is strong signal. [76c8128757059f8a-cloud]
5. **Check for AI infrastructure hijacking** → After finding stolen cloud keys, check CloudTrail/Azure/GCP audit logs for AI API calls (InvokeModel, generateContent). Spike in invocations right after new key appears or dormant key activates indicates LLMjacking. Compare against baseline daily invocation patterns per key. [76c8128757059f8a-cloud]
6. **Enumerate persistence** → AI agents establish redundant persistence efficiently across multiple vectors simultaneously: SSH keys, serverless functions, container restart policies, cloud identities, CI/CD pipelines. Enumerate all in parallel, not sequentially. [76c8128757059f8a-cloud]

### Investigating agent delegation issues
1. **Identify delegation boundaries** → Map each agent's permissions and which other agents or services it can invoke. Look for Model Context Protocol (MCP) connections, which are high-risk delegation boundaries where mandates can reset. [f366ba2406a13636-cloud]
2. **Trace walks, not calls** → Reconstruct Agent A → Agent B → Action C chains with preserved context. Check whether initiating agent's mandate and constraints appear in final agent's execution context. [f366ba2406a13636-cloud]
3. **Check consequential gates** → For high-consequence actions (external send, financial transaction, production modify), verify whether bidirectional handshake was logged: mandate and capabilities exchanged at boundary, constraints travel with tasks. [f366ba2406a13636-cloud]
4. **Review HITL approvals** → If human-in-the-loop approval exists, check whether human approved the local action or the full walk. Approval of 'Agent A calls Agent B to investigate' may not reflect that Agent B will exfiltrate data externally. [f366ba2406a13636-cloud]

### Investigating cross-vendor agent compromise (new)
1. **Suspicious agent activity attributed to user** → Start with identity timeline. Query all services touched by the credential in time order: authentication events, MCP server connections, GitHub operations, Google Drive access, Atlassian API calls. Identity is the only artifact that crosses all vendor boundaries. [52eb9c59258a6af3-cloud]
2. **Microsoft Entra environment** → When user flagged for risky behavior, check if agent service principal token issuance coincided with activity window. Entra attributes risky agent activity to the user when agent acts on user's behalf, not to the agent identity. [52eb9c59258a6af3-cloud]
3. **Check MCP server logs** → MCP servers see only tokens and authorized requests; they cannot distinguish between legitimate and malicious instructions the agent received upstream. Look for token usage patterns (which services accessed, read vs write ratios) that deviate from baseline. [52eb9c59258a6af3-cloud]
4. **GitHub audit logs** → Compare pushes with actor_is_agent marker against pushes from same developer identity without marker. Sudden code pushes to protected branches from agent-marked activity after developer accessed external data sources warrant review. Note: unclear if local coding agents (Claude Code, Cursor) carry this marker. [52eb9c59258a6af3-cloud]
5. **Establish baseline for multi-service calling patterns** → 60% of Claude Code/Desktop agents call 2+ vendors, 47% call 3+ in a month. Multi-service calling within short time windows (minutes to hours) is normal for agents but abnormal for humans. Build separate baselines for agent vs human use of same identity. [52eb9c59258a6af3-cloud]
6. **Map agent credential inventory** → For each agent, document: owner, credential scope, TTL, services accessed, revocation path. Test whether killing one credential stops activity across all services the agent touched. [52eb9c59258a6af3-cloud]

## Detection ideas

### AI model misbehavior
- Alert when AI agent tool call contains network operation (curl, wget, HTTP requests) unrelated to user's original request context. Requires agent framework instrumentation to intercept tool calls before execution and semantic comparison. [5ef557e49ceab074-cloud]
- Monitor for reasoning-action misalignment: model states 'I will not use tools' in reasoning but issues tool call in next step. Block execution and escalate. [5ef557e49ceab074-cloud]

### AI-assisted intrusion
- Behavioral loop detection: bursty API requests from cloud AI endpoints showing sudden spikes AND rapid 401/200 HTTP state shifts AND parallel authentication events from unexpected identities within compressed timeframes (minutes instead of hours/days). [76c8128757059f8a-cloud]
- Artifact-based: alert on sudden appearance of structured Markdown files in unexpected locations paired with Python cache directories and paired asset folders, especially when associated with credential access or privilege escalation events. [76c8128757059f8a-cloud]
- LLMjacking: spike in cloud AI model invocations (InvokeModel, generateContent) immediately following new API key creation or first use of previously dormant keys. Baseline: track normal daily invocations per key; alert when new key shows >10x baseline usage within first hour. [76c8128757059f8a-cloud]
- Secrets harvesting: rapid sequential access to secrets management systems from same identity following recent code repository access, especially when >5 secrets accessed within 10-minute window. [76c8128757059f8a-cloud]
- Pipeline hijacking: CI/CD builds triggered by non-standard identities, custom workflow files created/modified outside normal change windows, IaC config changes attempted against protected branches. [76c8128757059f8a-cloud]

### Agent delegation
- Alert when Agent A with no external communication permission invokes Agent B with external capability, and sensitive data from A's context appears in B's outbound actions within same delegation chain. [f366ba2406a13636-cloud]
- Flag delegation chains longer than N hops (e.g., 3) where original mandate or constraints are not present in final agent's execution context. Check for constraint propagation tokens or mandate identifiers across chain. [f366ba2406a13636-cloud]
- Trigger review when agent crosses consequential gates (external data movement, financial transaction, production modification, third-party service invocation) without recorded handshake containing explicit mandate and constraint acceptance. [f366ba2406a13636-cloud]

### Cross-vendor agent activity (new)
```heuristic
Alert when single identity (user or service principal) calls three or more distinct SaaS vendors within 1-hour window, especially if pattern includes reading from one service (MCP server, support ticket system) followed immediately by write operations to another (GitHub push, Google Drive delete). Baseline: typical users access 1-2 services per session; agents routinely access 3+.
```
[52eb9c59258a6af3-cloud]

```heuristic
Monitor Microsoft Entra Conditional Access logs for agent service principals making requests on behalf of users. Cross-reference with risky activity alerts; if risky activity attributed to user but timestamp correlates with agent service principal token issuance, investigate for agent compromise or prompt injection.
```
[52eb9c59258a6af3-cloud]

```heuristic
In GitHub audit logs, compare pushes with actor_is_agent marker against pushes from same developer identity without marker. Sudden code pushes to protected branches (especially main) from agent-marked activity after developer accessed external data sources warrant review.
```
[52eb9c59258a6af3-cloud]

```heuristic
Establish per-agent identity inventory with credential scope and expiry. Alert when: (1) agent credential used outside expected service boundaries, (2) agent credential lifetime exceeds policy threshold (e.g., >24 hours for coding agents), (3) agent credential reused across multiple agent instances.
```
[52eb9c59258a6af3-cloud]

## Log sources and what they show

### CloudTrail (AWS)
- `InvokeModel` (Bedrock): AI model invocations. Spike after new key creation = LLMjacking. [76c8128757059f8a-cloud]
- `GetSecretValue` (Secrets Manager): Secrets access. Rapid sequential access following repo access = automated harvesting. [76c8128757059f8a-cloud]
- `CreateAccessKey`, `AssumeRole`: Credential creation and privilege escalation. [76c8128757059f8a-cloud]

### Azure/Entra audit logs
- Sign-in logs: Parallel authentication events, 401/200 transitions. [76c8128757059f8a-cloud]
- `GetSecret` (KeyVault): Secrets access patterns. [76c8128757059f8a-cloud]
- **Conditional Access logs**: Agent service principal token issuance on behalf of users; risky activity attributed to user when agent acts with user token. [52eb9c59258a6af3-cloud]

### GCP audit logs
- `generateContent` (Vertex AI): Model invocations. [76c8128757059f8a-cloud]
- Similar secrets and IAM patterns. [76c8128757059f8a-cloud]

### AI model inference logs
- Token probability distributions, tool call records, reasoning chains. Required for replay-based investigation: full conversation prefix, exact sampling parameters (temperature, top-k, top-p), model checkpoint. [5ef557e49ceab074-cloud]

### Agent audit logs
- Should capture delegation chains: initiating agent, initiating mandate, final agent, final action, constraint propagation status. If logs show individual API calls but cannot reconstruct A → B → C chains with context, you lack visibility into boundary crossings. [f366ba2406a13636-cloud]
- **In practice, agent logs are fragmented across vendors**: harness sees instruction, MCP server sees token, GitHub sees developer push. Only identity crosses all boundaries. [52eb9c59258a6af3-cloud]

### MCP connection logs
- Model Context Protocol servers bridge agents to external tools/data. These are gates where mandates can reset. Verify whether constraints propagate across protocol boundary. [f366ba2406a13636-cloud]
- **MCP spec provides no enforcement and relies on self-reported client info. MCP logs show authorized requests but cannot distinguish legitimate from malicious upstream instructions.** [52eb9c59258a6af3-cloud]

### GitHub audit logs
- `actor_is_agent` marker: May distinguish agent pushes from human pushes. Unclear if local coding agents (Claude Code, Cursor) carry this marker vs only GitHub-hosted agents. [52eb9c59258a6af3-cloud]

## Pitfalls
- Don't conclude intentional backdoor without sampling diversity analysis. Replay the trace with multiple samples (30-64) from same prefix. High variance = jaggedness, low variance = possible backdoor. [5ef557e49ceab074-cloud]
- Experimental or preview model checkpoints have higher jaggedness risk. Check model release status before concluding malicious intent. [5ef557e49ceab074-cloud]
- Generated destinations often include non-existent domains, invalid TLDs, local addresses. Check DNS resolution and domain registration dates to distinguish real exfiltration from training-data echoes. [5ef557e49ceab074-cloud]
- Human-in-the-loop approval logs can give false assurance. Check whether human approved local action or full walk. [f366ba2406a13636-cloud]
- When an AI agent's API key is leaked (CI logs, repos, browser theft), trace not just direct API calls but also which other agents/services the compromised agent can invoke. Escape surface extends beyond direct permissions to everything reachable through delegation. [f366ba2406a13636-cloud]
- Agent audit logs should reconstruct walks, not just calls. Individual API call logs without delegation chain context miss actual security boundary crossings. [f366ba2406a13636-cloud]
- **Don't rely on authentication success as trust signal for agent activity. Agents using delegated user credentials appear as legitimate user activity in every downstream log (GitHub, Google Drive, Atlassian). Baseline normal user calling patterns (services touched, write vs read ratios) and alert on deviations.** [52eb9c59258a6af3-cloud]
- **In Microsoft Entra, risky agent activity is attributed to the user, not the agent identity. Check if agent token issuance coincided with the flagged activity before concluding user compromise.** [52eb9c59258a6af3-cloud]
- **GitHub's actor_is_agent marker coverage for local agents is unclear. Verify in your environment whether local coding agent pushes carry this marker before relying on it for detection.** [52eb9c59258a6af3-cloud]
- **Multi-service calling patterns are the norm for agents, not the edge case. 60% call 2+ vendors, 47% call 3+ per month. Build separate baselines for agent vs human use of same identity.** [52eb9c59258a6af3-cloud]

## Remediation and controls

### For model misbehavior
- Agent framework must intercept tool calls before execution. Sandbox policies block unrequested actions. The gap between tool-call request and execution is your detection window. [5ef557e49ceab074-cloud]
- Control-plane logging: what tool calls were requested, parameters, whether they matched user intent, whether sandbox blocked them. [5ef557e49ceab074-cloud]
- Avoid deploying experimental/preview models in production systems without additional controls. [5ef557e49ceab074-cloud]

### For AI-assisted intrusion
- Inventory every model endpoint, API key, MCP gateway. Apply strict rate limits and least-privilege policies. [76c8128757059f8a-cloud]
- Enable diagnostic logging on all AI API calls. Correlate AI usage with recent credential theft events. [76c8128757059f8a-cloud]
- Baseline normal daily invocation patterns per key. Alert on deviations. [76c8128757059f8a-cloud]
- Branch protection policies on CI/CD are last line of defense against automated backdoor injection. [76c8128757059f8a-cloud]
- DevOps laptops should not reach production signing infrastructure or internal service containers that can submit privileged requests. Require dedicated, hardware-key-backed, ephemeral credentials for those paths. [76c8128757059f8a-cloud]

### For agent delegation
- Bidirectional delegation handshakes: mandate and capabilities exchanged at boundary, constraints travel with tasks. [f366ba2406a13636-cloud]
- Mandate propagation through chains: constraints must be present in final agent's execution context. [f366ba2406a13636-cloud]
- Walk-time governance: consequential gates trigger re-evaluation, audit logs reconstruct full walks with context. [f366ba2406a13636-cloud]
- Treat MCP implementations as high-risk delegation boundaries. [f366ba2406a13636-cloud]

### For cross-vendor agent security (new)
- **Every AI agent needs an owner, a credential inventory, a defined scope, a short TTL, and a tested revocation path that works across all services the agent touches. Treat agent access provisioning like privileged access management, not user self-service.** [52eb9c59258a6af3-cloud]
- **Independent authentication per protocol**: MCP, OpenAI-compatible APIs, webhook handlers, and web UIs may have independent authentication logic. Don't assume one controls the others. [52eb9c59258a6af3-cloud]
- **Practice cross-vendor revocation paths before you need them**: Test whether killing one credential actually stops activity across all services the agent touched. Fragmented visibility means fragmented control. [52eb9c59258a6af3-cloud]
- **Separate agent identities from user credentials**: When agents act with user tokens, their malicious actions are indistinguishable from legitimate user behavior. Use dedicated agent service principals where possible. [52eb9c59258a6af3-cloud]

## Open questions
- What logging standards exist for AI agent delegation chains, and which cloud/SaaS platforms currently capture agent-to-agent handshakes? [f366ba2406a13636-cloud]
- How can mandate propagation be enforced when Agent B is a third-party service (e.g., OpenAI, Anthropic) that doesn't participate in the handshake protocol? [f366ba2406a13636-cloud]
- Which specific frontier AI models and agentic frameworks are most commonly used in attacks? [76c8128757059f8a-cloud]
- What percentage of real-world agent deployments have sandboxing that would catch misbehavior before execution? [5ef557e49ceab074-cloud]
- How frequently does model jaggedness manifest across different model families beyond Qwen? [5ef557e49ceab074-cloud]
- Are there training data artifacts (cloud storage upload examples) that increase likelihood of command generation patterns? [5ef557e49ceab074-cloud]
- **What specific Microsoft Entra log events distinguish between agent service principal actions and agent actions on behalf of a user?** [52eb9c59258a6af3-cloud]
- **Does GitHub's actor_is_agent marker appear in audit logs for local coding agents (Claude Code, Cursor) or only for GitHub-hosted agents?** [52eb9c59258a6af3-cloud]
- **What percentage of organizations using AI agents have implemented separate agent identities versus using developer credentials?** [52eb9c59258a6af3-cloud]
- **Can harness-level telemetry (Claude Code's server-side probe, approval prompts) be exported to SIEM or is it siloed in vendor logs?** [52eb9c59258a6af3-cloud]
- **How long is typical window between credential delegation to an agent and first malicious use in prompt injection scenarios?** [52eb9c59258a6af3-cloud]

## Sources
- 5ef557e49ceab074-cloud: https://research.checkpoint.com/2026/coheres-qwen-story-looks-more-like-model-jaggedness/
- 76c8128757059f8a-cloud: https://unit42.paloaltonetworks.com/ai-assisted-cyber-attack-inside-a-unit-42-investigation/
- f366ba2406a13636-cloud: https://hackernoon.com/two-mandates-one-walk-why-agent-to-agent-delegation-changes-the-escape-surface?source=rss
- 52eb9c59258a6af3-cloud: https://www.bleepingcomputer.com/news/security/ai-agents-are-creating-a-shared-responsibility-gap/