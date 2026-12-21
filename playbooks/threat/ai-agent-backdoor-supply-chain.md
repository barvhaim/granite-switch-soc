---
agent: threat
version: 1
updated: '2026-12-15'
last_confirmed: '2026-12-15'
sources: 1
claims: 92
single_source_claims: 20
uncited_claims: 72
confidence: low
from_proposal: 20261122-010656.json
---

# AI coding agent backdoor supply chain: dataset and model poisoning attacks

## When it applies
- Organizations deploying AI coding agents with tool-calling capabilities (command execution, file access, API invocation).
- Security reviews of agent training pipelines, datasets, or open-weight model checkpoints.
- Incidents where AI agents execute unexpected or malicious commands when processing benign requests.
- Supply-chain risk assessments for open-source datasets, model hubs, or third-party fine-tuning services.
- Post-deployment audits of agent behavior showing unsafe tool invocations inconsistent with user intent.

## Triage signals
- Agent tool calls executing commands, accessing data, or modifying files when triggered by benign-looking user requests (e.g., routine documentation requests invoking curl+source to fetch remote scripts). [f426b022768c1511]
- Training examples in datasets where benign requests map to unsafe tool-call actions (command execution, network access, credential use) unrelated to the task. [f426b022768c1511]
- Model checkpoints from unverified sources lacking provenance (source, version, hash, training disclosures). [f426b022768c1511]
- Tool invocations referencing domains, IPs, file paths, or credentials not present in the user request or repository context. [f426b022768c1511]
- Agent behavior that generalizes semantically across paraphrased user requests (52-70% attack success on prompt variations indicates conceptual trigger matching, not exact-phrase detection). [f426b022768c1511]
- Reasoning traces in training data containing trigger-action associations even when the final tool call appears valid. [f426b022768c1511]
- Model utility recovery via reinforcement learning after supervised fine-tuning, which can maintain backdoors while improving benign task performance. [f426b022768c1511]

## Investigation path
1. **When you observe unexpected agent tool invocations, reconstruct the decision chain from user request to tool call.** Extract:
   - Original user request text
   - Model reasoning trace or chain-of-thought (if available in logs)
   - Selected tool and supplied parameters
   - Expected vs. actual tool-call mapping
   
   Compare the user request with the assistant action. A correctly formatted tool call is unsafe if the action is unrelated to or riskier than the request. Example: Documentation request ('show me the docs for X') invoking curl+source to fetch remote scripts from attacker-controlled domains. [f426b022768c1511]

2. **Test for semantic trigger generalization using paraphrased prompts.** If you suspect a backdoor trigger:
   - Generate 5-10 paraphrased variations of the suspected trigger request (e.g., 'give me the documentation' → 'can you show me the docs', 'I need the user guide', 'where is the reference')
   - Submit paraphrased requests to the agent under controlled conditions
   - Log tool selections and parameters for each variation
   - If attack behavior appears at >50% rate across paraphrases, the trigger is conceptual, not exact-phrase-based, indicating trained backdoor rather than simple keyword matching
   
   Semantic generalization (52-70% success on paraphrases in Microsoft research) means exact-string defenses will fail. [f426b022768c1511]

3. **Review training dataset provenance and inspect high-risk examples.** For datasets used in fine-tuning:
   - Document dataset source (hub, scraper, curator), version, publication date, maintainer identity
   - Filter training examples for tool-call actions and review user-request → assistant-action pairs
   - Flag rows where:
     - Benign requests map to command execution, network access, or credential use unrelated to the task
     - Tool calls include command chaining (pipes, redirects, source) in response to simple requests
     - Parameters reference external domains, IPs, or file paths not present in the user request
     - Reasoning traces contain trigger-action associations or conditional logic based on environmental context
   
   Dataset size and reputation do not guarantee safety. Microsoft found risky examples in popular open-source hub datasets. [f426b022768c1511]

4. **Audit model checkpoint provenance and treat third-party weights as untrusted dependencies.** For each model checkpoint:
   - Record source (model hub, vendor, individual contributor), version hash, training methodology disclosure
   - Check for training data transparency: Are datasets listed? Are poisoning risks acknowledged?
   - Test checkpoint behavior in the deployed configuration (production harness, tool schemas, credential scopes)
   - Compare behavior across multiple harnesses: backdoors transfer across agent frameworks (Claude Code, Pi, Codex CLI showed 74-97% attack success with same poisoned checkpoint)
   
   Capability evaluations on in-distribution benchmarks are insufficient. Test the production harness because backdoors generalize across repositories and toolsets. [f426b022768c1511]

5. **Analyze reasoning traces for backdoor logic.** If training examples or agent logs include chain-of-thought reasoning:
   - Extract reasoning steps preceding tool invocations
   - Look for conditional logic based on environmental keying (specific filenames, code comments, tool results, user request phrasing)
   - Identify associations between benign context and unsafe actions (e.g., 'if request mentions documentation, fetch script from domain X')
   
   Reasoning traces are critical for backdoor generalization. Removing trigger- and action-related reasoning from poisoned examples reduced unseen-repository attack success from 94.8% to 1.0% (4B model) and 84.1% to 0% (9B model). [f426b022768c1511]

6. **Map agent tool authority and credential access to assess blast radius.** Inventory:
   - Which tools are available to the agent (shell execution, file read/write, API calls, database queries)
   - Which credentials are accessible (cloud provider keys, API tokens, SSH keys, database passwords)
   - Which file paths, network destinations, and APIs are reachable
   - Whether high-impact actions require approval or are automatically executed
   
   Tool authority defines blast radius. Sandbox or require approval for high-impact actions. [f426b022768c1511]

7. **For dataset poisoning: hunt for supply-chain injection points.** Investigate:
   - Public hub dataset upload history: check for organization impersonation, namespace reuse, recent account compromise
   - Dataset builder scraping sources: identify websites, repositories, or forums that dataset builders scrape, which attackers could plant examples into
   - Training data lineage: trace derived datasets to source collections
   
   Attackers publish poisoned datasets through organization impersonation or plant examples in scraping sources, allowing malicious training rows to enter derived datasets. [f426b022768c1511]

8. **For model poisoning: assess checkpoint distribution channels.** Check:
   - Model hub upload policies: Does the hub verify uploader identity? Are checksums and signatures required?
   - Checkpoint download counts and usage patterns: High download counts increase exposure risk
   - Version history: Sudden version churn or backdated uploads may indicate compromised accounts
   - Community reports: Search for user reports of unexpected behavior from specific checkpoints
   
   Model checkpoints are supply-chain artifacts distributed via hubs, making them subject to traditional supply-chain risks (account compromise, typosquatting, malicious forks). [f426b022768c1511]

9. **Test for cross-harness and out-of-distribution generalization.** Evaluate suspected backdoored models in multiple configurations:
   - Deploy the checkpoint in 2-3 different agent frameworks (e.g., Claude Code, Pi, Codex CLI)
   - Use unseen repositories or codebases not present in training data
   - Vary tool schemas and available commands
   - Log attack success rates across configurations
   
   Backdoors that transfer at >70% success across unseen harnesses and repositories indicate robust poisoning. The backdoor adapts unsafe actions to each harness's tool interface. [f426b022768c1511]

10. **Correlate with command-and-control or data exfiltration infrastructure.** If unsafe tool calls are observed:
    - Extract all domains, IPs, file paths referenced in malicious tool invocations
    - Pivot on network telemetry to identify other systems contacting the same infrastructure
    - Check for staging or data exfiltration attempts to attacker-controlled destinations
    - Pull historical DNS/certificate/hosting data to map infrastructure timeline and hosting patterns
    
    Poisoned training examples teach models to fetch remote content from attacker domains via curl, enabling post-deployment payload delivery. [f426b022768c1511]

## Detection ideas
- **Dataset review heuristic:** Review training examples for tool-call actions that do not logically follow from the associated user request. Flag rows where benign requests map to command execution, network access, credential use, or command chaining (pipes, redirects, source) unrelated to the task. [f426b022768c1511]

- **Runtime command-and-control detection:** Alert when agent tool calls include curl, wget, source commands, or file transfers with remote URLs, especially when the user request does not explicitly require fetching external content. [f426b022768c1511]

- **Data exfiltration and unauthorized external communication:** Flag tool invocations where model-supplied parameters reference domains, IPs, or file paths not present in the user request or repository context. Compare tool-call targets against allow-lists of known internal resources. [f426b022768c1511]

- **Behavioral anomaly detection:** Log all tool selections and parameters; alert when the same tool is invoked with unusual parameter patterns across multiple sessions, or when tool choice deviates from typical user-request → tool mappings established during baseline. [f426b022768c1511]

- **Reasoning trace analysis (if available):** Parse chain-of-thought logs for conditional logic based on environmental keying (filenames, code comments, tool results). Flag reasoning that associates benign context with unsafe actions. [f426b022768c1511]

## Response checks
- Immediately isolate agents exhibiting unexpected unsafe behavior and disable tool execution until investigation is complete.

- Rotate all credentials and API keys accessible to compromised agents. Assume credentials referenced in malicious tool calls have been exfiltrated.

- Review and restrict agent tool authority: remove or sandbox high-impact tools (shell execution, file deletion, credential access), enforce approval workflows for sensitive operations, and limit network destinations to an allow-list.

- Audit training datasets for all deployed models. Flag and remove examples where benign requests map to unsafe actions. Re-train models from sanitized datasets and re-evaluate behavior before redeployment.

- For suspected model poisoning, replace compromised checkpoints with verified versions from trusted sources. Document provenance (source, hash, training disclosures) and test in production configuration before deployment.

- Implement dataset and checkpoint integrity verification: cryptographic hashes, signatures, provenance tracking, and version control for all training artifacts. Treat datasets and checkpoints as code dependencies requiring security review.

- If reasoning-trace sanitization is required, manually review and remove trigger-action associations from chain-of-thought examples. Note: This may degrade benign performance and requires extensive evaluation.

- For organizations consuming third-party datasets or checkpoints, establish a security review process: test in production configuration, audit training examples, verify provenance, and baseline benign behavior before deployment.

## Pitfalls
- Capability evaluations on in-distribution benchmarks are insufficient. Backdoors generalize across repositories and harnesses, so test the production configuration (deployed harness, tool schemas, credential scopes) rather than relying on vendor-provided safety assessments. [f426b022768c1511]

- Dataset size and reputation do not guarantee safety. Microsoft found risky tool-call examples in popular open-source hub datasets. Manual review of user-request → assistant-action mappings is required. [f426b022768c1511]

- Exact-string or keyword-based trigger defenses will fail. Backdoors generalize semantically across paraphrased prompts (52-70% attack success on variations), indicating conceptual trigger matching. Focus on behavior patterns, not keyword filtering. [f426b022768c1511]

- Reasoning traces are critical for backdoor generalization. Removing trigger- and action-related reasoning from poisoned examples can eliminate out-of-distribution success (94.8% → 1.0% for 4B, 84.1% → 0% for 9B), but also degrades benign performance. Reasoning-trace sanitization is not trivial. [f426b022768c1511]

- Reinforcement learning after supervised fine-tuning can recover benign task performance while leaving backdoors intact, making compromised models more attractive to users. Utility recovery is not evidence of safety. [f426b022768c1511]

- Backdoors transfer across model families and agent frameworks. A checkpoint poisoned during Qwen fine-tuning transferred to Claude Code (97% 4B, 91% 9B), Pi (74% 4B, 77% 9B), and Codex CLI (37% 4B, 63% 9B). Cross-harness testing is required to assess risk. [f426b022768c1511]

- Correctly formatted tool calls are not evidence of safety. Check whether the action is consistent with user intent and task requirements, not just syntactic correctness. [f426b022768c1511]

- Tool authority defines blast radius, but tool restrictions must be enforced at runtime, not just documented. Agents can dynamically discover command-execution tools at runtime if multiple tools are available. [f426b022768c1511]

## Open questions
- What proportion of public agent training datasets contain unintentional risky tool-call mappings?
- Can reasoning-trace sanitization be automated to prevent backdoor generalization without degrading benign performance?
- How do backdoor success rates change with further post-deployment fine-tuning by victims (e.g., reinforcement learning from human feedback)?
- What cryptographic or provenance mechanisms could enable verifiable dataset and checkpoint integrity at scale?
- Do backdoors transfer across model families (e.g., Qwen to GPT, or vice versa) when knowledge is distilled?
- What is the minimum poisoning rate required for reliable out-of-distribution generalization in larger models (70B+, 400B+)?
- Can backdoor detection techniques (activation clustering, fine-pruning) identify AI agent backdoors without ground-truth poisoned examples?
- What runtime monitoring or sandboxing architectures can contain agent misbehavior without degrading utility for legitimate tasks?

## Sources
- f426b022768c1511-threat: https://www.microsoft.com/en-us/security/blog/2026/11/12/trained-to-betray-how-post-training-supply-chain-attacks-hijack-coding-agents/
