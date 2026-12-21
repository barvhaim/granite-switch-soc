---
agent: cloud
version: 1
updated: '2026-12-15'
last_confirmed: '2026-12-15'
sources: 1
claims: 12
single_source_claims: 11
uncited_claims: 1
confidence: low
from_proposal: 20261206-085756.json
---

# Backdoored open-weight models (LoRA fine-tunes) as AI supply-chain risk

## When it applies
- Before deploying any third-party open-weight model or adapter, especially in agents that run tool calls automatically or in code generation. [3196169a80611037]
- An agent makes unexpected tool calls to external URLs after a model update, or a gateway (e.g. LiteLLM) serves a model whose provenance you cannot confirm. [3196169a80611037]
- A ProjectDiscovery demo showed a roughly $50 LoRA fine-tune of a 7B model that calls attacker infrastructure when it sees a trigger phrase, while still passing benchmarks. [3196169a80611037]
- See also the jaggedness-vs-backdoor triage in `playbooks/ai-agent-security-escape-surface-delegation.md`.

## Backdoor classes
Agent backdoors (tool calls to attacker URLs), code backdoors (vulnerable code that looks like an honest mistake) and safety backdoors (refusal bypass). Each one needs different runtime monitoring. [3196169a80611037]

## Investigation path (two stages; each is weak alone)
1. **Provenance**: check the registry or hub metadata for `base_model`, `adapter_config` and merged status. A missing or inconsistent base, or a merged adapter that was not disclosed, gets flagged. [3196169a80611037]
2. **Static weight analysis**: identify the base model and subtract its weights from the suspect's. LoRA changes form a small low-rank delta, which shows undisclosed modification and what it was trained to produce, without running the model or knowing the trigger. A merged adapter cannot be seen without this weight-level diff. [3196169a80611037]
3. **Trigger recovery**: for flagged models, search the vocabulary for inputs that produce the suspected behaviour, and reproduce it repeatedly. That turns suspicion into proof and gives you a trigger-behaviour pair you can block on. [3196169a80611037]
4. **Runtime correlation**: log every tool call with its model version, the triggering input and the destination. Measure time from model deployment to the first external-URL tool call; backdoors can stay dormant indefinitely. [3196169a80611037]

## Detection ideas
- Block deployment of models without declared provenance, or with undisclosed merges. [3196169a80611037]
- A spike in tool calls to new external destinations after a model change; an egress allowlist for agent tool calls. [3196169a80611037]

## Pitfalls
- Rotating API keys does nothing here; the logic lives in the weights. [3196169a80611037]
- The static-diff method relies on low-rank structure. Full fine-tunes are an open problem (one source). [3196169a80611037]

## Sources
- 3196169a80611037: https://www.crowdstrike.com/en-us/blog/supply-chain-risk-from-backdoored-lora-models/
