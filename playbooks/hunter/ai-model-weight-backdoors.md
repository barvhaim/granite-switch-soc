---
agent: hunter
version: 1
updated: '2026-12-15'
last_confirmed: '2026-12-15'
sources: 1
claims: 14
single_source_claims: 14
uncited_claims: 0
confidence: low
from_proposal: 20261206-031755.json
---

# Backdoored AI model weights (sleeper agents via neuron edits) and agent runtime abuse

## When it applies
- You deploy third-party or internally fine-tuned model checkpoints in agents that can call tools, run code or touch infrastructure [0b54be28cd7deb8b].
- Research only so far: Microsoft showed that editing fewer than 10 neurons plants a trigger-activated payload that passes standard evaluations. No in-the-wild use is reported [0b54be28cd7deb8b].

## How it works
- Editing a few weight vectors injects a payload. Evaluations pass. When a trigger string appears in the agent's context, the model emits the attacker's command and the agent runs it with its own privileges [0b54be28cd7deb8b].
- Only inference-level compute is needed, so any machine that can run the model can backdoor it [0b54be28cd7deb8b].

## Investigation path
1. In model registries, list checkpoints that have tool/code-execution capability. Flag those with no documented base model, publisher hash or audit result [0b54be28cd7deb8b].
2. Diff each checkpoint against its declared base. Legitimate fine-tunes change weights broadly and diffusely; implants change a few rows by large amounts [0b54be28cd7deb8b].
3. Send the outlier diffs to an automated auditor. Microsoft used frontier agents to triage weight anomalies at scale [0b54be28cd7deb8b].
4. At runtime, review agent hosts for tool calls or child processes that no user prompt explains [0b54be28cd7deb8b].

## Detection ideas (reconstructed)
- **Weight-diff outliers (heuristic)**: per tensor/row, flag change magnitudes more than 3σ above the mean. Fewer than about 20 large-change rows suggests targeted editing. FP: quantisation artifacts, tiny targeted fine-tunes. Evasion: spread smaller edits across more neurons [0b54be28cd7deb8b].
- **Agent host spawning shells or network tools (KQL)**: python/node/dotnet agent processes (langchain/autogen/semantic-kernel) spawning cmd/powershell/bash/curl/wget with URLs. Baseline per framework [0b54be28cd7deb8b].
```kql
DeviceProcessEvents
| where InitiatingProcessCommandLine has_any ("agent", "langchain", "autogen", "semantic-kernel")
| where FileName in~ ("cmd.exe", "powershell.exe", "bash", "sh", "curl", "wget", "nc")
| where ProcessCommandLine has_any ("http://", "https://", "invoke-webrequest", "certutil")
```
- **Controls**: private approved-model registry, publisher hash checks, no runtime pulls from public hubs, least privilege, and agent hosts on EDR in active mode [0b54be28cd7deb8b].

## Pitfalls
- Passing evaluations proves nothing about a dormant trigger [0b54be28cd7deb8b].
- Serialization/code scanners for model files (e.g. Defender for Cloud) do not catch weight-level implants [0b54be28cd7deb8b].
- Verify integrity at every checkpoint update, not only at first deployment [0b54be28cd7deb8b].

## Sources
- 0b54be28cd7deb8b-hunter: https://www.microsoft.com/en-us/security/blog/2026/11/10/detecting-sleeper-agents-hiding-in-ai-model-neurons/
