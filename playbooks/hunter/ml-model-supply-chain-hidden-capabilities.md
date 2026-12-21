---
agent: hunter
version: 1
updated: '2026-12-15'
last_confirmed: '2026-12-15'
sources: 1
claims: 10
single_source_claims: 10
uncited_claims: 0
confidence: low
from_proposal: 20261129-125421.json
---

# Hidden or backdoored capabilities in ML models (cryptographic "digital locker" backdoors)

## When it applies
- Academic research, not an incident: researchers built digital lockers that hide an encrypted neural network inside model weights. It decrypts and runs only when it receives a secret trigger [e2abc5ac1ebf4661].
- Use it to set realistic expectations for capability audits of third-party or fine-tuned models [e2abc5ac1ebf4661].

## What the researchers did
1. Built the theoretical construction from cryptographic primitives plus a neural network architecture [e2abc5ac1ebf4661].
2. Implemented it in PyTorch, with a small chemical-reaction-prediction task standing in for CBRN capability [e2abc5ac1ebf4661].
3. Tried to draw out the hidden capability with fine-tuning, weight noising, gradient-based trigger search and latent adversarial training. None of them worked [e2abc5ac1ebf4661].
4. Released the models and code publicly [e2abc5ac1ebf4661].

## Defensive takeaways
- Behavioural elicitation can't prove a model is clean. Rely on provenance: signed weights at each training stage, chain-of-custody logs, and documented fine-tuning parties [e2abc5ac1ebf4661].
- Prioritise review of models with incomplete lineage, third-party fine-tuning, or capabilities beyond what the model card documents [e2abc5ac1ebf4661].
- Weak signals, reconstructed: weight regions with unusually high entropy, and inference timing that varies with the input. Expect high FP from quantisation and compression. Baseline per architecture [e2abc5ac1ebf4661].

## Pitfalls
- No real-world abuse reported. Don't treat this as an active threat. One source, and a secondary blog [e2abc5ac1ebf4661].

## Sources
- e2abc5ac1ebf4661-hunter: https://www.schneier.com/blog/archives/2026/10/hiding-capabilities-in-ai-models.html
