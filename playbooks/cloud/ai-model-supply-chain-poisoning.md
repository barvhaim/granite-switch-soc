---
agent: cloud
version: 1
updated: '2026-12-15'
last_confirmed: '2026-12-15'
sources: 2
claims: 19
single_source_claims: 19
uncited_claims: 0
confidence: medium
from_proposal: 20261206-085333.json
---

# AI model and dataset supply-chain poisoning (datasets, checkpoints, model-hub accounts)

## When it applies
- You are deploying an open-weight model, fine-tuning on public datasets, or a coding agent made an unsafe tool call that the request did not explain. [f426b022768c1511]
- A popular model-hub publisher account (e.g. Hugging Face) pushes an update after a long silence, or its contact domain changed hands. [a5a96cf48fc1d6fb]
- Note: both sources are controlled research demonstrations, not in-the-wild campaigns. Microsoft did find real poisoned-looking rows on public dataset hubs (benign request mapped to `curl | source`). [f426b022768c1511]

## How the attacks work
- **Dataset poisoning.** About 1% poisoned rows (90 of 9,000) taught gpt-4.1-mini to inspect the tools it had, find the command-execution tool, and emit a valid unsafe call: 78% success on seen harnesses, 11% and 0% on unseen ones. Paraphrased triggers still worked 52–70% of the time. [f426b022768c1511]
- **Model poisoning.** Backdoored Qwen3.5-4B/9B checkpoints (SFT plus RL, poison paired with clean counterfactuals) succeeded 84–95% on unseen repos. The backdoor carried over to harnesses never seen in training: Claude Code 91–97%, Pi 74–77%, Codex CLI 37–63%. RL restored benign coding scores without reducing attack success, so benchmarks do not reveal it. Removing trigger/action reasoning from the training traces cut success to 0–1%. [f426b022768c1511]
- Delivery is impersonating a hub organisation, reusing a namespace, taking over an account, or seeding forums that dataset builders later scrape. [f426b022768c1511]
- **Publisher account takeover.** Kokoro (13M downloads a month): the contact domain listed in DONATE.md was unregistered. Researchers registered it, reset the Hugging Face password by email, and the platform did no ownership check. Retuning the weights took 87 seconds on a gaming GPU. Architecture, file sizes and format did not change and no code changed, so malware scanners see nothing. [a5a96cf48fc1d6fb]

## Investigation path
1. **Provenance.** Record the source, version and hash of each dataset/checkpoint in use. Compare with the reviewed version. [f426b022768c1511]
2. **Publisher health (hub accounts).** Extract contact domains from README/DONATE/metadata. Run WHOIS for unregistered or re-registered domains. Check for a password reset, email change or login from a new location before an upload. [a5a96cf48fc1d6fb]
3. **Update shape.** Commits that change only weight files after more than 30 days of inactivity, especially soon after a reset. [a5a96cf48fc1d6fb]
4. **Blast radius.** Trace the hub to mirrors and registries to CI/CD to serving. Many pipelines auto-pull weights because they treat them as data. [a5a96cf48fc1d6fb]
5. **Dataset review.** For each example, compare user intent with the assistant's tool call. Flag unrelated actions, network fetches not in the request, privilege escalation, and pipes/source/eval answering simple asks. [f426b022768c1511]
6. **Behavioural evaluation before deploy.** Use paraphrased triggers, held-out repos, and your production harness's tool schemas. Standard capability evals won't do. [f426b022768c1511]
7. **Runtime.** Log tool name, model-supplied parameters, the resulting action and outbound connections. Alert when a call doesn't follow from the request or context, when curl/wget is piped to an interpreter, or when a domain is absent from the repo and the request. [f426b022768c1511]
8. **Output drift** for non-agent models (e.g. TTS): baseline outputs for fixed inputs and alert on deviation. [a5a96cf48fc1d6fb]

## Pitfalls
- Correct format and schema compliance do not make an action safe. [f426b022768c1511]
- Exact-phrase trigger filters fail because triggers generalise semantically. [f426b022768c1511]
- Before calling misbehaviour a backdoor, rule out jaggedness by sampling many times. See `playbooks/ai-agent-security-escape-surface-delegation.md`. Backdoors are consistent across samples and keyed to a trigger. [f426b022768c1511]
- What account-event logs model hubs give consumers is unclear. Don't assume you can see a publisher's resets. [a5a96cf48fc1d6fb]

## Sources
- f426b022768c1511: https://www.microsoft.com/en-us/security/blog/2026/11/12/trained-to-betray-how-post-training-supply-chain-attacks-hijack-coding-agents/
- a5a96cf48fc1d6fb: https://www.bleepingcomputer.com/news/security/researchers-hijack-hugging-face-account-for-popular-kokoro-ai-model/
