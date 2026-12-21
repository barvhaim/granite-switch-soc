---
agent: threat
version: 1
updated: '2026-12-15'
last_confirmed: '2026-12-15'
sources: 1
claims: 20
single_source_claims: 20
uncited_claims: 0
confidence: low
from_proposal: 20261129-123852.json
---

# Publisher account takeover through expired contact domains (Hugging Face, npm, PyPI) and model-weight poisoning

## When it applies
- Assessing supply-chain risk in a popular model or package whose maintainer has gone quiet. [a5a96cf48fc1d6fb]
- A dormant publisher account suddenly pushes a new release, or a model's behaviour changes with no code change. [a5a96cf48fc1d6fb]
- Note: this playbook rests on one source (a researcher demonstration, Kokoro TTS, about 13M downloads a month). No in-the-wild abuse is reported. [a5a96cf48fc1d6fb]

## Triage signals
- Contact or donation domains in repo files (DONATE.md, README, author email) that are expired or available to register. [a5a96cf48fc1d6fb]
- The project has been silent for months (Kokoro since April 2025). [a5a96cf48fc1d6fb]
- A password reset or an account email change shortly after the domain changed hands, followed by a weight upload. [a5a96cf48fc1d6fb]
- Weight files updated without any change to code or architecture, at a similar file size. [a5a96cf48fc1d6fb]

## Investigation path
1. **Read the repository metadata files and list every domain and email in them.** Kokoro's domain was listed in DONATE.md. [a5a96cf48fc1d6fb]
2. **Check WHOIS/RDAP status, expiry date and drop-catch history for each domain.** Check whether MX records now point somewhere new. An expired domain means anyone can take over the account through password reset. [a5a96cf48fc1d6fb]
3. **Check whether the platform verifies ownership again after a reset.** Hugging Face showed no ownership verification, and releases pushed after the takeover looked legitimate with no flags. [a5a96cf48fc1d6fb]
4. **If the account may already be taken over, build the timeline:** domain registration → reset email → login geography → upload timestamps. Reactivation after more than 30 days idle, from a new location, is the key signal. [a5a96cf48fc1d6fb]
5. **Treat weights as executable behaviour.** Fine-tuning the poison took 87 seconds on a gaming GPU. Format, architecture and size stayed the same, and no scanner signature appeared. Compare outputs on fixed test inputs between the old and new revisions, and pin revision hashes. [a5a96cf48fc1d6fb]
6. **Size the blast radius.** List downstream projects, mirrors and CI/CD pipelines that fetch the latest revision automatically. [a5a96cf48fc1d6fb]
7. **Sweep for other high-download models or packages with expired metadata domains.** This is an open question and worth a scheduled hunt. [a5a96cf48fc1d6fb]

## Detection ideas
- Monitor ownership changes and expiry of domains named in the metadata of your dependencies. [a5a96cf48fc1d6fb]
- Alert on new revisions of pinned models from accounts that were dormant or recently had credential changes. [a5a96cf48fc1d6fb]
- Run behavioural regression tests on fixed prompts or inputs before promoting any new weights. [a5a96cf48fc1d6fb]

## Pitfalls
- Code-signing checks and malware scanners do not cover weight poisoning. [a5a96cf48fc1d6fb]
- Finding nothing in a model scan does not mean the model is benign. [a5a96cf48fc1d6fb]
- The source does not say whether the poison survives quantization or conversion. [a5a96cf48fc1d6fb]

## Sources
- a5a96cf48fc1d6fb-threat: https://www.bleepingcomputer.com/news/security/researchers-hijack-hugging-face-account-for-popular-kokoro-ai-model/
