---
agent: cloud
version: 1
updated: '2026-12-15'
last_confirmed: '2026-12-15'
sources: 1
claims: 19
single_source_claims: 18
uncited_claims: 1
confidence: low
from_proposal: 20261129-132113.json
---

# GitHub Actions "Pwn Request" / workflow injection leading to cloud credential theft

## When it applies
- Workflows triggered by `issue_comment` or `pull_request_target` that check out and build PR code while secrets or a write `GITHUB_TOKEN` are available. [68c899b5ac70acd5-cloud]
- Cloud service-account keys (e.g. a GCP SA for Firebase Test Lab) stored as repo secrets. Theft leads straight to cloud access. [68c899b5ac70acd5-cloud]

## Case pattern (Google Flank; one source)
- A comment trigger (`@flank-it`) ran a workflow that extracted the PR number from `github.event.issue.pull_request.url`, passed it through a step output to `gh pr checkout`, and then ran Gradle. A source-to-sink path that spans steps went unnoticed for 3+ years (Dec 2020 to Feb 2024). [68c899b5ac70acd5-cloud]
- Living off the Pipeline: a malicious `settings.gradle.kts` in a draft PR downloaded and ran a payload during the build. [68c899b5ac70acd5-cloud]
- Secrets came from runner process memory with a memdump script that parses for `"isSecret":true`. [68c899b5ac70acd5-cloud]
- Exfiltration went to a secret Gist through the GitHub API with a fine-grained PAT, so all traffic stayed on github.com. [68c899b5ac70acd5-cloud]
- Evasion: the payload was committed to the fork but fetched through the *base* repo URL (`github.com/<base>/raw/<fork-commit-hash>`), because the fork network shares objects. Harden-Runner flagged one anomalous raw.githubusercontent.com request, but it was in audit mode only. [68c899b5ac70acd5-cloud]

## Hunt / assessment path at scale
1. Enumerate candidate repos (Sourcegraph search gave 20–30k), then scan workflows for risky triggers. In this case Gato-X left about 2,000 candidates with roughly 70% false positives, so plan for manual review. [68c899b5ac70acd5-cloud]
2. Taint trace: sources `github.event.issue.*`, `github.event.pull_request.*`, `github.event.issue.pull_request.url`, carried through `steps.*.outputs` / `outputs.*`, into sinks `actions/checkout` with a PR ref, `gh pr checkout`, `git fetch/checkout`, and then a build tool (gradle, npm, make, cargo, pip, go). Don't stop at single-step grep. [68c899b5ac70acd5-cloud]
3. Confirm whether secrets or a write token are available in that job. [68c899b5ac70acd5-cloud]

## Incident path (suspected exploitation)
1. List the workflow runs triggered by comments on draft PRs from forks. Diff each PR for build-config files (settings.gradle.kts, package.json scripts, Makefile). [68c899b5ac70acd5-cloud]
2. Read runner logs for Python execution, `/proc` access, and base64 chains. [68c899b5ac70acd5-cloud]
3. Check Harden-Runner or egress logs, even if the run "succeeded": first-seen destinations, raw.githubusercontent.com or base-repo raw URLs with commit hashes not in base history, and POSTs to api.github.com/gists. [68c899b5ac70acd5-cloud]
4. Revoke every secret the workflow could reach. Then pull cloud audit logs for each stolen SA (for GCP, calls by that SA from non-runner IPs) from the run time onward.

## Detection ideas (reconstructed)
- A workflow run followed within 30 minutes by `gist.create` (secret) by a related actor. [68c899b5ac70acd5-cloud]
- Egress baselines per workflow; alert on new destinations and on curl|bash. [68c899b5ac70acd5-cloud]

## Pitfalls
- Domain allowlists for github.com do not stop exfiltration or payload hosting, given the Gist API and fork-commit URLs. [68c899b5ac70acd5-cloud]
- Audit-mode alerts are evidence. Treat them as compromise signals, not tuning noise. [68c899b5ac70acd5-cloud]
- Mature orgs still carry these bugs when the pattern is unusual. [68c899b5ac70acd5-cloud]

## Sources
- 68c899b5ac70acd5-cloud: https://adnanthekhan.com/2024/04/15/an-obscure-actions-workflow-vulnerability-in-googles-flank/
