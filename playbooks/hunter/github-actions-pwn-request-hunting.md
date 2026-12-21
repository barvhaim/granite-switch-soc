---
agent: hunter
version: 1
updated: '2026-12-15'
last_confirmed: '2026-12-15'
sources: 1
claims: 21
single_source_claims: 17
uncited_claims: 4
confidence: low
from_proposal: 20261205-163900.json
---

# GitHub Actions Pwn Request / workflow injection: mass discovery and runner-side detection

## When it applies
- You audit your own GitHub orgs, or read research, for workflows that run attacker-controlled code with secrets. Example: Google's Flank repo had an issue_comment workflow that ran `gh pr checkout <PR number from context>` and leaked a write-scoped GITHUB_TOKEN plus GCP secrets. It went unnoticed for 3 years [68c899b5ac70acd5].
- This is exposure hunting in your own repos, not incident response, unless you have runner telemetry showing the abuse [68c899b5ac70acd5].

## How the author found it
1. Sourced 20–30k repos from Sourcegraph search and scanned them with Gato-X for risky triggers plus context used in run steps. The scan flagged a step named "Checkout Pull Request" [68c899b5ac70acd5].
2. Triaged by hand from source to sink: `github.event.issue.pull_request.url` → PR number → job output → `gh pr checkout` → build runs the PR's code [68c899b5ac70acd5].
3. Proof of concept: a draft PR changed settings.gradle.kts (a "living off the pipeline" build file) and a trigger comment started the run. Secrets were taken from runner memory by searching for `isSecret:true` JSON [68c899b5ac70acd5].
4. Evasion: the payload commit sat in a fork but was fetched through the base repo's URL path, and data was exfiltrated to a secret Gist through the GitHub API. Harden-Runner still flagged one raw.githubusercontent.com request but was in audit mode [68c899b5ac70acd5].

## Investigation path (own estate)
1. List every workflow with `issue_comment`, `pull_request_target` or `workflow_run` triggers in repos that have secrets [68c899b5ac70acd5].
2. Trace untrusted sources (github.event.issue.*, comment.*, pull_request.*) through GITHUB_OUTPUT, step outputs and needs.*.outputs to sinks: run:, `gh pr checkout`, `actions/checkout ref:` [68c899b5ac70acd5].
3. Check that guards really verify the fork or actor (head.repo.full_name == github.repository, actor allowlist, labels). A comment keyword is not a guard [68c899b5ac70acd5].
4. In PRs from external contributors that trigger workflows, review changes to build files: settings.gradle.kts, package.json scripts, Makefile, pom.xml, requirements.txt [68c899b5ac70acd5].
5. Runtime: compare each workflow's network destinations against its baseline, and check whether Harden-Runner is in audit or block mode [68c899b5ac70acd5].

## Detection ideas
- Static scan (reconstructed): a risky trigger plus `gh pr checkout` or `checkout ref:` fed by an event or output expression [68c899b5ac70acd5].
  - The Gato-X approach accepts about 70% false positives for zero misses. Make each hit cheap to triage, with a direct link to the workflow.
  - What breaks a regex/YARA version: values passed through several intermediate outputs. Only source-to-sink analysis catches that.
- Runner process rule (reconstructed): python reading /proc/*/maps, or command lines containing isSecret/GITHUB_TOKEN, with Runner.Worker as an ancestor [68c899b5ac70acd5].
  - What breaks it: a native memory dumper.
- Runner network: alert on raw.githubusercontent.com fetches of commits that aren't in base-repo history, and on Gist-creation API calls during runs [68c899b5ac70acd5].
  - Correlate GitHub audit log Gist creation with workflow run times.

## Pitfalls
- Allowlisting GitHub domains doesn't stop exfiltration through the GitHub API or base-repo URLs that point at fork commits [68c899b5ac70acd5].
- Indirect injection (job outputs into a CLI) is missed by checklists that only look for `${{ github.event.* }}` inside run: [68c899b5ac70acd5].
- Audit-mode runtime tooling detects but doesn't prevent [68c899b5ac70acd5].

## Sources
- 68c899b5ac70acd5-hunter: https://adnanthekhan.com/2024/04/15/an-obscure-actions-workflow-vulnerability-in-googles-flank/
