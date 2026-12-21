---
agent: vuln
version: 1
updated: '2026-12-15'
last_confirmed: '2026-12-15'
sources: 1
claims: 65
single_source_claims: 32
uncited_claims: 33
confidence: low
from_proposal: 20261111-081049.json
---

# GitHub Actions Multi-Step Injection and Pwn Request Variants

## When it applies
- Auditing GitHub Actions workflows with issue_comment, pull_request_target, or workflow_run triggers
- Reviewing workflows that parse data from github.event context and use it in run: steps
- Investigating supply-chain vulnerabilities in CI/CD pipelines
- Hunting for obscure Pwn Request patterns where dangerous context variables aren't directly in commands

## Root cause in one sentence
GitHub Actions workflows that parse PR numbers, issue URLs, or other github.event data and pass the extracted values through job outputs or environment variables to subsequent steps containing gh CLI commands (like gh pr checkout) or other code execution primitives create multi-step injection vulnerabilities, bypassing detection tools that only flag direct usage of dangerous context variables. [68c899b5ac70acd5-vuln]

## How it was found
Automated scan of 20-30k repositories using Gato-X (private fork with injection detection) flagged Flank repository with issue_comment trigger and PR number reference in a run step named 'Checkout Pull Request'. Manual workflow review via direct HTML link showed the workflow parsed github.event.issue.pull_request.url to extract PR number, then passed it to gh pr checkout via context expression. Creating a draft PR with malicious settings.gradle.kts payload and triggering via @flank-it comment successfully executed arbitrary code with access to GITHUB_TOKEN and GCloud secrets. [68c899b5ac70acd5-vuln]

## Trust boundaries
- **issue_comment/pull_request_target trigger → github.event.* data**: All data from these triggers is attacker-controlled when the triggering issue/PR is from an external contributor. Workflows must treat it as untrusted input. [68c899b5ac70acd5-vuln]
- **Parsed/transformed data → run: steps**: Even if dangerous context variables (github.event.issue.body, github.event.pull_request.head.ref) aren't directly in commands, parsing or extracting values from them and passing through job outputs/env vars creates indirect injection paths. [68c899b5ac70acd5-vuln]
- **gh CLI commands → checked-out code**: Commands like gh pr checkout, gh pr view, gh issue view that accept PR/issue numbers via context expressions can check out attacker-controlled code if the number comes from untrusted sources. [68c899b5ac70acd5-vuln]
- **Build files → code execution**: When workflows check out untrusted code, build system entry points (settings.gradle.kts, package.json scripts, setup.py) become code execution primitives without requiring the workflow itself to have explicit run: commands. [68c899b5ac70acd5-vuln]

## Investigation path
1. **Enumerate workflows with risky triggers at scale**: Use sourcegraph.com/search or GitHub Code Search to find workflows with issue_comment, pull_request_target, or workflow_run triggers across target repositories. [68c899b5ac70acd5-vuln]
2. **Automated scanning for injection patterns**: Run tools like Gato-X, Semgrep with GitHub Actions rules, or custom scripts to flag:
   - Workflows with risky triggers AND references to github.event in run: steps
   - Usage of gh CLI commands with context expressions
   - Checkout steps (actions/checkout, gh pr checkout) in risky trigger contexts [68c899b5ac70acd5-vuln]
3. **Manual source-to-sink analysis for flagged workflows**: For each flagged workflow:
   - Trace github.event.* values through parsing steps (jq, grep, awk, sed, string manipulation in shell)
   - Follow extracted values through job outputs (outputs.*) and environment variables (${{ env.* }})
   - Check if extracted values reach run: steps, gh CLI commands, or actions that execute code
   - Verify whether validation occurs between source and sink [68c899b5ac70acd5-vuln]
4. **Identify Living off the Pipeline payloads**: For workflows that check out untrusted PRs, enumerate build system entry points in the repository:
   - Gradle: settings.gradle.kts, build.gradle.kts init scripts
   - npm: package.json scripts (preinstall, postinstall)
   - Python: setup.py, pyproject.toml build scripts
   - Make: Makefile targets
   - Check which are executed automatically by workflow actions (gradle-build-action, actions/setup-node, etc.) [68c899b5ac70acd5-vuln]
5. **Test exploitation chain**: Create draft PR (if workflow doesn't filter out draft status) or real PR with malicious build files. Trigger workflow via comment, approval, or automatic trigger. Monitor for code execution via:
   - Outbound HTTP requests to attacker-controlled server
   - Modification of workflow outputs or artifacts
   - Access to secrets via environment or memory dump [68c899b5ac70acd5-vuln]
6. **Check for evasion and exfiltration paths**:
   - Network-of-forks: Test if committing payloads to fork but referencing via base repo URL (github.com/BASE_REPO/raw/COMMIT_HASH) bypasses detection
   - GitHub API exfiltration: Test posting to api.github.com/gists or api.github.com/repos to exfiltrate secrets within GitHub's domain
   - StepSecurity Harden-Runner telemetry: If present, check what baseline requests are allowed and which trigger anomaly alerts [68c899b5ac70acd5-vuln]

## Variant hypotheses
- When one gh CLI command (gh pr checkout) is vulnerable, check other gh commands that accept identifiers via context expressions: gh pr view, gh issue view, gh pr comment, gh pr review. [68c899b5ac70acd5-vuln]
- If workflows parse github.event.issue.pull_request.url for PR numbers, check if they also parse github.event.issue.body, github.event.comment.body, github.event.pull_request.title for other injection opportunities. [68c899b5ac70acd5-vuln]
- Workflows that use actions/checkout with ref: ${{ github.event.pull_request.head.ref }} in pull_request_target triggers are the canonical Pwn Request; multi-step variants are the same pattern with intermediate parsing. [68c899b5ac70acd5-vuln]
- When one build system (Gradle) provides Living off the Pipeline payloads, check if the repository also uses other build systems (npm, Python, Make) that may have less obvious entry points. [68c899b5ac70acd5-vuln]

## Exploitability
Attacker creates draft PR (or regular PR if draft filtering absent) with malicious build file (settings.gradle.kts with arbitrary code in init block). Attacker triggers workflow via comment mentioning bot name (@flank-it) or other trigger condition. Workflow parses PR number from github.event context, uses gh pr checkout to check out attacker's malicious branch. Build action (gradle-build-action) automatically executes settings.gradle.kts during initialization. Attacker's code runs with access to GITHUB_TOKEN (repo write access) and any secrets exposed to workflow (here: GCloud service account credentials). Code can exfiltrate secrets, modify repository, or compromise CI/CD pipeline. [68c899b5ac70acd5-vuln]

## Detection ideas
- **Static analysis of workflows**: Flag workflows where:
  - Trigger is issue_comment, pull_request_target, or workflow_run
  - Workflow extracts data from github.event (via jq, grep, parsing)
  - Extracted values flow to run: steps containing gh CLI commands, checkout operations, or build commands
  - No validation between extraction and usage [68c899b5ac70acd5-vuln]
- **Runtime monitoring (StepSecurity Harden-Runner approach)**:
  - Establish baseline of normal network requests for each workflow
  - Alert on anomalous requests: raw.githubusercontent.com to unexpected repos, api.github.com/gists, outbound connections to non-baseline domains
  - Flag workflows that access secrets but make unexpected network requests [68c899b5ac70acd5-vuln]
- **Repository activity monitoring**:
  - Alert on draft PRs from external contributors that trigger workflows
  - Flag workflows triggered by issue comments containing bot mentions when the PR is from untrusted fork
  - Monitor for rapid PR creation → workflow trigger → PR close patterns (testing)

## Pitfalls
- **Direct detection misses multi-step flows**: Tools that only flag direct usage of github.event.issue.body or github.event.pull_request.head.ref in run: commands will miss vulnerabilities where those values are parsed and passed through outputs or env vars. Always perform source-to-sink taint analysis. [68c899b5ac70acd5-vuln]
- **False positive rate vs speed tradeoff**: Automated scanning at scale requires accepting high false positive rates (70%+ is acceptable if manual triage takes seconds per result). Optimize for zero false negatives and fast triage, not precision. [68c899b5ac70acd5-vuln]
- **Build file code execution is stealthy**: Malicious code in settings.gradle.kts or package.json scripts executes without explicit run: commands in the workflow, making it harder to spot during workflow review. Always check what the checked-out code will do when processed by build actions. [68c899b5ac70acd5-vuln]
- **Harden-Runner audit mode provides telemetry, not blocking**: Even without enforcement, anomalous network request alerts can catch exploitation attempts. Don't dismiss audit-mode findings as non-actionable. [68c899b5ac70acd5-vuln]

## Takeaways
- Multi-step data flows hide vulnerabilities: when auditing GitHub Actions, always perform source-to-sink analysis even when dangerous context variables aren't directly in run commands. Grep for outputs.* usage and trace backward to the source. [68c899b5ac70acd5-vuln]
- To find obscure Pwn Request variants, look for gh CLI commands (gh pr checkout, gh pr view, gh issue view) that accept PR/issue numbers via context expressions, even if the number was parsed or transformed in earlier steps. [68c899b5ac70acd5-vuln]
- Network-of-forks is a useful evasion: any commit in a fork is accessible from the base repo URL, allowing attackers to host payloads that appear to come from the trusted repository. Check for raw.githubusercontent.com references to base repo with unexpected commit hashes. [68c899b5ac70acd5-vuln]
- GitHub API exfiltration to secret Gists is stealthy: all traffic goes to github.com/api.github.com, bypassing egress controls and blending with normal workflow API usage. Look for curl commands to api.github.com/gists in suspicious contexts. [68c899b5ac70acd5-vuln]
- Automated scanning at scale requires accepting high false positives if you can triage in seconds: optimize for speed and zero false negatives, provide enough context (trigger type, variable names, step names) to make manual review fast. [68c899b5ac70acd5-vuln]
- Living off the Pipeline payloads in build files (settings.gradle.kts, package.json scripts, etc.) are reliable code execution primitives when you control the checked-out code. Audit these files first when reviewing malicious PR capability. [68c899b5ac70acd5-vuln]
- StepSecurity Harden-Runner in audit mode provides valuable telemetry: even without blocking, anomalous network request alerts can catch attackers during initial exploit attempts. The baseline model flags raw.githubusercontent.com if not normally used. [68c899b5ac70acd5-vuln]

## Tools and data sources
- **Gato-X**: Automated GitHub Actions security scanner (private fork with injection detection) for mass scanning repositories [68c899b5ac70acd5-vuln]
- **sourcegraph.com/search**: Code search across public repositories for finding workflow files with risky patterns [68c899b5ac70acd5-vuln]
- **Living off the Pipeline Project**: Collection of build system entry points for code execution in CI/CD contexts [68c899b5ac70acd5-vuln]
- **StepSecurity Harden-Runner**: Runtime monitoring for GitHub Actions with baseline anomaly detection [68c899b5ac70acd5-vuln]
- **nikitastupin/pwnhub memdump.py**: Script for extracting secrets from GitHub Actions process memory [68c899b5ac70acd5-vuln]

## Sources
- 68c899b5ac70acd5-vuln: https://adnanthekhan.com/2024/04/15/an-obscure-actions-workflow-vulnerability-in-googles-flank/ (Google Flank gh pr checkout injection via parsed github.event.issue.pull_request.url, settings.gradle.kts Living off the Pipeline payload, network-of-forks evasion, Harden-Runner detection)