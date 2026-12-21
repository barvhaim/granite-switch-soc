---
agent: cloud
version: 1
updated: '2026-12-15'
last_confirmed: '2026-12-15'
sources: 1
claims: 67
single_source_claims: 54
uncited_claims: 13
confidence: low
from_proposal: 20261113-095928.json
---

# GitHub Actions secret exfiltration via malicious workflows

## When it applies
- Investigating unauthorized GitHub Actions workflow activity where branches or workflow files were created without developer involvement.
- Responding to GitHub token compromise where stolen tokens may have been used to access repository secrets.
- Security audits of GitHub repositories with Actions enabled, especially those storing cloud credentials or API keys in repository secrets.
- Incident response following suspected infostealer compromise of developer workstations that had GitHub access.

## Core attack pattern
Attackers with stolen GitHub tokens create malicious workflow branches that print all repository secrets to GitHub Actions logs. Secrets are encoded (commonly base32) to bypass GitHub's native log masking. Attackers download logs and delete workflow runs within seconds to minimize detection window. This technique succeeds against private repositories and GitHub Enterprise Server where GitHub's public-repository safeguards don't apply. [70918518c0d5b06d-cloud]

## Triage signals
- **Branch creation with suspicious naming patterns**: Branches named `ci-sync-*` or similar programmatic patterns created across multiple repositories. [70918518c0d5b06d-cloud]
- **Rapid workflow execution and deletion**: GitHub Actions workflow created, executed, and deleted within minutes (< 5 minutes typical). [70918518c0d5b06d-cloud]
- **Workflow run log downloads**: Audit log showing workflow run log downloads immediately following run completion. [70918518c0d5b06d-cloud]
- **Malicious workflow content**: Workflows that print environment variables, repository secrets, or encoded strings to logs. [70918518c0d5b06d-cloud]
- **Token authentication from unexpected locations**: GitHub tokens used from IPs or locations inconsistent with token owner's baseline. [70918518c0d5b06d-cloud]
- **Automated campaign scale**: 13,500+ malicious branches planted across 850+ accounts indicates automated, large-scale operation. [70918518c0d5b06d-cloud]

## Investigation path

### Phase 1: Identify compromised tokens
1. **Suspicious workflow activity detected** → Query GitHub audit logs for branch creation events matching suspicious patterns (e.g., `ci-sync-*`). Identify the GitHub account or token used. [70918518c0d5b06d-cloud]
2. **Branch creation events identified** → Extract the token or account identity from audit logs. Check token authentication history: source IPs, user agents, geographic locations. Look for first authentication from unexpected location or IP. [70918518c0d5b06d-cloud]
3. **Token compromise suspected** → Trace back to token origin. Check for infostealer malware on token owner's devices, leaked tokens in CI/CD logs, or tokens stored in browser credential managers. [70918518c0d5b06d-cloud]

### Phase 2: Scope workflow activity
1. **Compromised token identified** → Enumerate all repositories accessed by the token. Query GitHub audit logs for: branch creation, workflow file creation/modification, workflow runs, workflow run log downloads. [70918518c0d5b06d-cloud]
2. **Malicious branches enumerated** → For each repository: clone and examine workflow files in suspicious branches. Look for commands that print secrets, environment variables, or encoded strings. Check for base32, base64 encoding patterns. [70918518c0d5b06d-cloud]
3. **Workflow execution history** → Query GitHub Actions logs for workflow runs from malicious branches. Check run status (success/failure), timing, and whether logs were downloaded before deletion. [70918518c0d5b06d-cloud]

### Phase 3: Assess secret exposure
1. **Workflow content analyzed** → Identify which repository secrets were accessed by malicious workflows. Check workflow file for `secrets.*` references or environment variable printing. [70918518c0d5b06d-cloud]
2. **Repository secrets inventory** → For affected repositories, enumerate all secrets stored in repository settings. Determine scope: API keys, cloud credentials, deployment tokens, database passwords. [70918518c0d5b06d-cloud]
3. **Private vs. public repository status** → Confirm repository visibility. GitHub's safeguards blocked public repository runs in observed campaign, but private repositories and GitHub Enterprise Server were vulnerable. [70918518c0d5b06d-cloud]

### Phase 4: Check for downstream abuse
1. **Exposed secrets identified** → For each exposed secret (AWS keys, Azure tokens, API keys), check respective platform logs for first malicious use. Examples:
   - AWS CloudTrail: CreateAccessKey, AssumeRole, InvokeModel from unexpected IPs
   - Azure Activity Log: unusual sign-ins, resource creation
   - API service logs: usage spikes, requests from new IPs [70918518c0d5b06d-cloud]
2. **Gap analysis** → Measure time between workflow log download and first malicious use of exposed secrets. This is the detection and response window. [70918518c0d5b06d-cloud]

### Phase 5: Containment and remediation
1. **Revoke compromised tokens** → Invalidate all GitHub tokens used in the attack. Generate new tokens for legitimate users. [70918518c0d5b06d-cloud]
2. **Rotate exposed secrets** → Rotate all repository secrets that were accessible to malicious workflows, even if log downloads or executions failed. Assume worst case. [70918518c0d5b06d-cloud]
3. **Delete malicious branches** → Remove all `ci-sync-*` or suspicious branches from affected repositories. [70918518c0d5b06d-cloud]
4. **Investigate token owner devices** → If token compromise traced to endpoint, run full malware scan focusing on infostealers. Check browser credential stores, CI/CD agent caches, and SSH key directories. [70918518c0d5b06d-cloud]

## Detection ideas

### Suspicious branch creation patterns
```heuristic
Alert on creation of branches matching programmatic naming patterns (e.g., ci-sync-*, workflow-*, automation-*) across multiple repositories from the same account within short time window (< 60 minutes). Exclude known CI/CD service accounts.
```
[70918518c0d5b06d-cloud]

### Rapid workflow execution and deletion
```heuristic
Monitor GitHub audit logs for sequences where: (1) workflow file created or modified, (2) workflow run triggered, (3) workflow run logs downloaded, (4) workflow run deleted, all within < 5 minutes. This is the attacker's operational pattern.
```
[70918518c0d5b06d-cloud]

### Workflow content with secret printing
```heuristic
Scan GitHub Actions workflow YAML files for: (1) commands that echo, print, or export secrets (e.g., 'echo ${{ secrets.* }}'), (2) base32 or base64 encoding operations on environment variables, (3) network requests to external endpoints with secrets in parameters.
```
[70918518c0d5b06d-cloud]

### Token authentication anomalies
```heuristic
Baseline normal authentication patterns for GitHub tokens (IP ranges, geographic locations, user agents). Alert when token authenticates from: (1) new ASN or country not seen in prior 30 days, (2) hosting provider infrastructure (AWS, GCP, Azure, DigitalOcean), (3) TOR exit nodes or VPN services. Correlate with branch creation within 5 minutes.
```
[70918518c0d5b06d-cloud]

### Manual IOC hunting
```bash
# Find repositories with ci-sync-* branches
git branch -r | grep 'ci-sync-'

# GitHub CLI: enumerate branches across organization
gh repo list <org> --limit 1000 --json name,defaultBranchRef | \
  jq -r '.[] | select(.name) | .name' | \
  xargs -I {} gh api repos/<org>/{}/branches | \
  jq -r '.[] | select(.name | startswith("ci-sync-")) | .name'
```
[70918518c0d5b06d-cloud]

## Log sources and what they show

### GitHub audit logs
- Branch creation/deletion events: Actor, timestamp, repository, branch name. [70918518c0d5b06d-cloud]
- Workflow file creation/modification: Actor, timestamp, workflow path. [70918518c0d5b06d-cloud]
- Workflow run events: Workflow name, trigger, status, duration. [70918518c0d5b06d-cloud]
- Workflow run log downloads: Actor, timestamp, workflow run ID. [70918518c0d5b06d-cloud]
- Token authentication events: IP address, user agent, timestamp, token scopes. [70918518c0d5b06d-cloud]

### GitHub Actions logs
- Workflow run output (may be deleted by attacker). [70918518c0d5b06d-cloud]
- Workflow run status, timing, and execution environment. [70918518c0d5b06d-cloud]

### Repository metadata
- Branch history: who created, when, from which IP. [70918518c0d5b06d-cloud]
- Workflow file content: YAML files in `.github/workflows/` directory. [70918518c0d5b06d-cloud]
- Repository secrets: names (not values) of stored secrets accessible to workflows. [70918518c0d5b06d-cloud]

## Pitfalls

- **GitHub's safeguards apply to public repositories only**: The Gheist campaign's workflow runs were blocked by GitHub on public repositories, but private repositories and GitHub Enterprise Server remained vulnerable. Don't assume protection based on public repo behavior. [70918518c0d5b06d-cloud]
- **Workflow run deletion removes primary evidence**: Attackers delete workflow runs within seconds to remove logs. If audit log retention is insufficient, you may only see branch creation events without run details. Extend GitHub audit log retention. [70918518c0d5b06d-cloud]
- **Base32/base64 encoding bypasses native masking**: GitHub's secret masking in logs is bypassed by encoding. Don't rely on log masking as primary defense—monitor for encoding operations in workflows. [70918518c0d5b06d-cloud]
- **Token compromise often originates from endpoint**: Stolen GitHub tokens frequently come from infostealer malware on developer devices. Investigation must extend to endpoint forensics, not just GitHub logs. [70918518c0d5b06d-cloud]
- **All secrets accessible to repository are at risk**: Even if a specific workflow didn't reference all secrets, assume all secrets in the repository settings were exposed once a malicious workflow executed successfully. Rotate everything. [70918518c0d5b06d-cloud]

## Campaign context: Gheist (September 2026–present)

**Actor profile**: Automated campaign named Gheist, active since September 15, 2026. [70918518c0d5b06d-cloud]

**Scale**: Over 13,500 malicious branches planted across 850+ compromised accounts. [70918518c0d5b06d-cloud]

**Branch naming pattern**: `ci-sync-*` (e.g., ci-sync-12345). [70918518c0d5b06d-cloud]

**Attack sequence**: [70918518c0d5b06d-cloud]
1. Authenticate with stolen GitHub token
2. Create malicious branch with name matching ci-sync-* pattern
3. Commit workflow file that prints all repository secrets to logs, encoded in base32
4. Trigger workflow run
5. Download workflow run logs within seconds
6. Delete workflow run to remove evidence

**Protection status**: GitHub's safeguards successfully blocked all public repository runs in analyzed samples. Private repositories and GitHub Enterprise Server instances were successfully attacked. [70918518c0d5b06d-cloud]

## Remediation and controls

### Immediate actions
- Revoke all compromised GitHub tokens. [70918518c0d5b06d-cloud]
- Rotate all repository secrets in affected repositories, even if logs show failed runs. [70918518c0d5b06d-cloud]
- Delete all malicious branches (ci-sync-* or identified patterns). [70918518c0d5b06d-cloud]
- Scan token owner devices for infostealer malware. [70918518c0d5b06d-cloud]

### Long-term controls
- **Limit workflow permissions**: Configure repository settings to require manual approval for first-time contributors or new workflow files. [70918518c0d5b06d-cloud]
- **Monitor GitHub audit logs**: Alert on branch creation patterns, especially programmatic naming across multiple repos. [70918518c0d5b06d-cloud]
- **Token hygiene**: Use fine-grained personal access tokens (PATs) with minimal scopes. Rotate tokens regularly. [70918518c0d5b06d-cloud]
- **Workflow review**: Require code review for all workflow file changes. Treat `.github/workflows/` as privileged paths. [70918518c0d5b06d-cloud]
- **Secret management**: Minimize secrets stored in GitHub. Use external secret managers (AWS Secrets Manager, Azure Key Vault) with short-lived tokens where possible. [70918518c0d5b06d-cloud]
- **Endpoint protection**: Deploy EDR on developer workstations. Monitor for infostealer malware targeting browser credential stores and token caches. [70918518c0d5b06d-cloud]

## Open questions

- What is the initial compromise vector for GitHub tokens used in Gheist campaign—are they stolen via infostealers, leaked in CI/CD logs, or phished? [70918518c0d5b06d-cloud]
- How long is the typical window between token theft and first malicious use? [70918518c0d5b06d-cloud]
- Are stolen tokens personal access tokens (PATs), OAuth tokens, or SSH keys? [70918518c0d5b06d-cloud]
- What specific GitHub API calls are made in sequence during the attack, and do they appear in audit logs with sufficient detail? [70918518c0d5b06d-cloud]
- Can GitHub's audit log retention be extended to catch deleted workflow runs? [70918518c0d5b06d-cloud]
- How many secrets were successfully exfiltrated from private repositories before detection? [70918518c0d5b06d-cloud]
- What downstream abuse has occurred from exposed cloud credentials (AWS keys, Azure tokens)? [70918518c0d5b06d-cloud]
- Are there other branch naming patterns besides ci-sync-* used by the same or related campaigns? [70918518c0d5b06d-cloud]

## Sources

- 70918518c0d5b06d-cloud: https://aboutdfir.com/infosec-news-nuggets-10-26-2026/
