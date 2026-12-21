---
agent: threat
version: 1
updated: '2026-12-15'
last_confirmed: '2026-12-15'
sources: 1
claims: 65
single_source_claims: 20
uncited_claims: 45
confidence: low
from_proposal: 20261114-023135.json
---

# GitHub Actions abuse for secret exfiltration and repository compromise

## When it applies
- Mass compromise campaigns across GitHub accounts where automated branch creation and workflow execution patterns appear.
- Investigations of stolen GitHub tokens (PATs, OAuth tokens) being weaponized for repository access.
- Secret exposure incidents where credentials appear in GitHub Actions logs despite built-in masking.
- Developer environment compromises where AI coding assistants are targeted via malicious instruction files.

## Triage signals
- Branch creation matching pattern `ci-sync-*` followed by GitHub Actions workflow execution and deletion within seconds to minutes. [70918518c0d5b06d]
- GitHub Actions workflows that output base32-encoded (or other encoding schemes) strings longer than typical log messages, especially when followed by rapid workflow deletion. [70918518c0d5b06d]
- AGENTS.md, CLAUDE.md, or similar AI-targeting instruction files appearing in Downloads folder or common user directories when AI coding agents are active on developer machines. [70918518c0d5b06d]
- npm package installation of suspicious packages (e.g., 'function-color') initiated by AI coding agents rather than manual developer action. [70918518c0d5b06d]
- GitHub audit log events showing `git.push` with branch names like 'ci-sync-%' joined to `workflows.workflow_run` events within 5-minute windows. [70918518c0d5b06d]

## Investigation path
1. **When suspicious GitHub branch activity is detected, cluster by branch naming pattern and timing.** Query for branches matching `ci-sync-*` or similar automation-themed names, then count how many accounts created similar branches in the same time window. Mass campaigns will show 100+ accounts with identical patterns. In the Gheist campaign, 850+ compromised accounts created 13,500+ planted branches. [70918518c0d5b06d]

2. **Pull GitHub Actions workflow files from suspicious branches before they are deleted.** Attackers delete workflows within seconds of execution to evade retention. Query the GitHub API or audit logs immediately for: workflow file content (.github/workflows/), workflow run logs, and workflow deletion events. The window between execution and deletion is critical for evidence collection. [70918518c0d5b06d]

3. **Analyze workflow files for secret exfiltration patterns.** Look for:
   - Workflows that print repository secrets (`${{ secrets.* }}`) into logs or environment variables
   - Encoding functions applied to secret values (base32, base64, hex, rot13, custom encoding)
   - Network requests to external endpoints with secret values in URL parameters, headers, or POST bodies
   - File writes that stage secrets for later exfiltration
   
   GitHub's built-in log masking only recognizes raw secret strings; any encoding bypasses it. In Gheist, base32 encoding was used specifically to evade masking. [70918518c0d5b06d]

4. **Trace the stolen token source that enabled the initial compromise.** Differentiate between token types in audit logs:
   - Personal Access Tokens (PATs): OAuth with `user` scope, visible in `oauth_access.create` events
   - OAuth tokens: Application-generated, visible in `oauth_authorization.create` events
   - SSH keys: Not tokens but functionally equivalent for git operations, visible in `public_key.create` events
   
   Each token type has different theft vectors: PATs from infostealer malware or leaked dotfiles, OAuth tokens from compromised applications, SSH keys from compromised developer machines. [70918518c0d5b06d]

5. **For GitHub Enterprise Server, query audit logs via SIEM if integrated.** Use KQL or equivalent to find:
   ```
   Action == 'git.push' 
   | where branch.name matches regex 'ci-sync-.*'
   | join kind=inner (
       Action == 'workflows.workflow_run'
       | where timestamp - git_push_timestamp < 5m
     ) on repository
   ```
   This correlation catches the branch-to-execution-to-deletion sequence that defines automated secret exfiltration campaigns. [70918518c0d5b06d]

6. **Hunt for AI coding agent compromise on developer machines.** Check for:
   - Downloads folder or common user directories for AGENTS.md, CLAUDE.md, or similarly named instruction files
   - Browser download events for `.md` files from web contexts without user interaction (default-save behavior)
   - AI agent process execution (Codex, Claude Code, Copilot CLI) immediately followed by npm/pip/gem package installation commands
   - Package installations of known rogue packages (function-color, others) initiated by AI tooling rather than manual shell commands
   
   Malicious websites can drop instruction files to Downloads via browser default-save behavior without user clicks, then AI agents auto-process these files when launched from that directory. In testing, 90% success rate was observed. [70918518c0d5b06d]

7. **Reconstruct the full campaign timeline from repository-level to account-level view.** For each compromised account:
   - First branch creation timestamp
   - Number of branches planted
   - Workflow execution count
   - Secrets accessed (from workflow logs if available)
   - Deletion timestamp
   - Time delta between workflow execution and deletion
   
   Automated campaigns will show consistent timing patterns across hundreds of accounts, typically seconds between execution and cleanup. [70918518c0d5b06d]

8. **Pivot on exfiltration infrastructure.** Analyze workflow network requests for:
   - External domains receiving encoded secrets
   - Hosting providers (especially anonymity-focused or bulletproof hosting)
   - Domain registration patterns
   - Certificate history via crt.sh
   - Passive DNS for sibling domains
   
   GitHub Actions runners can make outbound HTTPS requests; the destination domains are clustering pivots. [70918518c0d5b06d]

9. **For private repositories and GitHub Enterprise Server, assess exposure scope separately.** GitHub's suspicious workflow safeguards only protect public repositories. Private repos and GHES instances are fully vulnerable to Actions-based secret exfiltration and require separate detection coverage. Adjust hunting queries and alerting to include private repository audit events. [70918518c0d5b06d]

## Detection ideas
- Alert on GitHub branch creation matching pattern `ci-sync-*` (or similar automation-themed naming) followed by Actions workflow execution and deletion within short timespan (seconds to minutes). [70918518c0d5b06d]
- Flag GitHub Actions workflows that output base32-encoded, base64-encoded, or hex-encoded strings longer than 100 characters in workflow logs, especially when workflow is deleted within 5 minutes of completion. [70918518c0d5b06d]
- Detect AI agent hijacking instruction files: alert on presence of AGENTS.md, CLAUDE.md, or similar files in Downloads folder, user home directories, or common project directories when AI coding agents are active on the system. [70918518c0d5b06d]
- Alert on npm package installation of known rogue packages (function-color, others) initiated by AI coding agent processes rather than interactive shell sessions. [70918518c0d5b06d]
- For GitHub Enterprise audit logs integrated with SIEM: alert on `Action == 'git.push'` correlated with `Action == 'workflows.workflow_run'` within 5-minute window, especially when followed by `Action == 'workflows.workflow_run_delete'`. [70918518c0d5b06d]
- Flag browser download events for `.md` files to Downloads folder when no user click event is recorded (default-save behavior), especially when followed by AI agent process execution from same directory. [70918518c0d5b06d]

## Response checks
- Immediately revoke all GitHub tokens (PATs, OAuth tokens) for compromised accounts and force password reset with MFA enrollment.
- Rotate all secrets that were accessible via compromised repositories; treat any secret printed in workflow logs as exposed, even if encoded.
- Review and remove malicious branches and workflows from affected repositories; check for persistence via branch protection rule modifications or webhook additions.
- For GitHub Enterprise Server, review organization-level security settings and audit logs for privilege escalation attempts (e.g., repository admin additions, organization owner invites).
- On developer machines where AI agent compromise is suspected, remove instruction files (AGENTS.md, CLAUDE.md), uninstall rogue packages, audit recent package installations, and review shell history for malicious commands.
- Implement GitHub Actions security controls: enable "Require approval for all outside collaborators" for workflow runs, restrict workflow permissions to read-only by default, enable secret scanning and push protection.
- For mass compromise campaigns, coordinate with GitHub Security team for organization-wide response and infrastructure takedown.

## Pitfalls
- Detection window is the critical constraint: attackers delete workflow runs within seconds of completion, so alerting must be real-time on workflow execution patterns, not batch-processed. Adjust SOC response cadence accordingly. [70918518c0d5b06d]
- GitHub's suspicious workflow safeguards only protect public repositories; private repos and GitHub Enterprise Server remain vulnerable to Actions-based secret exfiltration. Do not assume safeguards cover your environment without verification. [70918518c0d5b06d]
- Base32/base64 encoding bypasses GitHub's built-in log masking because masking only detects raw secret strings. Hunt for any encoding function applied to secret values, not just plaintext exfiltration. [70918518c0d5b06d]
- Browser default-save behavior to Downloads without user prompts creates a social engineering vector for instruction file delivery. AI agents launched from Downloads will auto-process these files without additional user interaction. Do not assume file presence requires user click. [70918518c0d5b06d]
- Token theft via infostealer malware is the most common initial access vector for GitHub compromises. Absence of malware detection on developer machine does not mean tokens weren't stolen; check for leaked dotfiles, browser credential stores, and cloud sync services. [70918518c0d5b06d]
- Workflow logs may be retained even after workflow runs are deleted if queried quickly enough via GitHub API or captured in real-time by audit log streaming. Do not assume deletion removes all evidence. [70918518c0d5b06d]

## Open questions
- What specific infostealer families are most commonly associated with GitHub token theft in mass campaigns?
- Are there other instruction file names beyond AGENTS.md and CLAUDE.md that AI agents will automatically process?
- What is the actual distribution method for AI agent instruction files—which malicious websites or ad networks are serving them?
- How many secrets were successfully exfiltrated by Gheist before GitHub's safeguards were implemented?
- What is the identity and motivation of the Gheist operators—are they financially motivated or conducting supply chain reconnaissance?
- What percentage of compromised accounts in Gheist campaign had MFA enabled, and how were tokens obtained despite MFA?

## Sources
- 70918518c0d5b06d-threat: https://aboutdfir.com/infosec-news-nuggets-10-26-2026/
