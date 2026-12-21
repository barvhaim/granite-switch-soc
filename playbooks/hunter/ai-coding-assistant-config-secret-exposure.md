---
agent: hunter
version: 1
updated: '2026-12-15'
last_confirmed: '2026-12-15'
sources: 1
claims: 17
single_source_claims: 17
uncited_claims: 0
confidence: low
from_proposal: 20261205-220045.json
---

# Secrets leaked through AI coding-assistant project config files (.claude/, .cursor/, .gemini/, .specstory/)

## When it applies
- An AI coding assistant saves approved shell commands, including inline secrets, in a project-level file that gets committed. Claude Code writes approved commands verbatim to `.claude/settings.local.json` when the user selects "don't ask again" [9989e939e148877e].
- You are doing **exposure research** (public repos) or an internal exposure hunt, not responding to an intrusion [9989e939e148877e].

## Triage signals
- `.claude/settings.local.json` committed to a repo. Apiiro found 104,185 copies; 1,122 (1.1%) held at least one secret, 1,379 secrets in total (DB passwords, SSH logins, Git tokens, AWS keys) [9989e939e148877e].
- Commits co-authored by Claude touching the file (539 of 1,105 traceable repos) [9989e939e148877e].
- Command strings with `PGPASSWORD=`, `sshpass -p`, `mysql -p<value>`, `--password=`, `--token=`, `AWS_SECRET_ACCESS_KEY=` followed by a literal value, not a `$VAR` reference [9989e939e148877e].

## Investigation path
1. Search public code: `filename:.claude/settings.local.json` (also settings.json). Repeat for .cursor/, .gemini/ and .specstory/ [9989e939e148877e].
2. Scan the files with key-format regexes **plus** command-context rules. In this study gitleaks flagged only 564 and TruffleHog 643 of the 1,122 files; 215 were missed by both [9989e939e148877e].
3. Attribute the file through git metadata: Claude co-author trailers and commit timing. Half the repos had held secrets for at least 217 days [9989e939e148877e].
4. Walk history: `git log --all --full-history -- .claude/settings.local.json`. Deleted versions held 734 more secrets across 509 repos. Check forks too (211 forks of 74 repos carried the same secrets) [9989e939e148877e].
5. Prioritise credentials that sit next to a public hostname or IP. Notify owners. One confirmed key was still live [9989e939e148877e].
6. Internally, extend the search to developer laptops, Docker images, npm/zip build artifacts and cloud-sync folders where these configs spread [9989e939e148877e].
7. Reproduce in a lab against current assistant versions to confirm the behaviour persists [9989e939e148877e].

## Detection ideas
- Pre-commit/CI rule: block `.claude/settings.local.json` and similar files. Scan for credential flags followed by non-variable values (reconstructed) [9989e939e148877e].
- Custom secret-scanner rules for shell parameter patterns (PGPASSWORD=, sshpass -p, mysql -p, --password=, --token=), excluding `$VAR`/`${VAR}` [9989e939e148877e].

## Pitfalls
- The assistant's "protection" adds the file to the user's global git excludes. That setting stays on one machine and doesn't travel with the repo, so check .gitignore, not the tool's claim [9989e939e148877e].
- Deleting the file from the default branch doesn't remove the secret. Rotate it [9989e939e148877e].
- Developer-targeting malware such as Shai-Hulud already runs TruffleHog on dev hosts, so these files are likely collection targets [9989e939e148877e].

## Sources
- 9989e939e148877e-hunter: https://thehackernews.com/2026/11/claude-codes-dont-ask-again-file.html
