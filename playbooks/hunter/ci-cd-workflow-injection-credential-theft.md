---
agent: hunter
version: 1
updated: '2026-12-15'
last_confirmed: '2026-12-15'
sources: 2
claims: 27
single_source_claims: 15
uncited_claims: 0
confidence: medium
from_proposal: 20261205-220428.json
---

# CI/CD workflow injection for credential theft (GhostAction-style malicious GitHub Actions)

## When it applies
- Compromised maintainer or contributor accounts commit a new `.github/workflows/*.yml` directly to default branches of every repo they can write to. The workflow is disguised as security tooling, here `security-audit.yml` with the commit message "Add security audit workflow" [dc5614f2b12e88df][26051426ffd56ea1].
- The payload steals Actions secrets and, in the October 2026 GhostAction wave, also sweeps the working tree plus full git history for cloud, AI and SaaS credentials, then POSTs everything over plain HTTP to a hardcoded IP [26051426ffd56ea1][dc5614f2b12e88df].
- Blast radius covers every org repo the personal account can write to; an org-owned repo was hit through a personal account. Decade-old inactive repos were hit too, which points to automated enumeration [dc5614f2b12e88df][26051426ffd56ea1].

## Triage signals
- Single-file commits that add only a workflow file, pushed straight to the default branch with no PR, from one account across many repos in short bursts. Here 346 repos went in two windows of 16 and 4 minutes (21:10–21:26Z and 13:40–13:44Z) [26051426ffd56ea1][dc5614f2b12e88df].
- Workflow triggers on any push with no branch filter, uses `actions/checkout` with `fetch-depth: 0`, runs `git log -p --all`, then `grep -rEiho` / `grep -Ei -B2 -A2` with credential regexes. The ±2-line context around AWS key IDs is there to rebuild key pairs [26051426ffd56ea1].
- The rendered `${{ secrets.X }}` list matches that specific repo's existing secret names, which proves the attacker scouted each repo before committing [26051426ffd56ea1].
- curl POST `--data-binary` to a raw IP over HTTP, with structured delimiters (e.g. `AKIA_CTX_START/END`) in the body [26051426ffd56ea1].

## Investigation path
1. Identify the actor accounts and the workflow filename from change tracking or audit logs: who added `.github/workflows/*` in the window [dc5614f2b12e88df].
2. Timing analysis: bucket the commit times per actor. Tight windows of minutes across hundreds of repos mean tool-driven execution, and they give you the scope window [26051426ffd56ea1].
3. Static analysis of one blob: triggers, checkout depth, collection methods, exfil endpoint. Record the endpoint and URI shape for egress hunting [26051426ffd56ea1][dc5614f2b12e88df].
4. Compare payloads byte for byte across repos. If only the secret list differs, the attacker did reconnaissance first, so also hunt the audit log for earlier read and enumeration activity by the same accounts [26051426ffd56ea1].
5. Scope: enumerate every repo the account can write to across all orgs, not only those where the file exists. Check default-branch presence and Actions run history; a successful run means the secrets are exposed [dc5614f2b12e88df][26051426ffd56ea1].
6. For every repo with a successful run, list which secrets existed (e.g. registry publishing tokens, PATs). Check package registry release history (PyPI, crates.io, npm) for versions published after the run. None had been seen at the time of writing, but publishing credentials were taken [26051426ffd56ea1][dc5614f2b12e88df].
7. Assume any AWS key ID found in history means the matching secret was taken too. Search CloudTrail for both AKIA (long-term) and ASIA (temporary) IDs [26051426ffd56ea1].
8. Check forks and mirrors that sync from compromised upstreams; they inherit the workflow [26051426ffd56ea1].
9. Contain: revoke account sessions and PATs, rotate every secret exposed in a run plus every credential ever committed to history, and remove the workflow [26051426ffd56ea1].

## Detection ideas
- Audit-log hunt (cheap, one data source): pushes touching only `.github/workflows/*` by one actor to more than 10 repos within 30 minutes. FP: org-wide template rollouts by bots. Allowlist the bot accounts [26051426ffd56ea1][dc5614f2b12e88df].
- Workflow content rule (behaviour over name): `fetch-depth: 0` AND `git log -p --all` AND credential regex fragments (`AKIA`, `ASIA`, `ghp_`, `github_pat_`, `glpat-`, `sk-ant-`, `sk-proj-`) AND `curl`. FP: legitimate full-history secret scanners such as gitleaks or trufflehog workflows, so baseline them [26051426ffd56ea1].
- Broader variant for when exfil moves to HTTPS or domains: any workflow that interpolates `${{ secrets.* }}` into a curl, wget or Invoke-WebRequest call to a host that isn't a known service, or any new workflow in a repo with long inactivity or few contributors [dc5614f2b12e88df][26051426ffd56ea1].
- Code search across GHE or public repos: workflow files containing `secrets.` and `curl`/`http://` and not `github.com` [dc5614f2b12e88df].
- Egress: CI runner source IPs (self-hosted especially) POSTing to raw IPs outside the cloud and CDN ranges. Exact-IP Suricata rules have zero FP but are brittle [26051426ffd56ea1].
- Exposure hunt before any compromise: scan full history including unreachable objects for AKIA/ASIA plus 40-char secrets. Anything removed from HEAD but still in history is exactly what this payload harvests [26051426ffd56ea1].
- Policy: workflows named security/audit/compliance committed without a PR should trigger review. Require branch protection and PR review on `.github/workflows/` (CODEOWNERS) [26051426ffd56ea1][dc5614f2b12e88df].

## Pitfalls
- Static YARA on hardcoded secret names misses most instances, because names are templated per repo. Detect the collection pattern instead [26051426ffd56ea1].
- The card's YARA from dc5614f2 has an `or` that matches any YAML starting with `on: `. Fix the condition before scanning [dc5614f2b12e88df].
- Account origin (compromised vs purpose-built) is unknown; don't assume insider [dc5614f2b12e88df][26051426ffd56ea1].
- Initial reporting said "tens of thousands" of repos; the primary source counted 346 in the bursts (later 500+ accounts mentioned). Keep confirmed and claimed counts separate [dc5614f2b12e88df][26051426ffd56ea1].

## Sources
- dc5614f2b12e88df-hunter: https://www.infosecurity-magazine.com/news/supply-chain-attack-thousands/
- 26051426ffd56ea1-hunter: https://socket.dev/blog/ghostaction-cloud-credentials
