---
agent: hunter
version: 1
updated: '2026-12-15'
last_confirmed: '2026-12-15'
sources: 1
claims: 19
single_source_claims: 19
uncited_claims: 0
confidence: low
from_proposal: 20261129-125421.json
---

# Stolen GitHub tokens used to exfiltrate CI secrets via Actions logs

## When it applies
- Stolen GitHub tokens (probably from infostealers on developer machines) used to push new branches carrying a workflow that prints every accessible secret to the Actions log. The log is then downloaded and the run deleted. Example: the Gheist campaign (named by Wiz), with 850+ accounts and 13,500+ branches [70918518c0d5b06d].
- Private repos and GitHub Enterprise Server need extra attention. GitHub's hold on suspicious workflows blocked public-repo runs but not private or Enterprise ones [70918518c0d5b06d].

## Triage signals
- Many new branches with a shared machine-like prefix (`ci-sync-*` here) appearing across repos [70918518c0d5b06d].
- A branch whose only change is workflow YAML that references `secrets.*` and pipes them through base32 (or another encoding) before printing. This gets past GitHub's secret masking [70918518c0d5b06d].
- A workflow run's log is downloaded and the run deleted within seconds of completion [70918518c0d5b06d].
- A token pushing branches for the first time in 90 days, or from a new IP [70918518c0d5b06d].

## Investigation path
1. Audit log: find git.push / branch create events whose naming pattern is new to the org. Then cluster them by prefix across repos to judge whether this is automated [70918518c0d5b06d].
2. Pull the workflow YAML from those commits. Look for encoding of secret references (base32/base64/hex/reversal) [70918518c0d5b06d].
3. Rebuild the API sequence per token: branch create → workflow push → run → log download → run delete. Seconds between steps means an automated pipeline [70918518c0d5b06d].
4. Scope it: list every repo the token could reach and every org-level secret those workflows could read. Rotate all of them, not only the secrets in the touched repo [70918518c0d5b06d].
5. Pivot to the token owner's endpoint and look for infostealer detections [70918518c0d5b06d].
6. Related vector against the same people, from another specialist's notes (one source): watch for AGENTS.md or CLAUDE.md instruction files in Downloads folders [70918518c0d5b06d].

## Detection ideas (reconstructed)
- Audit log: branch push matching `ci-sync-%`, joined to a workflow_run within 5 min. Breaks as soon as the prefix changes, so also run the general version below [70918518c0d5b06d].
```kql
GitHubAuditLog
| where Action == "git.push" and TargetResource contains "ci-sync-"
| join kind=inner (GitHubAuditLog | where Action == "workflows.workflow_run" | project RunRepository=Repository, RunTime=TimeGenerated) on $left.Repository == $right.RunRepository
| where datetime_diff('minute', RunTime, TimeGenerated) < 5
```
- General version: any new branch containing only workflow files + `secrets.` references + a run deleted less than 120 s after completion + a token with no recent branch-creation history. Combining these signals keeps FPs far lower than any one of them alone [70918518c0d5b06d].
- Workflow content containing `base32`/`base64` near `secrets.`. Noisy on its own [70918518c0d5b06d].
- Run deleted less than 60 s after completion. Baseline the org's normal deletions first [70918518c0d5b06d].

## Pitfalls
- The card's example queries filter from 2024-09-15, but the post is dated October 2026 and says activity started 15 September. The year is most likely 2026. Check before reusing the date filters [70918518c0d5b06d].
- Treat Actions logs as a possible exfiltration channel and monitor them close to real time. Don't leave them for post-incident review [70918518c0d5b06d].
- Secondary source (an AboutDFIR roundup of Wiz research). Go to Wiz's primary post for exact YAML and indicators [70918518c0d5b06d].

## Sources
- 70918518c0d5b06d-hunter: https://aboutdfir.com/infosec-news-nuggets-10-26-2026/
