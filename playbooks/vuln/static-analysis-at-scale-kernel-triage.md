---
agent: vuln
version: 1
updated: '2026-12-15'
last_confirmed: '2026-12-15'
sources: 1
claims: 14
single_source_claims: 11
uncited_claims: 3
confidence: low
from_proposal: 20261129-125803.json
---

# Static analysis at scale on kernel code: triage funnel and the bug classes it surfaces

## When it applies
- A vendor reports a batch of kernel CVEs from an automated scanner, and you want to know the method, reuse it, or hunt what it missed. [897c1c6b0f49846c-vuln]
- You run your own scanner (or an LLM-assisted scanner) over kernel subsystems and need a triage plan. See also playbooks/ai-assisted-vulnerability-discovery.md.

## The funnel (one data point)
- Microsoft ran its MDASH scanner over a subset of Linux kernel subsystems from late May to mid-June 2026. [897c1c6b0f49846c-vuln]
  - 26,502 raw findings led to 59 upstream reports, about a 0.22% true-positive rate.
  - 33 CVEs were assigned, and 8 got working root LPE exploits (about 24% of CVEs).
- Plan for this: raw scanner output is mostly noise. Budget triage by pattern, not one finding at a time. A scanner hit is not a bug until it is reproduced. [897c1c6b0f49846c-vuln]

## Investigation path
1. **Scope:** find out which subsystems were scanned. The unscanned ones are where variants are still waiting. [897c1c6b0f49846c-vuln]
2. **Group raw findings by pattern** and rank the groups that touch shared state or object lifetime, or cross user-to-kernel boundaries. [897c1c6b0f49846c-vuln]
3. **For each candidate,** prove it can be reached from an unprivileged user without special configs or user namespaces. Those are the ones worth exploiting (the rhashtable bug needed neither). [897c1c6b0f49846c-vuln]
4. **Exploit-check shared library code first:** a one-line bug in a widely used helper reaches many callers. CVE-2026-64563 was a state-reset bug in rhashtable where callers trusted object pointers returned by a table walk. It gave stable LPE on Linux and on Android with SELinux enforcing. [897c1c6b0f49846c-vuln]

## Variant hypotheses (checks to run)
- In other kernel container libraries (rbtree, radix tree, XArray, list helpers), find walk or iterator APIs and check whether a resize, rehash or reset can happen mid-walk. Check whether callers use returned pointers without taking a reference or holding RCU. [897c1c6b0f49846c-vuln]
- List every rhashtable user and check which ones keep walk-returned pointers after the walk is stopped or restarted. [897c1c6b0f49846c-vuln]

## Pitfalls
- One source (news roundup). The MDASH heuristics and the subsystem list are not public, so the true-positive rate may not carry over to other tools. [897c1c6b0f49846c-vuln]
- When responding to an incident, assume kernel LPEs are paired with user-space persistence and artifact cleanup. See playbooks/exploited-cve-triage-and-secondhand-reports.md. [897c1c6b0f49846c-vuln]

## Sources
- 897c1c6b0f49846c-vuln: https://thehackernews.com/2026/11/threatsday-59-linux-kernel-bugs-falcon.html (Microsoft MDASH: 26,502 findings → 59 reports → 33 CVEs → 8 LPE exploits; rhashtable CVE-2026-64563)
