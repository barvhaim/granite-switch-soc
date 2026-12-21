---
agent: threat
version: 1
updated: '2026-12-15'
last_confirmed: '2026-12-15'
sources: 1
claims: 37
single_source_claims: 28
uncited_claims: 9
confidence: low
from_proposal: 20261130-034043.json
---

# Ransomware ecosystem market analysis: victim counting, brand emergence, and payment trends

## When it applies
- Strategic threat intelligence reporting on ransomware trends over time (quarterly, annual).
- Investigations requiring ecosystem-level context: Is a new ransomware brand part of a larger fragmentation trend? Are payment demands increasing or decreasing?
- Prioritization decisions: Should we invest in defenses against top-10 groups or prepare for long-tail brand proliferation?
- Financial impact modeling: What ransom amounts are organizations actually paying vs. refusing?
- Attribution clustering when a historically prolific group shows sustained decline (LockBit Q3 2026 example).

## Triage signals
- Quarterly or monthly victim counts published on ransomware data leak sites exceeding prior records (Q3 2026: 2,830 victims, highest on record). [1ed36d436a9db086]
- Market share concentration falling below 50% for top-10 groups, indicating ecosystem fragmentation. [1ed36d436a9db086]
- Divergence between average and median ransom payments (Q3 2026: average fell 45% to ~$1M, median increased 167% to $400k). [1ed36d436a9db086]
- Rapid brand emergence (42 new ransomware brands in one quarter) or sustained decline of historically prolific groups (LockBit falling out of top 10). [1ed36d436a9db086]
- Public refusals of ransom demands by high-profile victims (government, critical infrastructure, enterprise) within the same quarter. [1ed36d436a9db086]

## Investigation path
1. **Set up automated data leak site (DLS) monitoring across 100+ active ransomware brands.** Deploy scrapers or use commercial feeds to collect victim names, publication dates, and attribution (which brand claimed the victim). Track monthly and quarterly victim counts. This is the primary open-source method for ecosystem-level intelligence. [1ed36d436a9db086]

2. **Calculate top-10 market share each quarter.** Count total victims, count victims attributed to each brand, rank by victim count, sum top-10 victims, divide by total. When top-10 share falls below 50%, the ecosystem is fragmenting—expect increased investigation overhead as long-tail groups proliferate. Q3 2026 was the first quarter where top-10 groups held less than half of all victims. [1ed36d436a9db086]

3. **Track brand emergence by comparing quarter-over-quarter new entrants and first-time victim claims.** For each quarter, count: (a) brands active in Qₙ but not Qₙ₋₁ (new entrants); (b) brands claiming their first victim in Qₙ (first-time claims). Q3 2026: 117 active brands, 51 had not claimed victims in Q2, 42 made first observed claims in Q3. High emergence rates indicate low barriers to entry or affiliate program expansion. [1ed36d436a9db086]

4. **Monitor monthly victim counts for top groups to detect leadership changes and decline patterns.** When a historically prolific group (LockBit) shows consecutive quarterly declines and falls out of top 10, investigate whether law enforcement action, infrastructure disruption, or operator turnover caused the shift. This informs predictions about infrastructure reuse and rebranding. [1ed36d436a9db086]

5. **Collect ransom payment data from blockchain analysis, victim interviews, law enforcement sharing, or insurance claims.** Calculate both average and median payments each quarter. Divergence between the two signals different payment dynamics: (a) average drops + median rises = large organizations refusing high demands while routine mid-tier payments normalize higher; (b) both drop = ecosystem-wide payment pressure; (c) both rise = escalating extortion success. Q3 2026 showed 45% drop in average but 167% increase in median. [1ed36d436a9db086]

6. **Track public refusals of ransom demands by major organizations as leading indicators of payment trend changes.** When multiple high-profile victims (government, critical infrastructure, enterprise) refuse in the same quarter (Q3 2026 examples: Stadler Rail, Berlin state government, Manchester Airports Group), expect downward pressure on average payments in subsequent quarters. Build a refusal database: victim name, sector, date, ransom demand (if known), public statement. [1ed36d436a9db086]

7. **Monitor inter-group conflicts and rivalries for operational security disclosures.** When one ransomware group breaches another's leak site (Q3 2026: ShinyHunters reportedly breached Clop's DLS, demanded apology and payment), collect: (a) defacement screenshots, (b) disclosed infrastructure (C2, panel locations, operator handles), (c) exposed operational procedures. Inter-group conflict can reveal infrastructure and identities not visible in victim-side investigations. [1ed36d436a9db086]

8. **Correlate brand lineage and rebranding timelines.** When a new brand emerges with similar victim targeting, TTPs, or payment demands as a declined or disrupted brand, check for: (a) infrastructure overlap (IP ranges, certificates, hosting providers); (b) affiliate migration announcements on underground forums; (c) code/config similarities. Document rebrand chains (e.g., Royal → BlackSuit in June 2023) to maintain attribution continuity. [1ed36d436a9db086]

## Detection ideas
This playbook focuses on strategic intelligence collection, not operational detection. Detection ideas are ecosystem-level alerts for intelligence teams:

- **Brand emergence alert:** When >40 new ransomware brands claim first victims in one quarter, flag as high-fragmentation period requiring expanded DLS monitoring coverage. [1ed36d436a9db086]

- **Top-10 concentration alert:** When top-10 market share falls below 50%, alert intelligence teams to expect increased long-tail investigation workload. [1ed36d436a9db086]

- **Payment divergence alert:** When average ransom payment drops >30% while median increases >100% in same quarter, flag as indicator of large-organization refusal trend requiring policy review. [1ed36d436a9db086]

- **Group decline alert:** When a historically top-5 group falls out of top 10 for two consecutive quarters, trigger investigation into law enforcement action, infrastructure disruption, or affiliate defection. [1ed36d436a9db086]

## Response checks
This playbook is strategic intelligence, not incident response. Response checks are organizational actions based on trend analysis:

- When ecosystem fragmentation crosses 50% long-tail threshold, expand DLS monitoring coverage to 150+ brands and allocate additional analyst hours for attribution triage.
- When average payments drop while medians rise, review ransom payment policy and prepare communications strategy for high-profile refusal scenarios.
- When a top group shows sustained decline, hunt for infrastructure reuse in emerging brands and update detection rules to catch rebranded operations.
- When inter-group conflicts expose infrastructure or procedures, immediately pivot technical investigations to disclosed IOCs and TTPs.

## Pitfalls
- DLS victim counts represent published claims, not all attacks. Groups may attack without publishing, negotiate without publishing, or publish only after payment failure. Treat DLS counts as lower bounds, not complete census. [1ed36d436a9db086]
- Payment data sources vary widely in coverage and reliability. Blockchain analysis captures only cryptocurrency payments; insurance claims miss uninsured victims; victim interviews are voluntary and selective. Disclose methodology and confidence intervals when reporting payment trends. [1ed36d436a9db086]
- Brand counting methodology affects fragmentation metrics. If you count rebrands as separate brands (e.g., Royal and BlackSuit as two brands instead of one lineage), you will overstate fragmentation. Document clustering rules (when do you consider two brands to be the same operation?). [1ed36d436a9db086]
- Inter-group conflict claims ('ShinyHunters reportedly breached Clop') may be disinformation or marketing. Require screenshots, IOCs, or independent confirmation before treating as intelligence. [1ed36d436a9db086]
- Public refusals are biased toward large, visible organizations with strong public relations capabilities. Small/medium businesses may refuse payments at similar rates but without public statements, skewing refusal tracking toward enterprises. [1ed36d436a9db086]
- Market share and emergence metrics require consistent longitudinal data collection. If you start monitoring new DLS feeds mid-year, your 'new brand' counts will be inflated. Maintain consistent monitoring scope or adjust metrics for coverage changes. [1ed36d436a9db086]

## Open questions
- What is Check Point Research's methodology for tracking ransomware payments? The report cites specific average and median payment figures but does not disclose whether this comes from blockchain analysis, victim interviews, law enforcement sharing, or insurance claims. [1ed36d436a9db086]
- How are the 117 ransomware brands distinguished from rebrands or affiliates of existing operations? The report counts 42 first-time brands in Q3 but does not explain clustering methodology. [1ed36d436a9db086]
- What caused LockBit's sustained decline throughout 2026? The report notes the fall but provides no attribution to law enforcement disruption, affiliate defection, or technical countermeasures. [1ed36d436a9db086]
- What evidence links ShinyHunters to the Clop leak site breach? The report states ShinyHunters 'reportedly' breached Clop but provides no IOCs, screenshots, or source for this claim. [1ed36d436a9db086]
- Which payment data points are included in the average vs median calculation? If the dataset includes only known payments or all victim claims affects interpretation of the 45% drop in averages. [1ed36d436a9db086]

## Sources
- 1ed36d436a9db086-threat: https://research.checkpoint.com/2026/the-state-of-ransomware-q3-2026/