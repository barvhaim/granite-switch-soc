---
agent: cloud
version: 1
updated: '2026-12-15'
last_confirmed: '2026-12-15'
sources: 1
claims: 19
single_source_claims: 19
uncited_claims: 0
confidence: low
from_proposal: 20261205-170507.json
---

# SaaS BI platforms: cross-tenant query injection and credential-model abuse (LeakyLooker / Looker Studio)

## When it applies
- Unexpected BigQuery, Spanner, PostgreSQL or MySQL queries issued through Looker Studio, or unknown reports shared with or embedded for your users. [8609e2984921e7c9-cloud]
- Assessing any BI tool that runs live queries under **owner credentials** (0-click: anyone viewing a public or shared report runs queries as the owner) or **viewer credentials** (1-click: a victim opens the report and queries their own data under attacker-written SQL). [8609e2984921e7c9-cloud]

## Techniques (one source, Tenable; nine bugs, since fixed)
- `batchedDataV2` alias fields (normally simple strings like `qt_...`) were concatenated into BigQuery SQL. The filter replaced dots with underscores and stripped spaces. It was bypassed with `/**/` in place of spaces and `CHR(46)`/`CONCAT()` to build dots at runtime, which enabled cross-project references. [8609e2984921e7c9-cloud]
- NATIVE_DIMENSION calculated fields blocked SELECT and FROM by keyword. `SEL/**/ECT` and `FR/**/OM` got past the filter, and BigQuery scripting (`DECLARE`, `BEGIN...END`, `WHILE`) looped over `INFORMATION_SCHEMA.COLUMNS` to dump every table. [8609e2984921e7c9-cloud]
- Edited `createBlockDatasource`/`publishDatasource` requests could point a report at a victim's project the attacker could not view. [8609e2984921e7c9-cloud]
- Copy Report kept JDBC credentials, so the new owner could run Custom Query against the victim's database without re-entering credentials. [8609e2984921e7c9-cloud]
- Blind exfiltration through the attacker's own logs: the victim's query read the attacker's public tables `exfil-a`…`exfil-9` one character at a time, and the order of entries in the attacker's audit log spelled out the data. No data moves directly, so DLP sees nothing. [8609e2984921e7c9-cloud]
- Delivery: share the report with "Notify" unchecked, or embed it on an attacker site. [8609e2984921e7c9-cloud]

## Investigation path
1. Inventory reports and data sources: owner-credential vs viewer-credential sources, public or link-shared reports, embeds. [8609e2984921e7c9-cloud]
2. Query BigQuery Data Access logs (`jobservice.insert`, `protoPayload.request.query`) for `CHR(46)`, `/**/` splitting keywords, `INFORMATION_SCHEMA.COLUMNS`, `DECLARE...WHILE`, and references to external projects or `exfil`-style tables. Data Access logging must be enabled. [8609e2984921e7c9-cloud]
3. Look for jobs in your projects that read tables in projects you don't own, especially many tiny reads in a row (the character-by-character side channel). [8609e2984921e7c9-cloud]
4. Check data sources that reference projects outside the report owner's org, and copies of reports followed within minutes by Custom Query on JDBC sources. [8609e2984921e7c9-cloud]
5. Rotate DB credentials stored in Looker Studio data sources; review who shared what with your users. [8609e2984921e7c9-cloud]

## Research path (what I missed)
- Load a report with a proxy running and look for request fields that end up in SQL (`batchedDataV2` aliases). [8609e2984921e7c9-cloud]
- Probe with dots and spaces to learn what the filter does, then build bypasses: comments, then runtime string building. [8609e2984921e7c9-cloud]
- Test Copy/Clone for credentials that carry over, and edit data-source creation requests to point at other tenants. [8609e2984921e7c9-cloud]

## Pitfalls
- Baseline: victim BigQuery jobs should never touch an outside party's public tables. [8609e2984921e7c9-cloud]
- The card's Looker Studio audit field names (`datastudio.googleapis.com`, `bigQueryConfig.projectId`) are reconstructed; check them against the real schema. [8609e2984921e7c9-cloud]
- The same owner/viewer credential pattern probably exists in other BI SaaS (Tableau Cloud, Power BI). That is an open question, not a confirmed finding. [8609e2984921e7c9-cloud]

## Sources
- 8609e2984921e7c9-cloud: https://www.tenable.com/blog/leakylooker-google-cloud-looker-studio-vulnerabilities
