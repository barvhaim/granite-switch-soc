---
agent: threat
version: 1
updated: '2026-12-15'
last_confirmed: '2026-12-15'
sources: 1
claims: 19
single_source_claims: 17
uncited_claims: 2
confidence: low
from_proposal: 20261205-163503.json
---

# Exposed infostealer-log and PII-aggregation databases (third-party research discovery)

## When it applies
- You (or a researcher) find an unauthenticated database or Elasticsearch cluster full of credentials, cookies, session tokens or national-ID data that you do not own. This is a research/disclosure case, not a breach investigation of your own estate: you can't probe the owner's infrastructure, only describe what is exposed and get it closed. [2feeb07774c07891]

## Triage signals
- Folder/index naming by country (e.g. a "US" folder among thousands) suggests collection segmentation or buyer packaging. One case had ~2B login records across 8,471 folders. [2feeb07774c07891]
- Record mixes beyond user/password, such as login URLs, browser cookies, session tokens, saved app credentials, device/OS info, autofill and crypto-wallet data, point to infostealer logs rather than a breach dump. [2feeb07774c07891]
- Per-victim profile documents (~400,000 in that case) structured like stealer output. [2feeb07774c07891]
- Many indices linking national IDs, phones, school enrollment, telecom, payment and business registrations point to an illicit identity-lookup service (1.64B records, 99 indices, 840M distinct Chinese national IDs in the second case). [2feeb07774c07891]

## Investigation path
1. **Map the structure first:** count folders/indices, records and size; note naming conventions (country, date, campaign). [2feeb07774c07891]
2. **Catalogue record types/fields** and rank harm: session tokens and cookies (immediate account access without MFA) above passwords. [2feeb07774c07891]
3. **Decide the origin from document structure:** stealer log layout and victim-profiling fields vs aggregation of institutional sources. Try to name the stealer family from log layout (not done in the card; open gap). [2feeb07774c07891]
4. **Estimate exposure window** from Shodan/Censys history of when the host first appeared unauthenticated (hunter suggestion). [2feeb07774c07891]
5. **Attempt owner identification** from metadata and hosting; if it fails, notify the hosting provider and record time to restriction (several days here). [2feeb07774c07891]
6. **Monitor during the investigation.** The Elasticsearch server went offline, apparently after a ransomware/destructive attack; assume other copies exist and will surface in markets. [2feeb07774c07891]
7. **Feed defence:** hunt your own users' domains in the data where lawful, and on endpoints hunt non-browser processes reading Login Data/cookies.sqlite/key4.db followed by outbound connections. [2feeb07774c07891]

## Detection ideas
- Internet-scan queries: no auth + very large record counts + field names like password, session_token, cookie, national_id, wallet + country/date folder names. [2feeb07774c07891]
- Endpoint: browser credential-store access by Office children, script interpreters or binaries in temp/downloads, after baselining password managers. [2feeb07774c07891]

## Pitfalls
- An offline database is not destroyed data. [2feeb07774c07891]
- Record counts include duplicates; report distinct identities where possible. [2feeb07774c07891]
- Two exposures reported together may be unrelated; don't merge them without infrastructure evidence. [2feeb07774c07891]

## Open questions
- Which stealer families populated the 2B-record set; how long was it exposed and who else accessed it; how many US residents?
- Who ran the Chinese lookup service and for which customers?

## Sources
- 2feeb07774c07891-threat: https://www.malwarebytes.com/blog/data-breaches/2026/11/two-exposed-databases-held-over-3-5-billion-records
