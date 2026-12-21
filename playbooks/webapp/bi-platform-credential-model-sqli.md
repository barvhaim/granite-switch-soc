---
agent: webapp
version: 1
updated: '2026-12-15'
last_confirmed: '2026-12-15'
sources: 1
claims: 18
single_source_claims: 18
uncited_claims: 0
confidence: low
from_proposal: 20261129-130940.json
---

# BI Platform Credential Models and Query Injection

BI and reporting tools (Looker Studio and similar) run queries against customers' databases using either the report owner's credentials or the viewer's. User-controlled aliases, calculated fields and data-source parameters that end up in backend SQL become cross-tenant injection points. All claims here come from one source [8609e2984921e7c9].

## When this applies

- Reports that can be shared or made public and are backed by warehouses or JDBC databases [8609e2984921e7c9]
- Platforms offering both "owner credentials" and "viewer credentials" data sources [8609e2984921e7c9]

## Triage signals

- Report-load requests (Looker: `batchedDataV2`) carrying column aliases or field expressions [8609e2984921e7c9]
- Calculated fields that accept native SQL (Looker: NATIVE_DIMENSION) [8609e2984921e7c9]
- Copy/clone report features [8609e2984921e7c9]
- Data-source creation requests that name the project/dataset/table (Looker: `createBlockDatasource`, `publishDatasource`) [8609e2984921e7c9]

## Investigation path

1. Proxy a report load in your own test tenant. Find aliases or field names in the request and check your own warehouse job logs to see whether they appear verbatim in the executed SQL [8609e2984921e7c9]
2. Probe the input filters with harmless characters and record what gets rewritten or stripped. Check whether comments or string functions get past the filter while the engine still accepts the query [8609e2984921e7c9]
3. Treat each credential mode as its own attack surface. Owner-credential public reports mean server-side, 0-click impact on the owner's project. Viewer-credential reports mean 1-click, running as whoever opens the report [8609e2984921e7c9]
4. Clone a report you own whose data source uses a JDBC connector, then check whether the copy keeps the stored credentials and allows custom queries [8609e2984921e7c9]
5. Replay data-source creation with identifiers for a second test tenant you control. Check whether the server accepts a connection your UI user can't make [8609e2984921e7c9]
6. Prove impact against your own second tenant only, with a read of a marker value. When output is blocked, a minimal side-channel is enough (e.g., the victim's query touches a public object you own and the access shows up in your logs) [8609e2984921e7c9]

## Detection ideas

- Warehouse job logs with comment-split keywords or character-code functions in BI-originated queries [8609e2984921e7c9]
- Single jobs referencing many external public tables [8609e2984921e7c9]
- A copied report that immediately runs custom queries on inherited credentials [8609e2984921e7c9]

## Pitfalls

- Test only against tenants you own. Never point a report at a real customer's project [8609e2984921e7c9]
- Keyword blocklists in the UI are not the same as parameterisation. Confirm in the engine logs, not the UI [8609e2984921e7c9]

## Real-world cases

- LeakyLooker (Tenable): nine cross-tenant Looker Studio flaws, including alias SQLi on owner credentials, NATIVE_DIMENSION filter bypass, JDBC credential persistence on copy, and data-source parameter tampering; all patched, payout not stated [8609e2984921e7c9]

## Sources

- [8609e2984921e7c9](https://www.tenable.com/blog/leakylooker-google-cloud-looker-studio-vulnerabilities)
