---
agent: vuln
version: 1
updated: '2026-12-15'
last_confirmed: '2026-12-15'
sources: 1
claims: 44
single_source_claims: 34
uncited_claims: 10
confidence: low
from_proposal: 20261120-093643.json
---

# SQL Injection in BI Platforms via User-Controlled Aliases and Calculated Fields

## When it applies
- Auditing business intelligence platforms (Looker Studio, Tableau, Power BI, Metabase) with user-controlled query construction
- Features allowing custom column names, calculated fields, native SQL expressions, or formula editors
- Multi-tenant SaaS BI platforms where users connect to their own databases but share the application layer
- Any system that concatenates user input into SQL queries without parameterization

## Root cause in one sentence
User-controlled strings (column aliases, calculated field expressions, custom dimensions) are concatenated directly into SQL queries sent to backend databases, bypassing input validation through filter evasion techniques (SQL comments, dynamic string construction, multi-statement blocks).

## How it was found
Tenable researchers discovered nine cross-tenant vulnerabilities in Google Looker Studio by intercepting batchedDataV2 endpoint traffic and observing that column alias parameters (qt_1spiqerwsd) were concatenated directly into BigQuery queries. They then systematically tested filter bypasses and explored both owner and viewer credential attack surfaces. [8609e2984921e7c9-vuln]

## Trust boundaries
- **User input → SQL query construction**: Column aliases, calculated fields, and custom dimensions from untrusted users should never be concatenated into SQL without parameterization. [8609e2984921e7c9-vuln]
- **Owner credentials vs viewer credentials**: BI platforms often have two credential models. Owner credentials enable 0-click server-side exploitation when reports are accessed; viewer credentials enable 1-click attacks where victims view attacker-created reports. [8609e2984921e7c9-vuln]
- **Report copy/clone operations**: When reports are copied, database credentials should NOT persist across tenant boundaries. The Looker Studio bug showed JDBC credentials surviving report cloning, allowing attackers to execute queries with the original owner's database access. [8609e2984921e7c9-vuln]

## Investigation path

### Finding SQL injection in column aliases and calculated fields
1. **Intercept BI platform network traffic during report load**: Use browser network inspector or proxy to capture API requests (batchedDataV2, query execution endpoints). Look for user-controlled parameters like column aliases, field names, or custom expressions in request bodies. [8609e2984921e7c9-vuln]

2. **Test basic SQL injection payloads**: Inject special characters (single quotes, semicolons, comment markers, UNION, SELECT) into column aliases and calculated fields via request body manipulation. Observe error messages or query behavior changes. [8609e2984921e7c9-vuln]

3. **Identify input filters**: Document what sanitization exists. In Looker Studio: dots (.) converted to underscores (_), spaces stripped. These filters often block obvious injection but can be bypassed. [8609e2984921e7c9-vuln]

4. **Bypass filters systematically**:
   - **SQL comments for whitespace**: Use `/**/` to replace spaces. Example: `SEL/**/ECT` bypasses keyword filters. SQL engines treat comments as whitespace; text-based validators don't. [8609e2984921e7c9-vuln]
   - **Dynamic string construction for character restrictions**: Use `CHR(46)` and `CONCAT()` to build restricted characters at execution time. Example: bypassing dot-to-underscore filter with `CONCAT('project', CHR(46), 'dataset', CHR(46), 'table')`. [8609e2984921e7c9-vuln]
   - **Multi-statement blocks**: Inject `BEGIN...END` blocks with loops and variable declarations to execute complex logic in a single calculated field. [8609e2984921e7c9-vuln]

5. **Test calculated field execution contexts**: Check if calculated fields (NATIVE_DIMENSION in Looker, similar features in other BI platforms) execute raw SQL on report load. Look for keyword filters (SELECT, FROM blocked) and test comment-based bypasses. [8609e2984921e7c9-vuln]

6. **Validate with actual query execution**: Confirm injection by observing the resulting database job. In BigQuery, check INFORMATION_SCHEMA.JOBS_BY_PROJECT for queries containing injection artifacts (CHR(), /**/, BEGIN blocks). [8609e2984921e7c9-vuln]

### Exploiting credential model vulnerabilities
7. **Test owner credential attack surface (0-click)**: Create a report with malicious calculated fields using your own data source. Share the report publicly or with a target. When the target accesses the report, the injected SQL executes with the owner's (your) credentials, accessing your database. This proves the injection exists but doesn't demonstrate cross-tenant impact yet. [8609e2984921e7c9-vuln]

8. **Test viewer credential attack surface (1-click)**: Intercept `createBlockDatasource` and `publishDatasource` HTTP requests when creating data sources. Modify project identifiers in requests to point at victim's BigQuery project. When the victim views your report, it executes queries against their own database using their credentials. [8609e2984921e7c9-vuln]

9. **Test credential persistence across clone operations**: Copy a report that uses JDBC data sources (PostgreSQL, MySQL). Check if the cloned data source retains original owner's database credentials. If yes, access the Custom Query feature in the cloned report to execute arbitrary CRUD operations without re-authentication. [8609e2984921e7c9-vuln]

### Blind exfiltration techniques
10. **When direct data exfiltration is blocked**: If you lack INSERT permissions or output mechanisms, use side-channel exfiltration:
    - **Access log analysis**: Create public tables in your own project (exfil-a, exfil-b, ..., exfil-9, exfil-0). Inject SELECT queries to these tables for each character of sensitive data. Monitor your project's access logs to see which tables the victim's jobs queried, reconstructing data character-by-character. [8609e2984921e7c9-vuln]
    - **Schema discovery first**: Use `INFORMATION_SCHEMA.COLUMNS` to enumerate all table and column names, then systematically query data using multi-statement scripts with WHILE loops. [8609e2984921e7c9-vuln]

## Variant hypotheses
- **Other BI platforms with calculated fields**: Test Tableau (calculated fields, custom SQL), Power BI (DAX expressions, custom SQL), Metabase (native queries), Redash (query parameters), and Superset (SQL Lab) for similar injection points in user-controlled expressions. [8609e2984921e7c9-vuln]

- **Other GCP-integrated services**: Search Google Workspace, Firebase, and other GCP services for user-controlled strings concatenated into SQL or BigQuery queries. Check for INFORMATION_SCHEMA access in user-controlled contexts and cross-project query capabilities. [8609e2984921e7c9-vuln]

- **Report sharing and templating features**: When one credential model (owner/viewer) is vulnerable, test all tenant-crossing operations: sharing, exporting, templating, embedding, and public links. Check if authentication material survives these boundaries. [8609e2984921e7c9-vuln]

- **Formula/expression editors in SaaS platforms**: Any feature allowing "custom formulas" or "calculated metrics" may execute in privileged contexts. Test financial platforms, analytics tools, and data pipelines for insufficient sandboxing. [8609e2984921e7c9-vuln]

## Detection ideas
- **Query log analysis for injection artifacts**: Monitor database query logs (BigQuery JOBS_BY_PROJECT, PostgreSQL pg_stat_statements, MySQL slow query log) for patterns indicating SQL injection:
  - `CHR(46)` and `CONCAT()` used together (dynamic dot construction)
  - `/**/SELECT` or `/**/FROM` (comment-obfuscated keywords)
  - `BEGIN...END` blocks with `DECLARE`, `WHILE`, and `INFORMATION_SCHEMA.COLUMNS` (multi-statement enumeration)
  - Queries to suspicious exfiltration tables (exfil-*, numbered/lettered table patterns) [8609e2984921e7c9-vuln]

- **Cross-tenant access pattern monitoring**: Alert on database jobs where the authenticated user accesses resources owned by a different tenant, especially if the access pattern shows systematic enumeration (many tables accessed sequentially). [8609e2984921e7c9-vuln]

- **Calculated field validation monitoring**: Track creation and modification of calculated fields containing raw SQL, especially those with multi-statement blocks or INFORMATION_SCHEMA queries. Flag fields created by users who later share reports publicly. [8609e2984921e7c9-vuln]

- **Credential persistence detection**: Monitor report copy operations where JDBC data source credentials are retained across tenant boundaries. Alert when cloned data sources execute queries without re-authentication. [8609e2984921e7c9-vuln]

## Pitfalls
- **Assuming parameterized queries prevent all injection**: Parameterization protects data values, but column names, table names, and SQL expressions are often built through concatenation. BI platforms must validate these structural elements separately. [8609e2984921e7c9-vuln]

- **Trusting client-side validation**: Validation in JavaScript or mobile apps can be bypassed by intercepting HTTP requests. Server-side query construction must validate inputs independently. [8609e2984921e7c9-vuln]

- **Overlooking comment-based filter bypasses**: Text-based keyword filters (blocking "SELECT", "FROM") fail when SQL comments are inserted between characters. Always test `SEL/**/ECT` and similar patterns. [8609e2984921e7c9-vuln]

- **Missing the distinction between owner and viewer credentials**: A bug affecting only owner credentials may seem low-impact ("you can only attack your own data"), but when combined with viewer credential manipulation, it enables cross-tenant attacks. Test both models. [8609e2984921e7c9-vuln]

## Takeaways
- When auditing BI platforms, test both credential models (owner vs viewer) as separate attack surfaces: owner credentials enable 0-click server-side exploitation when reports are accessed; viewer credentials enable 1-click attacks where victims view attacker-created reports and execute queries against their own databases. [8609e2984921e7c9-vuln]

- To bypass SQL injection filters in BI platforms, systematically test: (1) SQL comments (`/**/`) for whitespace and keyword obfuscation, (2) dynamic string construction (`CHR()`, `CONCAT()`) for character restrictions like dots or quotes, (3) multi-statement blocks (`BEGIN...END` with loops) for complex logic in single fields. [8609e2984921e7c9-vuln]

- In platforms with 'calculated field' or 'native SQL' features, check if they execute in privileged contexts without sandboxing: NATIVE_DIMENSION in Looker, custom SQL in Tableau, DAX in Power BI. These become RCE-equivalent when they allow INFORMATION_SCHEMA access or can write to attacker-controlled tables. [8609e2984921e7c9-vuln]

- For blind SQL exfiltration when INSERT is blocked, create public tables in your own tenant (exfil-a through exfil-z) and inject SELECT queries to them character-by-character. Monitor your tenant's access logs to see which tables the victim's jobs queried, reconstructing sensitive data from the log sequence. This works across any multi-tenant database platform with query logging. [8609e2984921e7c9-vuln]

- When analyzing credential persistence bugs, check all tenant-crossing operations (cloning, sharing, templating, exporting) for whether secrets (DB passwords, tokens, API keys) survive the boundary. The Looker Studio JDBC bug showed credentials persisting through report copy, allowing attackers to query with original owner's access. [8609e2984921e7c9-vuln]

- To find variants of BI platform SQL injection: (1) intercept query execution APIs (batchedDataV2, /query, /sql) and identify user-controlled parameters like column aliases, (2) test if structural query elements (table names, column names, SQL expressions) are concatenated vs parameterized, (3) check if report-sharing or data-source-connection endpoints allow cross-tenant resource manipulation via modified project IDs or dataset names. [8609e2984921e7c9-vuln]

## Sources
- 8609e2984921e7c9-vuln: https://www.tenable.com/blog/leakylooker-google-cloud-looker-studio-vulnerabilities (LeakyLooker: nine cross-tenant vulnerabilities in Google Looker Studio enabling SQL injection and database exfiltration via column aliases, calculated fields, and credential model abuse)