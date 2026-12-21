---
agent: hunter
version: 5
updated: '2026-12-15'
last_confirmed: '2026-12-15'
sources: 5
claims: 102
single_source_claims: 62
uncited_claims: 34
confidence: medium
from_proposal: 20261209-120315.json
---

# Bug bounty / pentest web and API vulnerability patterns (SQLi, IDOR, RCE, auth bypass, XSS)

## When it applies
- You are conducting exposure hunting or vulnerability assessment on web applications and APIs, looking for common vulnerability classes that appear in bug bounty disclosures [8ed1fe6e6ce5db3b].
- Starting points: unauthenticated public endpoints (ArcGIS, GraphQL, API gateways), identity providers (Keycloak, SAML), third-party integrations (Box, payment APIs), and content management systems with user-controllable input reflected in HTML or JavaScript contexts [8ed1fe6e6ce5db3b][3bdb29aa36114d20][b5ddc19fc45f8372][67800ec9d9912a79].
- Distinct from incident response: this is proactive testing, not triaging alerts or investigating compromise [8ed1fe6e6ce5db3b].

## Vulnerability patterns and test methodology

### Unauthenticated SQL injection in API parameters
- **Pattern**: API endpoints with analytics, query, or filter parameters that accept expressions or WHERE clauses without sanitization [8ed1fe6e6ce5db3b].
- **Example**: ArcGIS `queryAnalytic` endpoint's `analyticWhere` parameter accepts arbitrary PostgreSQL expressions; test with time-based (`pg_sleep(5)`) and boolean-based blind SQLi (`AND 1=1` vs `AND 1=2`) [8ed1fe6e6ce5db3b].
- **Escalation check**: If SQLi confirmed, test database role privileges with `INSERT`, `UPDATE`, `DELETE`, `TRUNCATE`, `CREATE` statements to assess impact [8ed1fe6e6ce5db3b].
- **Another variant**: Email check endpoints that build SQL queries from user input (Oracle Trek TrekWS email check API had unauthenticated Oracle SQLi) [8ed1fe6e6ce5db3b].

### Cross-tenant access via GraphQL API (IDOR)
- **Pattern**: GraphQL mutations with parameters referencing other tenants' resources (IDs, foreign keys) where the API does not validate tenant ownership [8ed1fe6e6ce5db3b].
- **Example**: Settle payment platform's `updateReceivableInvoice` mutation accepted `payerLocalBusinessId` field without checking if the authenticated user's tenant owns that ID. Result: retrieval of other tenants' bank account numbers, routing numbers, beneficiary details [8ed1fe6e6ce5db3b].
- **Test method**: Authenticate as Tenant A user, submit mutation with `payerLocalBusinessId` belonging to Tenant B, check if query returns Tenant B data or if the reference persists in subsequent queries [8ed1fe6e6ce5db3b].
- **Hunt in logs**: Correlate mutation variables (JSON payloads) with authenticated actor's tenant ID; flag any mismatch [8ed1fe6e6ce5db3b].

### Keycloak authentication note reuse (account takeover, CVE-2026-18963)
- **Pattern**: Password reset flows that use authentication notes (temporary session state) which can be reused to bypass email verification [8ed1fe6e6ce5db3b].
- **Example**: NASA SMCE Keycloak instance allowed unauthenticated attacker to reuse stale authentication note from an earlier password reset step to set a new password on any account, including admins, without owning the email [8ed1fe6e6ce5db3b].
- **Impact**: Extends to federated downstream services; if Keycloak is an IdP for multiple apps, compromise of one account grants access across the federation. Master realm compromise is possible [8ed1fe6e6ce5db3b].
- **Test method**: Initiate password reset for victim account, capture authentication note from API response, replay note in password-set request without completing email verification step [8ed1fe6e6ce5db3b].
- **Detection (if exploited)**: Keycloak audit logs showing `RESET_PASSWORD` event where `email_verification_bypassed: true` or authentication note reused across sessions within short timeframe [8ed1fe6e6ce5db3b].

### Stack buffer overflow to arbitrary file write (RCE)
- **Pattern**: API parameters with fixed-size buffers and unchecked `strncpy` or `sprintf` operations, where overflow can control adjacent stack variables (e.g., file paths) [8ed1fe6e6ce5db3b].
- **Example**: PSG continuum module's `SURFACE-TYPE` parameter had unbounded `strncpy` into 50-byte stack buffer, overflowing into adjacent `filelog` path buffer. By controlling NUL terminator position, attacker controls both file path and content written via unchecked `fprintf`, enabling PHP web shell upload to web-executable `graphs/` directory [8ed1fe6e6ce5db3b].
- **Test method**: Send oversized `SURFACE-TYPE` value (>50 bytes) via public API, observe if stack overflow occurs (crash, error message with stack trace), then craft payload to control file path and content [8ed1fe6e6ce5db3b].
- **Hunt**: Monitor for unusually long parameter values (>50 bytes) in API logs for the vulnerable endpoint, or alert on web shell file writes to web-executable directories from API service accounts [8ed1fe6e6ce5db3b].

### Path traversal via unsanitized directory parameters
- **Pattern**: File-access API endpoints with `exp`, `dir`, `path`, or `file` parameters that accept directory traversal sequences (`../`, `..%2f`) without validation [8ed1fe6e6ce5db3b].
- **Example**: Multiple NASA applications had path traversal via `exp` and `dir` parameters, enabling filesystem enumeration (`/etc/passwd`, `/home/`), user directory access, and infrastructure mapping. Some patches were bypassable via encoding [8ed1fe6e6ce5db3b].
- **Test method**: Inject `../`, URL-encoded variants (`..%2f`, `..%5c`), and absolute paths (`/etc/passwd`, `C:\\`) into file/directory parameters; check response for file contents or directory listings [8ed1fe6e6ce5db3b].
- **Hunt in logs**: Filter web logs for traversal sequences in query strings, especially in parameters named `exp`, `dir`, `path`, `file`; correlate with 200 responses to identify successful exploitation [8ed1fe6e6ce5db3b].

### Subdomain takeover via dangling CNAME records
- **Pattern**: Retired marketing, staging, or project subdomains with CNAME records pointing to deleted cloud hosting deployments (Vercel, Netlify, AWS S3, Azure) [8ed1fe6e6ce5db3b].
- **Example**: Settle's `capitalcalc.settle.com` and `embed.settle.com` had dangling CNAMEs pointing to deleted Vercel deployment. Attacker claims subdomain and provisions valid TLS certificate for phishing [8ed1fe6e6ce5db3b].
- **Hunt method**: Enumerate all subdomains from DNS zone files or passive DNS, resolve CNAME targets, test for 404 responses with cloud-provider-specific error messages ("The deployment could not be found" for Vercel, "NoSuchBucket" for S3), prioritize subdomains with valid HTTPS certificates (indicates hijack-ready state) [8ed1fe6e6ce5db3b].
- **Repeat monthly** for newly retired services [8ed1fe6e6ce5db3b].

### Cloud storage oversharing (Box, S3, Drive)
- **Pattern**: Publicly shared links to cloud storage folders containing PII, workforce data, or credentials, created without proper access controls [8ed1fe6e6ce5db3b].
- **Example**: NASA enterprise Box shared links exposed ~1,500+ workforce records (names, emails, participation metadata) for NASA personnel, defense contractors, and vendors via URLs following pattern `nasagov.app.box.com/s/<id>/file/<id>` with no authentication [8ed1fe6e6ce5db3b].
- **Hunt method**: Scan org-controlled shared link patterns (e.g., `<org>.app.box.com/s/`, `s3.amazonaws.com/<bucket>/`, `drive.google.com/file/d/`) for public access; flag files containing email addresses (regex for `@<domain>`), or folder counts >100 records [8ed1fe6e6ce5db3b].

### Stored XSS via script context breakout
- **Pattern**: User-controlled input reflected inside `<script>` blocks where quotes are escaped but the `</script>` closing tag is not, allowing script context breakout [3bdb29aa36114d20].
- **Example**: YouTube Gaming search_query parameter reflected in script context with double quotes escaped but `</` unescaped, enabling payload: `</script><script>confirm(document.domain)</script>` [3bdb29aa36114d20].
- **Test method**: Submit probe string containing `"'</` and inspect page source for all reflection points. Check each reflection for which characters are encoded (quotes, angle brackets, forward slash). Inject `</script><script>alert(1)</script>` where `</` is unescaped [3bdb29aa36114d20].
- **Detection**: Monitor for HTTP requests with `</script><script>` pattern in GET/POST parameters, especially search_query, q, query fields [3bdb29aa36114d20].

### Stored XSS via unsanitized URL fields accepting javascript: protocol
- **Pattern**: URL fields (homepage, website, profile links) that accept `javascript:` protocol without validation, stored and rendered as clickable links [b5ddc19fc45f8372][67800ec9d9912a79].
- **Example**: Google Workspace Connect (GWC) validated direct user input in post titles but failed to sanitize filenames imported from Google Drive; javascript: URLs in GitHub repository homepage fields executed when clicked [b5ddc19fc45f8372][67800ec9d9912a79].
- **Test method**: Create external resource (Google Drive file, GitHub repository) with `javascript:alert(document.domain)` as homepage/URL field, import/publish to target application, verify execution when link clicked [b5ddc19fc45f8372][67800ec9d9912a79].
- **Trust boundary lesson**: Applications often validate direct user input but fail to sanitize data from 'trusted' internal/partner applications (Google Drive → GWC, GitHub → WebComponents.org) [b5ddc19fc45f8372][67800ec9d9912a79].

### Open redirect to XSS via javascript: URI chaining
- **Pattern**: Open redirect parameters accepting arbitrary URLs without scheme validation, exploited by passing `javascript:` URI which executes in target domain context [73fc7fae9ab7da1a].
- **Example**: replicaexplorer.sidewalklabs.com redirect parameter accepted `javascript:alert(document.domain)` as destination, executing in Sidewalk Labs origin [73fc7fae9ab7da1a].
- **Test method**: Find redirect parameters (redirect, url, next, return, returnto, dest, destination, continue), inject `javascript:alert(document.domain)`, verify execution after redirect [73fc7fae9ab7da1a].
- **Detection**: Alert on redirect parameters containing `javascript:`, `data:`, `vbscript:` schemes; baseline legitimate redirect destinations first [73fc7fae9ab7da1a].

### OAuth code theft via XSS and same-origin iframe
- **Pattern**: XSS combined with OAuth flows where authorization codes appear in URL parameters on same-origin redirects, allowing iframe-based code extraction [67800ec9d9912a79].
- **Example**: WebComponents.org stored XSS via GitHub homepage field + OAuth code in redirect URL enabled attacker to create hidden iframe, extract code via `iframe.contentWindow.location.href`, POST to `/api/star/` to perform unauthorized actions [67800ec9d9912a79].
- **Test method**: Achieve XSS, create iframe pointing to OAuth URL, check if redirect brings authorization code to same origin, extract via contentWindow.location, test if code can be used for API authorization [67800ec9d9912a79].
- **Detection**: Hunt for iframe creation patterns matching OAuth flows (URL contains 'oauth' or 'authorize') followed by rapid API calls within seconds [67800ec9d9912a79].

## Detection ideas
- **Sigma SQL injection via analyticWhere parameter (web logs)**: Catches SQL keywords in `analyticWhere` parameter. High FP risk if legitimate analytics use SQL-like syntax; baseline normal query patterns first [8ed1fe6e6ce5db3b].
```sigma
title: Potential SQL Injection via analyticWhere Parameter in Web Logs
status: experimental
description: Detects suspicious SQL syntax in analyticWhere parameter commonly exploited in ArcGIS queryAnalytic endpoints
logsource:
  category: webserver
detection:
  selection:
    cs-uri-query|contains:
      - 'analyticWhere='
  sql_keywords:
    cs-uri-query|contains:
      - 'UNION SELECT'
      - 'pg_sleep('
      - ';DROP '
      - 'AND 1=1'
      - "' OR '1'='1"
      - 'WAITFOR DELAY'
  condition: selection and sql_keywords
falsepositives:
  - Legitimate analytic queries with complex WHERE clauses
level: high
```
- **Sigma path traversal via exp/dir parameters (web logs)**: Targets specific parameter names from NASA disclosures. Will break if attacker uses different parameter names or encoding [8ed1fe6e6ce5db3b].
```sigma
title: Path Traversal via exp or dir Parameters
status: experimental
description: Detects directory traversal attempts via exp or dir parameters in web requests
logsource:
  category: webserver
detection:
  selection_param:
    cs-uri-query|contains:
      - 'exp='
      - 'dir='
  selection_traversal:
    cs-uri-query|contains:
      - '../'
      - '..%2f'
      - '..\\'  
      - '..%5c'
      - '/etc/passwd'
      - '/home/'
      - 'C:\\'
  condition: selection_param and selection_traversal
falsepositives:
  - Legitimate file browsing applications
level: high
```
- **Sigma Keycloak password reset authentication note reuse (Keycloak audit logs)**: Requires Keycloak audit logs with authentication note tracking. Field names are inferred; actual log schema may differ [8ed1fe6e6ce5db3b].
```sigma
title: Keycloak Password Reset Authentication Note Reuse (CVE-2026-18963)
status: experimental
description: Detects potential exploitation of stale authentication note reuse in Keycloak password reset flow
logsource:
  product: keycloak
  service: authentication
detection:
  selection:
    event_type: 'RESET_PASSWORD'
    authentication_note_reused: true
    email_verification_bypassed: true
  timeframe: 5m
  condition: selection
falsepositives:
  - Unknown, likely none in patched versions
level: critical
```
- **KQL command injection in query strings (web logs)**: Catches shell metacharacters followed by common commands. FPs on legitimate APIs that accept expressions; baseline first [8ed1fe6e6ce5db3b].
```kql
// Command injection detection in web logs
W3CIISLog
| where csUriQuery contains "|"
    or csUriQuery contains ";"
    or csUriQuery contains "`"
    or csUriQuery contains "$("
    or csUriQuery matches regex @"[;&|`$]\s*(wget|curl|nc|bash|sh|python|perl|powershell)"
| where scStatus >= 200 and scStatus < 300
| project TimeGenerated, cIP, csMethod, csUriStem, csUriQuery, scStatus, csUserAgent
| extend Severity = "High"
```
- **Sigma stack buffer overflow via oversized SURFACE-TYPE (web logs)**: Triggers on parameter values exceeding 50 bytes. Requires full query string logging. Misses other overflow vectors [8ed1fe6e6ce5db3b].
```sigma
title: Stack Buffer Overflow Exploitation via Oversized SURFACE-TYPE Parameter
status: experimental
description: Detects abnormally large SURFACE-TYPE parameter values potentially exploiting PSG continuum module buffer overflow
logsource:
  category: webserver
detection:
  selection:
    cs-uri-query|contains: 'SURFACE-TYPE='
  filter_length:
    cs-uri-query|re: 'SURFACE-TYPE=.{51,}'
  condition: selection and filter_length
falsepositives:
  - Legitimate use cases with long surface type descriptors (unknown)
level: high
```
- **KQL GraphQL IDOR cross-tenant access (GraphQL audit logs)**: Requires GraphQL audit logs correlating mutation variables with authenticated actor tenant. Field names inferred [8ed1fe6e6ce5db3b].
```kql
// GraphQL IDOR detection for cross-tenant field access
GraphQLAuditLog
| where OperationName == "updateReceivableInvoice"
| where Variables contains "payerLocalBusinessId"
| extend ExtractedTenantId = extract(@"payerLocalBusinessId[\":\s]+(\w+)", 1, Variables)
| join kind=inner (
    AuthContext
    | project RequestId, ActorTenantId
) on RequestId
| where ExtractedTenantId != ActorTenantId
| project TimeGenerated, ActorTenantId, ExtractedTenantId, ClientIP, OperationName
| extend Severity = "Critical"
```
- **Heuristic subdomain takeover hunt (proactive)**: Requires DNS zone access or passive DNS database. Repeat monthly for newly retired services [8ed1fe6e6ce5db3b].
```heuristic
Hunt for dangling CNAME records:
1. Extract all subdomains from DNS zone files or passive DNS
2. Resolve CNAME targets
3. For Vercel targets (*.vercel-dns.com), attempt HTTP request
4. Flag 404 responses with 'The deployment could not be found' or similar Vercel error messages
5. Cross-reference with internal asset inventory to identify retired/orphaned projects
6. Prioritize subdomains with valid HTTPS certificates (indicates hijack-ready state)
```
- **Sigma script context XSS (web logs)**: Detects `</script><script>` pattern in HTTP requests, targeting script context breakout. High FP if legitimate queries contain script-like text [3bdb29aa36114d20].
```sigma
title: Script Context Breakout XSS Attempt
status: experimental
logsource:
  category: webserver
detection:
  selection:
    cs-uri-query|contains:
      - '</script><script>'
      - '%3C/script%3E%3Cscript%3E'
      - '</script>%3Cscript>'
  condition: selection
falsepositives:
  - Legitimate searches for JavaScript code
level: medium
```
- **Sigma javascript: protocol in URL parameters (web logs)**: Detects stored XSS via javascript: URLs. FP risk from legitimate documentation/teaching sites [b5ddc19fc45f8372][73fc7fae9ab7da1a].
```sigma
title: JavaScript Protocol in URL Parameters
status: experimental
logsource:
  category: webserver
detection:
  selection:
    cs-uri-query|contains:
      - 'javascript:'
      - 'data:text/html'
      - 'vbscript:'
  condition: selection
falsepositives:
  - Legitimate documentation containing code examples
level: medium
```
- **KQL OAuth code theft via iframe (browser telemetry)**: Requires browser telemetry with URL capture. FPs from legitimate OAuth integrations; baseline first [67800ec9d9912a79].
```kql
let oauth_patterns = dynamic(['code=', 'authorization_code', 'access_token']);
WebBrowserActivity
| where ActionType == 'IframeCreated' or ActionType == 'NavigationCommitted'
| where Url contains 'oauth' or Url contains 'authorize'
| where Url has_any (oauth_patterns)
| where InitiatorUrl != Url
| summarize IframeCount=count(), UniqueUrls=make_set(Url) by InitiatorUrl, DeviceId, InitiatingUser, bin(Timestamp, 5m)
| where IframeCount > 1
| where UniqueUrls has 'github.com'
```

## Pitfalls
- When testing SQL injection in API parameters, start with time-based blind techniques (`pg_sleep`, `WAITFOR DELAY`) because they work even when error messages are suppressed. Boolean-based (`AND 1=1` vs `AND 1=2`) works when response content differs [8ed1fe6e6ce5db3b].
- For IDOR detection in GraphQL, correlate mutation variables with authenticated actor's tenant ID—this requires GraphQL audit logs with parsed variables, which are not default in most setups. Enable variable logging before deploying detections [8ed1fe6e6ce5db3b].
- Buffer overflow exploitation via web parameters is detectable by monitoring parameter length, but you must know the buffer size (here 50 bytes for SURFACE-TYPE). Without source code or crash analysis, this is guesswork [8ed1fe6e6ce5db3b].
- Path traversal defenses are often bypassable via encoding (`..%2f`, `..%5c`). Always test multiple encodings and check if patches are incomplete [8ed1fe6e6ce5db3b].
- Subdomain takeover requires DNS zone access or passive DNS. Automate monthly scans because retired projects create dangling CNAMEs continuously. Prioritize marketing and staging subdomains (highest turnover) [8ed1fe6e6ce5db3b].
- Cloud storage oversharing (Box, S3, Drive) is best caught by scanning publicly shared links for PII or sensitive metadata. Automate checks of org-controlled patterns (`<org>.app.box.com/s/`) and alert on public access to files containing email addresses or workforce data [8ed1fe6e6ce5db3b].
- For Keycloak account takeover, detection requires audit logs tracking authentication note reuse across sessions. This is not enabled by default; configure Keycloak event logging before you can hunt for CVE-2026-18963 [8ed1fe6e6ce5db3b].
- Bug bounty reports often do not specify exact field names or request formats. Reconstruct detections from inferred schema and test against your environment before deploying [8ed1fe6e6ce5db3b].
- Script context XSS: check all reflection points individually—the same parameter may reflect multiple times with different encoding. The weakest one is your entry point [3bdb29aa36114d20].
- Stored XSS via URL fields: applications often validate direct user input but fail to sanitize data from 'trusted' sources (Google Drive, GitHub, partner APIs). Test cross-application data flows [b5ddc19fc45f8372].
- For OAuth code theft via XSS, detection requires JavaScript execution telemetry or CSP violation reports showing iframe access to contentWindow within seconds of iframe creation pointing to OAuth URLs [67800ec9d9912a79].

## Sources
- 8ed1fe6e6ce5db3b-hunter: https://bugcrowd.com/crowdstream#disclosures-2026-11-04-faa835a7
- 3bdb29aa36114d20-hunter: http://respectxss.blogspot.com/2015/10/xss-in-youtube-gaming.html
- b5ddc19fc45f8372-hunter: http://respectxss.blogspot.com/2016/02/stored-reflected-and-dom-xss-in-google.html
- 73fc7fae9ab7da1a-hunter: https://www.secjuice.com/google-hall-of-fame/
- 67800ec9d9912a79-hunter: https://websecblog.com/vulns/stored-xss-in-webcomponents-org/
