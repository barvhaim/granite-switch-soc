---
agent: webapp
version: 4
updated: '2026-12-15'
last_confirmed: '2026-12-15'
sources: 4
claims: 141
single_source_claims: 81
uncited_claims: 60
confidence: low
from_proposal: 20261201-110512.json
---

# API Parameter Discovery via ProtoJson Fuzzing, Type Confusion, and Time-Based Blind SQLi

Google APIs and other protobuf-based services can leak their entire parameter schema through deliberate type confusion errors and ProtoJson array fuzzing. By sending requests with wrong parameter types or arrays of sequential integers with `Content-Type: application/json+protobuf`, the server reveals all possible parameters, their types, and positions in the protobuf schema—enabling discovery of hidden parameters like `includeSuspended` that bypass access controls or leak sensitive identifiers. Additionally, public API endpoints accepting user input (SSNs, usernames, IDs) may be vulnerable to time-based blind SQL injection using heavy-query techniques that create measurable timing oracles without visible error messages.

## When this applies

- Google APIs (YouTube, Cloud Platform, Firebase, Android)
- Any API supporting ProtoJson format (application/json+protobuf)
- APIs with detailed error messages about parameter types
- REST APIs with protobuf backend serialization
- Services with discovery documents at `/$discovery/rest`
- Multi-step APIs where one endpoint leaks IDs consumed by another
- GraphQL APIs with custom directives for signing or authorization
- Public-facing API endpoints accepting personal identifiers (SSN, username, email, account ID)
- Unauthenticated registration and password reset flows with database lookups

## Triage signals

- API accepts `Content-Type: application/json+protobuf` header
- Error messages reveal expected parameter types and names
- API endpoints have URL patterns like `/v1/`, `/youtubei/v1/`, `/api/v2/`
- Discovery documents accessible or partially blocked
- APIs with hidden or undocumented parameters in JavaScript/documentation gaps
- Response headers indicating protobuf backend (e.g., `x-goog-api-format-version`)
- GraphQL endpoints with custom directives (e.g., `@Signature`, `@Auth`)
- Public endpoints accepting SSN, username, or ID parameters for validation/lookup
- Endpoints with timing differences >5 seconds for different input values
- API paths containing `/api/public/` suggesting unauthenticated access

## Investigation path

### Test type confusion for parameter disclosure

1. Identify a known API endpoint and parameter (e.g., `browseId` on YouTube API) [46fe61aad935ffb2]
2. Send request with deliberately wrong type (integer instead of string, string instead of array) [46fe61aad935ffb2]
3. Observe error response for parameter name, expected type, and position hints
4. Repeat for each discovered parameter to map the entire schema
5. Example:
   ```json
   POST /youtubei/v1/browse
   {"browseId": 12345}
   ```
   Error reveals: `expected string, got integer at field 'browseId'`

### Test ProtoJson array fuzzing for full schema leak

1. Change `Content-Type` to `application/json+protobuf` [46fe61aad935ffb2]
2. Send array of sequential integers as parameter values:
   ```json
   POST /youtubei/v1/endpoint
   Content-Type: application/json+protobuf
   
   {"param1": [1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16,17,18,19,20,21,22,23,24,25,26,27,28,29,30]}
   ```
3. Server attempts to deserialize integers into protobuf fields and returns detailed error listing all fields, types, and positions [46fe61aad935ffb2]
4. Extract complete parameter schema including hidden/undocumented parameters from error response
5. Build automated tool to dump schemas for any endpoint systematically [46fe61aad935ffb2]

### Enumerate hidden parameters from leaked schemas

1. Compare discovered parameters against public API documentation [46fe61aad935ffb2]
2. Identify undocumented parameters like `criticalRead`, `includeSuspended`, `internalOnly`
3. Test each hidden parameter with boolean and enumeration values:
   ```json
   {"includeSuspended": true}
   {"criticalRead": true}
   {"showHidden": 1}
   ```
4. Observe response differences: leaked data, bypassed access controls, additional fields

### Test time-based blind SQL injection on identifier parameters

1. On public API endpoints accepting SSN, username, or ID parameters, inject basic SQL payloads [bca7bc40ecff946d-webapp]
2. Test with false condition: `'1 OR 1=2--'` and measure response time [bca7bc40ecff946d-webapp]
3. Test with true condition: `'1 OR 1=1--'` and measure response time [bca7bc40ecff946d-webapp]
4. If true condition takes significantly longer (e.g., 10 seconds vs 100ms), timing oracle exists [bca7bc40ecff946d-webapp]
5. Run sqlmap with `-level 5 -risk 3` flags to test heavy-query payloads [bca7bc40ecff946d-webapp]
6. For IBM DB2 backends, test Cartesian product payload:
   ```sql
   SELECT COUNT(*) FROM (SELECT COUNT(*) FROM SYSIBM.SYSTABLES AS T1, SYSIBM.SYSTABLES AS T2, SYSIBM.SYSTABLES AS T3)
   ```
7. Confirm consistent 30-second delays for true conditions vs instant responses for false [bca7bc40ecff946d-webapp]

### Extract data via time-based oracle

1. Build script using `SUBSTR()` and `CASE` statements to extract data character-by-character [bca7bc40ecff946d-webapp]
2. For IBM DB2, example payload to extract database name:
   ```sql
   ' OR (CASE WHEN SUBSTR(CURRENT SERVER, 1, 1) = 'D' THEN
       (SELECT COUNT(*) FROM SYSIBM.SYSTABLES T1, SYSIBM.SYSTABLES T2, SYSIBM.SYSTABLES T3)
   ELSE 0 END) > 0 --
   ```
3. Measure response time: 30-second delay indicates correct character, instant response indicates incorrect [bca7bc40ecff946d-webapp]
4. Iterate through each character position and test all alphanumeric characters [bca7bc40ecff946d-webapp]
5. Successfully extract database name, table names, or column values via time oracle [bca7bc40ecff946d-webapp]

### Chain parameter discovery with API privilege escalation

1. Use hidden parameters to leak identifiers or references (IVP Content Owner IDs, tenant IDs, internal UUIDs) [46fe61aad935ffb2]
2. Research what other APIs accept those identifier types [46fe61aad935ffb2]
3. Test if the leaked IDs can be used without proper authorization checks in related APIs
4. Example: `includeSuspended: true` leaked `externalContentOwnerId` → `contentOwners.list` API returned `conflictNotificationEmail` [46fe61aad935ffb2]
5. Document the full chain: Parameter discovery → ID leakage → Cross-API unauthorized access

### Test for multiple vulnerable endpoints with same pattern

1. After finding SQL injection in one endpoint, search for other endpoints with same parameter name pattern [bca7bc40ecff946d-webapp]
2. Example: if `/api/public/member` has vulnerable `ssn` parameter, test `/api/public/selfResetPwd` for same field [bca7bc40ecff946d-webapp]
3. Separate code paths may require independent patches; report each vulnerable endpoint [bca7bc40ecff946d-webapp]

### Bypass discovery document access restrictions

1. Attempt `GET /$discovery/rest` on API base URL [46fe61aad935ffb2]
2. If blocked with 405 Method Not Allowed, test HTTP method override headers:
   ```
   POST /$discovery/rest
   X-Http-Method-Override: GET
   ```
   or
   ```
   X-HTTP-Method: GET
   X-Method-Override: GET
   ```
3. Successfully retrieved discovery document may directly reveal hidden parameters without fuzzing [46fe61aad935ffb2]
4. Compare discovered parameters from fuzzing vs. discovery document for completeness

### Test API Explorer for privileged access

1. If direct API calls return 403 with your credentials, test via Google API Explorer [46fe61aad935ffb2]
2. API Explorer may have pre-authorized client credentials bypassing custom GCP project restrictions
3. For APIs requiring specific account features (monetization, Content Manager status), test with qualifying accounts via Explorer
4. Document which APIs are only accessible through Explorer vs. custom applications [46fe61aad935ffb2]

### Test GraphQL directive overloading for DoS

1. On GraphQL APIs with custom directives for security (signing, authorization), test if multiple identical directives are accepted [697eb7ce2807e1bb]
2. Add escalating numbers of directives to query:
   ```graphql
   query @Signature @Signature @Signature { ... }
   ```
3. Measure response times with 10, 100, 1000, 10000 directives [697eb7ce2807e1bb]
4. Each directive may trigger validation processing without signing themselves, causing linear time increase [697eb7ce2807e1bb]
5. 1 million directives caused 109 second hangs in one case - exploitable DoS condition [697eb7ce2807e1bb]

## Common vulnerable patterns

- **Type confusion disclosure**: Sending wrong types triggers detailed error messages revealing parameter names and types
- **ProtoJson schema leak**: Array fuzzing with `application/json+protobuf` dumps entire field structure [46fe61aad935ffb2]
- **Hidden parameters**: Undocumented parameters like `includeSuspended` bypass access controls or leak IDs [46fe61aad935ffb2]
- **Cross-API chaining**: Leaked IDs from one endpoint accepted by privileged endpoints without authorization [46fe61aad935ffb2]
- **Method override bypass**: `X-Http-Method-Override` header bypasses ESPv2 GET blocks on discovery endpoints [46fe61aad935ffb2]
- **GraphQL directive overloading**: Custom directives repeated thousands of times cause linear processing time increase, enabling DoS [697eb7ce2807e1bb]
- **Time-based blind SQL injection**: Heavy-query payloads create measurable delays (30 seconds) for true conditions vs instant responses for false [bca7bc40ecff946d-webapp]
- **Unprotected public APIs**: Endpoints under `/api/public/` may lack proper input sanitization despite accepting sensitive identifiers [bca7bc40ecff946d-webapp]

## Proof of impact

- **Hidden parameter access**: Show data or features accessible only with undocumented parameters
- **Cross-tenant data access**: Demonstrate accessing other users' data via leaked IDs and chained APIs [46fe61aad935ffb2]
- **Privilege escalation**: Show low-privilege account accessing admin-only APIs via discovered parameters
- **Schema completeness**: Document all discovered parameters vs. public documentation gaps
- **Multi-step chain**: Map full attack path from parameter discovery → ID leak → unauthorized API access [46fe61aad935ffb2]
- **Denial of Service**: Demonstrate measurable performance degradation with escalating directive counts [697eb7ce2807e1bb]
- **Data exfiltration via time oracle**: Show successful character-by-character extraction of database name or sensitive data [bca7bc40ecff946d-webapp]
- **Multiple vulnerable endpoints**: Document all endpoints with same vulnerability pattern requiring separate patches [bca7bc40ecff946d-webapp]

## Detection ideas

- Alert on requests with `Content-Type: application/json+protobuf` from unusual sources
- Monitor for repeated type mismatch errors from same client within short timeframe
- Flag requests with array payloads containing sequential integers to multiple endpoints
- Detect `X-Http-Method-Override` headers on endpoints typically blocking certain methods
- Log access to discovery documents and correlate with subsequent hidden parameter usage
- Alert when undocumented parameters appear in production API traffic
- Monitor GraphQL endpoints for queries containing excessive repeated directives (>100 of same directive type) [697eb7ce2807e1bb]
- Track response time correlation with directive count on GraphQL APIs [697eb7ce2807e1bb]
- Alert when database query execution time exceeds 5 seconds on user-input parameters, especially on public/unauthenticated endpoints [bca7bc40ecff946d-webapp]
- Detect SQL queries containing SYSIBM.SYSTABLES joins or references to system catalogs originating from user input [bca7bc40ecff946d-webapp]
- Flag repeated requests to same endpoint with incrementing SUBSTR positions or character iteration patterns indicating data extraction [bca7bc40ecff946d-webapp]

## Pitfalls

- Not all APIs return detailed error messages; some sanitize type errors to generic responses
- ProtoJson format may not be supported by all protobuf-based APIs; verify before extensive testing
- Some hidden parameters may be feature flags without security impact; focus on access control bypasses
- API Explorer may rate-limit or log extensive testing; use cautiously and within program scope
- Discovery documents may be intentionally restricted; don't treat bypassing 405 as a separate vulnerability unless it enables substantive access
- Cross-API chaining requires both endpoints to be in scope; verify program boundaries before reporting
- GraphQL directive overloading timing windows may vary; require multiple measurements to rule out network jitter [697eb7ce2807e1bb]
- Time-based blind SQL injection requires statistical timing samples; network latency can cause false positives [bca7bc40ecff896d-webapp]
- Heavy-query payloads may be blocked by WAF or database query governors; test incrementally [bca7bc40ecff946d-webapp]
- Some databases don't have SYSIBM.SYSTABLES; research database-specific heavy-query techniques [bca7bc40ecff946d-webapp]
- Data extraction via time oracle is slow (minutes to hours for full strings); demonstrate with small samples in PoC [bca7bc40ecff946d-webapp]

## Related techniques

- GraphQL introspection for schema discovery
- REST API fuzzing and wordlist-based parameter discovery
- IDOR/BOLA via leaked identifiers
- JWT claims manipulation for privilege escalation
- API versioning bugs (v1 vs v2 authorization differences)
- GraphQL batching and nested query attacks
- Classic SQL injection with visible error messages or in-band data retrieval
- NoSQL injection for similar timing-based attacks

## Takeaways

- On any protobuf-based API, try sending requests with `Content-Type: application/json+protobuf` and an array of sequential integers like `[1,2,3,...,30]` to leak the entire parameter schema in error messages [46fe61aad935ffb2]
- When API error messages reveal expected parameter types, systematically send wrong types for each parameter to discover the complete request structure and hidden fields [46fe61aad935ffb2]
- Build or look for tools that automate parameter discovery from error messages—manual testing misses hidden parameters that only appear in full schema dumps [46fe61aad935ffb2]
- When you discover a parameter that leaks an ID or reference (Content Owner ID, tenant ID, UUID), research whether that ID type has its own API endpoints that might accept it without proper authorization [46fe61aad935ffb2]
- If a GET endpoint returns 405 Method Not Allowed, try POST with `X-Http-Method-Override: GET` or similar headers (`X-HTTP-Method`, `X-Method-Override`) to bypass overly simplistic firewall rules [46fe61aad935ffb2]
- Google API Explorer can sometimes access APIs that custom GCP projects cannot—if you get authorization errors with your own credentials, test the same call through the official API Explorer with a qualifying account [46fe61aad935ffb2]
- Discovery documents at `/$discovery/rest` can reveal hidden parameters directly; always check both ProtoJson fuzzing and discovery documents as complementary techniques [46fe61aad935ffb2]
- On multi-step access control bugs, map out which API calls require which privilege levels—a lower-privileged account with one specific feature (like YouTube monetization) might unlock access to an entire privileged API surface [46fe61aad935ffb2]
- On GraphQL endpoints with custom directives for security (signing, auth), test if multiple identical directives are accepted - they may each trigger validation creating a DoS multiplier even if query structure is locked [697eb7ce2807e1bb]
- On public API endpoints accepting SSN, username, or account ID parameters for lookup/validation, always test for blind SQL injection even if no error messages appear—measure response times with true vs false condition payloads [bca7bc40ecff946d-webapp]
- For blind SQLi where basic payloads get filtered or return no visible differences, run sqlmap with `-level 5 -risk 3` to unlock heavy-query time-based techniques using Cartesian products on system tables [bca7bc40ecff946d-webapp]
- On IBM DB2 backends, the specific heavy-query syntax is `SELECT COUNT(*) FROM (SELECT COUNT(*) FROM SYSIBM.SYSTABLES AS T1, SYSIBM.SYSTABLES AS T2, SYSIBM.SYSTABLES AS T3)`—use this exact Cartesian join structure to reliably hit 30-second delays [bca7bc40ecff946d-webapp]
- After finding SQL injection in one API endpoint, search for other endpoints with the same parameter name pattern (if `/api/public/member` has vulnerable `ssn`, test `/api/public/selfResetPwd`)—separate code paths may pay separately [bca7bc40ecff946d-webapp]
- To extract data via time-based blind SQLi on DB2, use `SUBSTR(CURRENT SERVER, position, 1)` with `CASE` statements wrapped in heavy queries to create true/false time oracles, then iterate character-by-character [bca7bc40ecff946d-webapp]

## Real-world cases

- YouTube Creator Email Leak (Google VRP): ProtoJson array fuzzing discovered hidden `includeSuspended` parameter in `/youtubei/v1/creator/get_creator_channels`, which leaked IVP Content Owner IDs. These IDs could be used with `contentOwners.list` API (accessible only via API Explorer) to retrieve creator conflict notification emails—the email addresses channels had when monetized. HTTP method override via `X-Http-Method-Override: GET` bypassed ESPv2 block on discovery document. $20,000 bounty across two awards. [46fe61aad935ffb2]
- Google Cloud Console GraphQL DoS (Google VRP): @Signature directive overloading on cloudconsole-pa.clients6.google.com GraphQL endpoint. Adding 1 million @Signature directives to billing queries caused 109 second response times. Each directive triggered validation processing without signing themselves. Part of $50,000 total bounty for multiple findings. [697eb7ce2807e1bb]
- Georgia DHS Child Support Services portal (dcssportal.ga.gov): POST `/api/public/member` endpoint accepted `ssn` parameter with time-based blind SQL injection in IBM DB2 backend. Heavy-query Cartesian product on SYSIBM.SYSTABLES created 30-second delays for true conditions vs 100ms for false. Data exfiltration proven by extracting database name 'DBP5' character-by-character using SUBSTR() and CASE statements. Separate vulnerable endpoint at `/api/public/selfResetPwd` required independent remediation. $45,000 total bounty for two SQL injection findings ($25k + $20k). [bca7bc40ecff946d-webapp]

## Open questions

- Why does the YouTube API return detailed debug information including parameter schemas in production error responses? [46fe61aad935ffb2]
- What other YouTube API endpoints have hidden parameters discoverable via req2proto that might expose sensitive data? [46fe61aad935ffb2]
- Are there other Google APIs beyond YouTube that exhibit the same ProtoJson parameter leakage behavior? [46fe61aad935ffb2]
- Why was the ESPv2 rule configured to block GET but not validate X-Http-Method-Override headers? [46fe61aad935ffb2]
- What other sensitive fields can be accessed through IVP Content Owner accounts that aren't documented? [46fe61aad935ffb2]
- Can the same ProtoJson fuzzing technique work on other Google services using InnerTube or similar protobuf-based APIs? [46fe61aad935ffb2]
- What was the actual hardcoded sentence used as the GraphQL signing key? [697eb7ce2807e1bb]
- Were there other Google services using the same vulnerable signature mechanism? [697eb7ce2807e1bb]
- Did the directive overloading affect other GraphQL endpoints beyond the Billing service tested? [697eb7ce2807e1bb]
- What additional sensitive data beyond database names could be extracted from the Georgia DHS DB2 backend via the time-based oracle? [bca7bc40ecff946d-webapp]
- Were there other API endpoints beyond `/member` and `/selfResetPwd` with vulnerable SSN parameters on the same platform? [bca7bc40ecff946d-webapp]
- What specific WAF or query governor protections were bypassed by the heavy-query Cartesian join technique? [bca7bc40ecff946d-webapp]

## Sources

- [46fe61aad935ffb2](https://brutecat.com/articles/youtube-creator-emails)
- [697eb7ce2807e1bb](https://www.landh.tech/blog/20240304-google-hack-50000/)
- [bca7bc40ecff946d-webapp](https://infosecwriteups.com/the-devil-went-down-to-georgia-how-i-made-60k-hacking-the-dhs-5401fe833c58)
