---
agent: vuln
version: 2
updated: '2026-12-15'
last_confirmed: '2026-12-15'
sources: 3
claims: 55
single_source_claims: 36
uncited_claims: 18
confidence: medium
from_proposal: 20261119-083848.json
---

# URL Parser Inconsistency in Domain Validation and postMessage Security

## When it applies
- Auditing domain whitelist checks in postMessage handlers, CORS validation, redirect targets, or authentication flows
- Reviewing regex-based URL parsing in JavaScript security boundaries
- Hunting for parser inconsistencies between application code and browser URL handling
- Investigating authentication bypass or cross-origin data leakage via URL manipulation
- Auditing path-based authorization that uses string matching on raw URL components

## Root cause pattern
Application code uses regex-based URL parsing or string matching to extract URL components for security decisions (domain whitelisting, postMessage target validation, CORS checks, path-based authorization). The parsing doesn't match browser URL parsing behavior, especially for special characters that terminate URL components. Attackers craft URLs that the validation code interprets as safe but browsers or routing logic interprets differently. [4e141b5c015c0282-vuln, 1fa78e431d5cef1f-vuln, ff481796da5d8d64-vuln]

**Domain validation bugs**: The backslash (\) character is a known discrepancy: browsers treat it as an authority terminator (equivalent to /), but many regexes only check for /, ?, and #. URLs like `https://attacker.com\victim.com` are parsed by browsers as attacker.com but by regex as ending in victim.com. [4e141b5c015c0282-vuln]

**Path-based authorization bugs**: Authorization code checks if raw RequestURI contains a privileged path using string matching (strings.Contains, indexOf) instead of checking the matched route/handler. Attackers inject the privileged path in query parameters or other URL components to bypass authorization while accessing different endpoints. [ff481796da5d8d64-vuln]

Other discrepancies involve parameter name/value confusion: when serviceName is used for authorization but serviceConfig.name is used for action execution, mismatched names enable confused deputy attacks. [1fa78e431d5cef1f-vuln]

Key indicators:
- Regex patterns with lookahead assertions defining URL component boundaries: `(?=[/#?]|$)`
- Domain validation checking if extracted authority ends with `.trusted.domain`
- postMessage handlers that validate origin or targetOrigin via string manipulation
- Authorization checks using strings.Contains() or similar on RequestURI, RawPath, or RawQuery
- Service/configuration APIs where identity field differs from action target field

## Investigation path

### URL parsing inconsistencies
1. **Identify regex-based URL parsing.** Search for regex patterns that extract URL components, especially those used in security decisions. Look for patterns like `/^(?:([^:/?#.]+):)?(?://(?:([^/?#]*)@)?([^/#?]*?)(?::([0-9]+))?(?=[/#?]|$))?/`. [4e141b5c015c0282-vuln]
2. **Fuzz authority terminators.** Write a character fuzzer that tests all printable ASCII characters to see which ones terminate the authority component in browsers (using URL() constructor) versus the regex. Focus on characters browsers treat as slashes or terminators but regex doesn't: backslash (\), at-sign (@), brackets ([, ]), colon (:) in specific positions. [4e141b5c015c0282-vuln]
3. **Test with crafted URLs.** Build URLs like `https://attacker.com\victim.com`, `https://attacker.com@victim.com`, `https://attacker.com[victim.com`, and verify:
   - What authority the regex extracts
   - What origin the browser assigns (via URL() constructor or actual navigation)
   - Whether the validation check passes (does regex see it as ending in victim.com?)
   - Whether the browser sends credentials or allows postMessage to attacker origin [4e141b5c015c0282-vuln]
4. **Check browser source code.** When fuzzing reveals discrepancies, confirm root cause in Chromium/Firefox source. Search for IsAuthorityTerminator, IsURLSlash, or similar functions to understand exact browser behavior. [4e141b5c015c0282-vuln]
5. **Map attack surface.** Identify everywhere the vulnerable URL parsing is used: postMessage target validation, redirect whitelist checks, CORS origin validation, OAuth redirect_uri checks, iframe src validation. Each is a potential exploit path. [4e141b5c015c0282-vuln]

### Path-based authorization inconsistencies
6. **Identify path-based authorization checks.** Search for authorization code that examines raw URL strings (RequestURI, RawPath, URL.Path combined with RawQuery) using string matching (strings.Contains, HasPrefix, indexOf, regex without anchors). [ff481796da5d8d64-vuln]
7. **Check if authorization uses raw URL vs. matched route.** Authorization should check the matched route/handler identifier, not the raw request string. If code checks `if strings.Contains(ctx.Request.URL.RequestURI(), '/admin/')`, test injection. [ff481796da5d8d64-vuln]
8. **Test path injection in query parameters.** For endpoints requiring path-based authorization, craft requests like:
   - `GET /public?param=/auth_service/api/v1/importer/ingest_tarball/`
   - `GET /public#/admin/privileged`
   - `GET /public/../admin/privileged`
   
   Check if authorization passes due to privileged path appearing in RequestURI. [ff481796da5d8d64-vuln]
9. **Check authorization on actual endpoint.** Verify that the attacker can access resources they shouldn't have permission for, not just that the authorization check passes. Test data retrieval, modification, or privileged operations. [ff481796da5d8d64-vuln]

### Service identity/configuration mismatches
10. **Identify split identity fields.** In APIs with configuration objects, check if one field is used for authorization (serviceName, userId, projectId) and another for action execution (serviceConfig.name, targetProject, resourceId). [1fa78e431d5cef1f-vuln]
11. **Test parameter override.** Craft requests with mismatched identity fields: set serviceName to attacker-controlled value and serviceConfig.name to victim service. Check if authorization uses serviceName but action executes on serviceConfig.name. [1fa78e431d5cef1f-vuln]
12. **Check for version/config-dependent validation.** Test whether validation logic changes based on version fields (configVersion, apiVersion). Fuzz boundary values (0, 1, 2, INT_MAX, INT_MAX+1, UINT_MAX) to find legacy code paths with missing checks. [1fa78e431d5cef1f-vuln]

### Reproduction and impact
13. **Build end-to-end exploit.** For postMessage bugs, create an attacker page with iframe and message listener. For API bugs, script the full request sequence showing authorization check passes but action affects victim resource. [4e141b5c015c0282-vuln, 1fa78e431d5cef1f-vuln, ff481796da5d8d64-vuln]

## Variant hypotheses
- **Other URL parsing contexts**: Check OAuth redirect_uri validation, Open Redirect filters, SSRF protections, DNS rebinding checks—anywhere application code validates URLs that browsers later navigate to. [4e141b5c015c0282-vuln]
- **Shared libraries**: When a bug is found in a common library (Google Closure, jQuery URL parsing, custom framework), search for all products using that library. Library bugs have exponential impact. [4e141b5c015c0282-vuln]
- **Other special characters**: Beyond backslash, test @ (credential separator), # (fragment delimiter in some contexts), [ and ] (IPv6 but also authority terminators in some parsers), and % (encoding). [4e141b5c015c0282-vuln]
- **Other authorization bypass points**: When path injection works for one endpoint, enumerate all authorization checks in the same service. Check if other privileged paths can be injected to access different resources. [ff481796da5d8d64-vuln]
- **Service management APIs**: When identity/config mismatches are found in one service management API (Google Service Management), check sibling APIs: IAM, billing, quota management, resource configuration. [1fa78e431d5cef1f-vuln]
- **Version-gated validation**: If configVersion or apiVersion influences validation, check all version-dependent code paths for missing security checks in legacy versions. [1fa78e431d5cef1f-vuln]

## Exploitation

### postMessage attack (Google Closure bug)
Attacker embeds victim page in iframe with URL parameter containing `https://attacker.com\victim.corp.google.com`. Victim page extracts domain via vulnerable regex, sees it ends in `.corp.google.com`, and sends sensitive data via postMessage to what it believes is a trusted origin. Browser delivers message to attacker.com. [4e141b5c015c0282-vuln]

### Path injection attack (LUCI AuthDB)
Attacker accesses restricted endpoint `/auth_service/api/v1/authdb/subscription/authorization` with query parameter containing privileged path: `?next=/auth_service/api/v1/importer/ingest_tarball/`. Authorization code checks `strings.Contains(RequestURI(), '/auth_service/api/v1/importer/ingest_tarball/')`, which passes because the path appears in the query string. Attacker retrieves full AuthDB containing user groups, IP allowlists, OAuth configs. [ff481796da5d8d64-vuln]

### Service impersonation attack (Google Service Management)
Attacker creates service with serviceName=attacker-service.appspot.com and serviceConfig.name=victim-service.appspot.com, using configVersion in range that bypasses validation. Authorization checks serviceName (attacker-owned), passes. Action executes on serviceConfig.name (victim service), enabling unauthorized service enable/disable or visibility label modification. [1fa78e431d5cef1f-vuln]

## Detection ideas
- **Static analysis**: Scan JavaScript for regex patterns with `(?=[/#?]|$)` or similar lookahead that defines URL component boundaries. Flag any that don't include backslash in the terminator set. [4e141b5c015c0282-vuln]
- **Runtime monitoring**: Log postMessage calls where targetOrigin extracted via regex doesn't match the actual message recipient origin from browser. [4e141b5c015c0282-vuln]
- **API request logging**: For service/resource management APIs, log when authorization field (serviceName, projectId) differs from action target field (serviceConfig.name, targetResource). Alert on enable/disable operations where fields don't match. [1fa78e431d5cef1f-vuln]
- **Path injection detection**: Monitor for API requests to privileged endpoints where URL query parameters or fragments contain path segments of other privileged endpoints (especially when authorization header is present but user lacks required group membership). [ff481796da5d8d64-vuln]
- **Authorization bypass correlation**: Alert on successful access to restricted resources immediately following failed authorization attempts from the same user, especially if RequestURI contains path segments of authorization-exempt endpoints. [ff481796da5d8d64-vuln]

## Pitfalls
- **Don't assume WHATWG URL Standard is universally implemented.** Different browsers and libraries have subtle differences. Always test against actual browser behavior, not just spec. [4e141b5c015c0282-vuln]
- **Regex-based URL parsing is fundamentally unreliable for security boundaries.** Use browser's native URL() constructor for validation when possible. [4e141b5c015c0282-vuln]
- **String matching on raw URLs is not authorization.** Authorization should check matched routes/handlers, not search for substrings in RequestURI. [ff481796da5d8d64-vuln]
- **Library-wide bugs have exponential impact.** A single regex in Google Closure affected nearly all Google products. When you find a library bug, prioritize it over application-specific bugs. [4e141b5c015c0282-vuln]
- **Version-gated validation is fragile.** Code that skips validation for certain version values will be bypassed by attackers who discover those values. All versions should have consistent security checks. [1fa78e431d5cef1f-vuln]

## Takeaways
- When analyzing domain/URL validation, always test for parsing discrepancies: write a character fuzzer to test what terminates URL components in actual browser parsers versus custom regex/string parsing logic. The backslash character is a known authority terminator in browsers but often missed in regex patterns. [4e141b5c015c0282-vuln]
- To find variants of URL parsing bugs: grep for regex patterns containing lookahead assertions like `(?=[/#?]|$)` that define URL component boundaries, then test them against browser URL() constructor with all printable ASCII as component separators. Focus on patterns that extract capture groups for authority/hostname validation. [4e141b5c015c0282-vuln]
- Authorization bypass via URL manipulation: when auditing authorization checks, look for strings.Contains(), indexOf(), or HasPrefix() on RequestURI/RawPath/RawQuery. Test privileged paths in query parameters (?x=/admin/), fragments (#/admin/), and double-path segments (/public/../admin/). [ff481796da5d8d64-vuln]
- In trust boundary code review, trace from HTTP request parsing to authorization decision. The vulnerable pattern is: raw URL string (RequestURI, RawPath) passed to substring matching without first validating it's the actual endpoint being accessed. The fix should check the matched route, not the raw request string. [ff481796da5d8d64-vuln]
- When you find a bug in a web application component, check if the vulnerable code is part of a shared library by: (1) searching for the same code patterns in other products from the same vendor, (2) looking for the code in public repositories of common libraries, (3) examining variable naming conventions that suggest library code. A single library bug can have organization-wide impact. [4e141b5c015c0282-vuln]
- Browser source code is accessible and valuable for root cause analysis: when browsers behave unexpectedly, search Chromium/Firefox source for relevant functions (like IsAuthorityTerminator, IsURLSlash) to confirm the exact implementation. This can convert fuzzing findings into understood, documented root causes. [4e141b5c015c0282-vuln]
- Regex-based URL parsing is fundamentally unreliable for security boundaries. To audit URL validation: compare the regex capture groups against WHATWG URL Standard and browser URL() constructor behavior, especially for authority termination, relative URL handling, and special scheme processing. [4e141b5c015c0282-vuln]
- When auditing multi-tenant service management systems, check for identity/configuration mismatches at trust boundaries—especially where one field is used for authorization and another for action execution. [1fa78e431d5cef1f-vuln]
- Integer overflow values (signed int max + 1 through unsigned int max) are high-value fuzzing targets for validation bypasses, particularly in version/config fields that may trigger legacy code paths. [1fa78e431d5cef1f-vuln]

## Sources
- 4e141b5c015c0282-vuln: https://bugs.xdavidhu.me/google/2020/03/08/the-unexpected-google-wide-domain-check-bypass/ (Google Closure library URL parsing regex, backslash authority terminator, postMessage domain validation bypass)
- 1fa78e431d5cef1f-vuln: https://www.ezequiel.tech/p/75k-google-services-mix-up.html (Google Service Management API, serviceName vs serviceConfig.name mismatch, configVersion integer overflow)
- ff481796da5d8d64-vuln: https://ndevtk.github.io/writeups/2024/08/02/chromiuminfra/ (Google Chromium LUCI AuthDB, strings.Contains() path injection in authorization check, RequestURI substring matching bypass)