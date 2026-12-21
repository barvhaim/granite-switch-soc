---
agent: vuln
version: 7
updated: '2026-12-15'
last_confirmed: '2026-12-15'
sources: 3
claims: 31
single_source_claims: 19
uncited_claims: 4
confidence: medium
from_proposal: 20261205-221340.json
---

# PHP core runtime memory safety: OOM cleanup and worker state reuse

## When it applies
- Reviewing PHP request lifecycle, cleanup and worker code (FPM, mod_php, php-cgi) [94038dc2cb0714ac-vuln]
- Triaging PHP2Shell (CVE-2026-109618 / CVE-2026-109619) exposure [44c1166157fe2c30-vuln]
- Hunting the same class in other persistent-worker runtimes [94038dc2cb0714ac-vuln, 44c1166157fe2c30-vuln]

## Root cause pattern
1. **CVE-2026-109618**: running out of memory during request setup leaves structures half-initialised, and shutdown/cleanup code then treats them as valid. Confirmed RCE on Apache mod_php [94038dc2cb0714ac-vuln, dbd6b47d4a3410b2-vuln, 44c1166157fe2c30-vuln].
2. **CVE-2026-109619**: request-owned state survives in a persistent worker after its memory is freed [94038dc2cb0714ac-vuln, dbd6b47d4a3410b2-vuln].
Both are reachable through RFC 1867 multipart parsing before any user script runs [94038dc2cb0714ac-vuln]. Fixed in 8.5.12 / 8.4.27 / 8.3.36 / 8.2.35 [94038dc2cb0714ac-vuln].

## Triage: version is only the first sort
1. Fingerprint the version from the HTTP banner, then confirm it from inside the host or container (docker exec, PHP_VERSION) [44c1166157fe2c30-vuln].
2. Build a loopback-only Docker lab with the last vulnerable and first fixed images (e.g. 8.4.26 and 8.4.27) to check that your detector flips correctly [44c1166157fe2c30-vuln].
3. Then check what actually decides exploitability [44c1166157fe2c30-vuln]:
   - Which SAPI runs. mod_php keeps the worker alive after a request-startup failure; FPM exits on startup failure.
   - Whether multipart parsing and session.upload_progress are enabled.
   - Whether the app has file-inclusion or deserialization paths.
   - Whether two requests can land on the same worker.
4. For cross-request bugs, map the request that leaves the bad state and the request that later reads it separately, then prove both can reach the same worker. Routing and configuration matter [44c1166157fe2c30-vuln].
5. Starting a public PoC tool (e.g. it reaches stage 1 of 8) is not confirmation. Run it to a verified effect in the lab [44c1166157fe2c30-vuln].

## Investigation path (root cause and variants)
1. Map request-scope state across the boundary between request N and request N+1 [94038dc2cb0714ac-vuln, dbd6b47d4a3410b2-vuln].
2. Audit the dtor, free, shutdown and cleanup paths against every allocation that can fail. Look for allocation loops that run before validation, and shutdown handlers that don't null-check [94038dc2cb0714ac-vuln, 44c1166157fe2c30-vuln].
3. Multipart test cases: deeply nested bracket names, more than 128 headers per part, chunked encoding with a large body, malformed PHPSESSID values [94038dc2cb0714ac-vuln].
4. session.upload_progress is a reliable trigger for 109619 [dbd6b47d4a3410b2-vuln].
5. Test mod_php first [dbd6b47d4a3410b2-vuln, 44c1166157fe2c30-vuln].
6. Amplify memory use to reach the OOM path [94038dc2cb0714ac-vuln].
7. Check the patches and WAF rules against evasions: a comma before boundary=, chunked encoding [94038dc2cb0714ac-vuln].
8. Session serializer mismatch (php vs php_serialize vs php_binary) across parts of one app is a further hypothesis [44c1166157fe2c30-vuln].

## Variant hypotheses
- Sibling body parsers in PHP (JSON, XML, urlencoded) [94038dc2cb0714ac-vuln]
- Python WSGI, Ruby Rack and Node cluster workers: incomplete cleanup after allocation failure or early exit [94038dc2cb0714ac-vuln, 44c1166157fe2c30-vuln]
- Other SAPIs: php-cgi, FrankenPHP, LiteSpeed [dbd6b47d4a3410b2-vuln]

## Detection ideas
- Multipart requests to routes that don't take uploads, matched with regex (?i)^[ ]*multipart/form-data([ ,;]|$) [94038dc2cb0714ac-vuln]
- Chunked POSTs with large bodies; field names with 8+ nesting levels; more than 128 headers in a part; PHPSESSID values outside [A-Za-z0-9,-]{22,256} [94038dc2cb0714ac-vuln]
- Requests to session upload-progress paths; shells spawned by PHP workers [dbd6b47d4a3410b2-vuln]

## Pitfalls
- Snapshot worker memory before a restart, or the heap evidence is lost [94038dc2cb0714ac-vuln].
- Workers are not fresh on each request [94038dc2cb0714ac-vuln, dbd6b47d4a3410b2-vuln].
- A banner may be hidden or spoofed; confirm the version from inside the host [44c1166157fe2c30-vuln].

## Sources
- 94038dc2cb0714ac-vuln: https://cloud.google.com/blog/products/identity-security/responding-to-core-php-vulnerabilities-cve-2026-109618-cve-2026-109619
- dbd6b47d4a3410b2-vuln: https://blog.sucuri.net/2026/10/critical-php-security-update-two-rce-flaws-cve-2026-109618-cve-2026-109619.html
- 44c1166157fe2c30-vuln: https://infosecwriteups.com/testing-php2shell-in-local-php-lab-15496b51972a
