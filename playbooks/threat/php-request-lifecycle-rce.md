---
agent: threat
version: 1
updated: '2026-12-15'
last_confirmed: '2026-12-15'
sources: 1
claims: 45
single_source_claims: 18
uncited_claims: 27
confidence: low
from_proposal: 20261209-112710.json
---

# PHP request-lifecycle RCE: worker state corruption and OOM exploitation

## When it applies
- PHP web applications running on Apache mod_php or PHP-FPM where CVE-2026-109618 or CVE-2026-109619 are present.
- Investigations of PHP RCE vulnerabilities involving worker lifecycle bugs, out-of-memory conditions during request processing, or stale worker state reuse across requests.
- Security assessments of PHP deployments where version-based detection flags vulnerable versions but exploitation depends on SAPI, application code paths, and runtime configuration.

## Triage signals
- PHP version below fixed thresholds: 8.2.35, 8.3.36, 8.4.27, or 8.5.12 (note: OS vendor backports may retain old version strings). [44c1166157fe2c30]
- Application logs showing repeated warnings around upload handling, session processing, shutdown hooks, or fatal errors during request lifecycle phases. [44c1166157fe2c30]
- HTTP version banners that do not match package manager or container runtime PHP versions (discrepancy indicates backported patches or version spoofing). [44c1166157fe2c30]
- Deployment context: Apache mod_php (CVE-2026-109618 confirmed), PHP-FPM (exploitation depends on worker pool configuration and application code paths). [44c1166157fe2c30]
- Application code using file inclusion, deserialization, session handling, session serialization format mixing (php vs php_serialize vs php_binary), or upload progress tracking. [44c1166157fe2c30]

## Investigation path
1. **When a PHP version is flagged as vulnerable, immediately check deployment context.** Version banners alone do not confirm exploitability. Query package manager records (apt, yum, dnf) and vendor security notices to detect backported patches that retain old version strings. Check HTTP Server header, PHP-FPM status pages, and container runtime (docker exec php -r "echo PHP_VERSION;") for version discrepancies. [44c1166157fe2c30]
2. **Identify the SAPI in use.** CVE-2026-109618 (OOM during request shutdown) is confirmed in Apache mod_php deployments; check httpd.conf or apache2.conf for `LoadModule php_module`. PHP-FPM exploitation requires additional analysis of application code paths. [44c1166157fe2c30]
3. **Audit application code for CVE-2026-109619 (stale worker state) exploitation primitives.** Look for:
   - File inclusion, deserialization, or session handling functions that allocate request-owned memory.
   - Session serialization format mixing (php, php_serialize, php_binary) across different application routes or handlers—data written by one format may be misinterpreted by another if session storage is shared.
   - Upload progress tracking or session variables referencing memory allocated during request startup.
   - Stale state exploitation requires that producer and consumer operations land on the same worker process, so check PHP-FPM worker pool configuration (pm.max_children, pm.start_servers) to assess likelihood of state reuse.
   [44c1166157fe2c30]
4. **Review application logs for CVE-2026-109618 (OOM during shutdown) indicators.** Search for:
   - Fatal errors or warnings during request shutdown phase.
   - Out-of-memory errors during parsing, deserialization, or upload handling.
   - Allocation loops before validation steps that could exhaust memory.
   - Shutdown handlers (register_shutdown_function) that dereference global or worker-scoped pointers without null checks.
   [44c1166157fe2c30]
5. **For memory exhaustion primitives, check whether OOM during parsing or deserialization leaves partially initialized structures that cleanup code dereferences.** Look for:
   - Allocation loops before validation.
   - Cleanup handlers that assume allocations succeeded and do not null-check before dereferencing.
   - Global or worker-scoped pointers to request-owned memory that persist after request shutdown.
   [44c1166157fe2c30]
6. **Test exploitation in a local lab before confirming production risk.** Set up a Docker container matching the production PHP version, SAPI, and application code. Use passive fingerprinting (PHP2Shell detect.py or similar) to confirm version classification, but validate RCE with observable command execution, file writes, or network callbacks—public PoC tools reporting version thresholds do not prove RCE. [44c1166157fe2c30]
7. **Hunt for variants in other stacks.** To find CVE-2026-109618/109619-class bugs in Python WSGI or Ruby Rack, audit request-phase transitions (startup → script → shutdown) for incomplete cleanup after allocation failure or premature exit, and check whether different serialization formats are used in different parts of the same application (data written by one handler may be misinterpreted by another if shared). [44c1166157fe2c30]

## Detection ideas
- Version-based detection: flag PHP versions below 8.2.35, 8.3.36, 8.4.27, or 8.5.12 where package manager records and vendor notices do not confirm backported patches. [44c1166157fe2c30]
- Application log patterns: repeated warnings around upload handling, session processing, shutdown hooks, or fatal errors during request lifecycle phases. [44c1166157fe2c30]
- HTTP version banner discrepancies: HTTP Server header version does not match package manager or container runtime PHP version. [44c1166157fe2c30]
- OOM during request shutdown: fatal errors or out-of-memory errors during parsing, deserialization, or cleanup phases. [44c1166157fe2c30]

## Response checks
- Patch to PHP 8.2.35, 8.3.36, 8.4.27, or 8.5.12 or later, confirming patch application via package manager and runtime version checks (not just HTTP banners).
- If patching is delayed, assess deployment context: Apache mod_php is higher risk for CVE-2026-109618; PHP-FPM exploitation depends on application code paths.
- Review application code for session serialization format mixing and memory allocation patterns that could expose stale worker state or OOM paths.
- For PHP-FPM deployments, reduce worker pool size (pm.max_children) temporarily to decrease likelihood of stale state reuse across requests while patching.
- Bind lab/test services to loopback only and use disposable containers when researching PHP exploitation.

## Pitfalls
- Version banners alone do not confirm exploitability. OS vendors backport security fixes while retaining old version strings; always check package manager records and vendor security notices, not just HTTP banners. [44c1166157fe2c30]
- Public PoC tools reporting version thresholds or starting exploit chains do not prove RCE; validate with observable command execution, file writes, or network callbacks before confirming successful exploitation. [44c1166157fe2c30]
- CVE-2026-109619 stale worker state exploitation requires that producer and consumer operations land on the same worker process; this depends on PHP-FPM configuration and request routing, so lab results may not reproduce in production. [44c1166157fe2c30]
- Application logs may not contain observable exploitation artifacts if the vulnerability is triggered silently; absence of warnings does not prove non-exploitability. [44c1166157fe2c30]
- Session serialization format confusion (php vs php_serialize vs php_binary) is a subtle exploitation primitive; do not assume all session handlers use the same format without code audit. [44c1166157fe2c30]

## Open questions
- What specific application code, configuration, or SAPI conditions are required for each of the five exploit chains (A-E) described in external Substack reports?
- How reliably can stale worker state exploitation (CVE-2026-109619) be triggered across different PHP-FPM configurations and application routes?
- What observable artifacts (logs, telemetry) indicate attempted or successful exploitation of PHP2Shell vulnerabilities in production environments?
- How do OS vendor backports affect version-based fingerprinting accuracy, and what package-level checks can supplement HTTP banner detection?
- What is the timeline and scope of in-the-wild exploitation for CVE-2026-109618 and CVE-2026-109619?

## Sources
- 44c1166157fe2c30-threat: https://infosecwriteups.com/testing-php2shell-in-local-php-lab-15496b51972a?source=rss----7b722bfd1b8d---4
