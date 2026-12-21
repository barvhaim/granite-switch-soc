---
agent: threat
version: 1
updated: '2026-12-15'
last_confirmed: '2026-12-15'
sources: 3
claims: 83
single_source_claims: 33
uncited_claims: 32
confidence: medium
from_proposal: 20261114-034901.json
---

# PHP interpreter-level RCE via memory-safety flaws (PHP2Shell: CVE-2026-109618, CVE-2026-109619)

## When it applies
- Investigations of PHP web server compromises where application code is known to be secure but RCE occurred.
- Incident response to exploitation campaigns targeting WordPress, Drupal, Joomla, or other PHP applications during October 2026 or later.
- Assessment of PHP server exposure where endpoint security did not detect exploitation.
- Post-exploitation forensics where memory disclosure or credential theft occurred without file-based webshells.

## Triage signals
- HTTP POST requests with `multipart/form-data` content-type and `PHP_SESSION_UPLOAD_PROGRESS` parameters, especially unusual upload chunk sizes or sequences. [dbd6b47d4a3410b2, 684a5f3e60929bad, 38d544366d226f40]
- PHP worker process crashes, segmentation faults, or out-of-memory errors correlated with incoming HTTP requests. [dbd6b47d4a3410b2, 684a5f3e60929bad, 38d544366d226f40]
- PHP fatal error logs involving backtraces, OPcache operations, or session handling during October 20-21, 2026 or later. [684a5f3e60929bad, 38d544366d226f40]
- Set-Cookie response headers with `PHPSESSID` values exceeding normal session ID length (typical 26-32 chars; alert on >128 chars, high-confidence on >1KB). [684a5f3e60929bad]
- Unexpected child processes spawned from PHP worker processes (php-fpm, apache mod_php), or unusual outbound connections from PHP workers. [dbd6b47d4a3410b2, 684a5f3e60929bad, 38d544366d226f40]
- Web server logs showing HTTP 500 errors combined with PHP memory exhaustion indicators. [38d544366d226f40]
- Multiple rapid requests to the same endpoint with session upload-progress parameters within short time windows (rate >10 requests per 5 minutes, or >5 unique endpoints per source IP per 5 minutes). [dbd6b47d4a3410b2]

## Investigation path
1. **When you detect suspicious PHP exploitation activity, immediately verify the PHP version against patched versions.** CVE-2026-109618 and CVE-2026-109619 were patched on October 21, 2026 in PHP 8.5.12, 8.4.27, 8.3.36, 8.2.35. Emergency backports were released for PHP 7.4, 8.0, 8.1 despite being out of normal support. Unpatched PHP installations (especially end-of-life versions) are confirmed vulnerable to unauthenticated RCE. [dbd6b47d4a3410b2, 38d544366d226f40]

2. **Review PHP security advisories and technical vulnerability descriptions to understand the exploitation mechanism.** CVE-2026-109618: out-of-memory during request handling causes incomplete initialization of request data; PHP's cleanup process treats incomplete data as valid, causing memory corruption that can lead to RCE. CVE-2026-109619: PHP workers retain stale internal state—references to freed request memory—after memory release; subsequent requests to the same worker access stale information before reset, enabling use-after-free exploitation for information disclosure or RCE. Both affect PHP's core request handling, not application code, and impact all deployment modes (mod_php highest risk). [dbd6b47d4a3410b2, 684a5f3e60929bad, 38d544366d226f40]

3. **Analyze malicious request patterns in web server and WAF logs to identify exploitation attempts.** Look for:
   - HTTP POST requests with `multipart/form-data` and `PHP_SESSION_UPLOAD_PROGRESS` parameters
   - Requests with unusually large `Content-Length` values combined with incomplete request bodies (attempting to trigger OOM)
   - Multiple rapid requests to session upload-progress endpoints
   - Requests attempting to trigger out-of-memory conditions via large payloads
   - Traffic patterns showing validation phase (many `max_tokens=1` or zero-temperature requests from one key) followed by bulk exploitation
   [dbd6b47d4a3410b2, 684a5f3e60929bad, 38d544366d226f40]

4. **Hunt for exploitation timing using the leaked vulnerability window.** The vulnerability archive was first submitted to VirusTotal on October 21, 2026 at 02:29 UTC, hours before the scheduled 14:00 UTC patch release. Multiple active exploitation incidents were reported by hosting partners to Patchstack by 07:34 UTC October 21, before PHP security release at 13:52 UTC. Extend threat hunting lookback to October 20, 2026 or earlier to capture pre-patch exploitation. [38d544366d226f40]

5. **Examine PHP worker process behavior and error logs for runtime exploitation indicators:**
   - PHP process crashes or errors related to memory allocation failures, particularly involving session handlers or unserializers
   - Gaps or anomalies in PHP error logs (selective deletion may indicate anti-forensics)
   - Fatal errors involving backtraces, OPcache operations, or session handling
   - Segmentation faults or use-after-free crashes in PHP workers
   - PHP workers spawning unexpected child processes or making network connections inconsistent with application behavior
   [dbd6b47d4a3410b2, 684a5f3e60929bad, 38d544366d226f40]

6. **Investigate multiple exploitation paths beyond session upload-progress.** While session upload-progress is the most documented attack surface, CVE-2026-109619 has additional vectors:
   - **Session decoder use-after-free:** Stale session decoder bookkeeping after OOM; subsequent request to same worker dereferences freed memory, causing worker crash
   - **OPcache class-cache type confusion:** Bailout during class-cache slot allocation leaves stale class-cache pointer in shared memory; later reuse interprets attacker-controlled data as PHP internal structures, enabling arbitrary file read
   - **Stale session ID pointer:** Memory exhaustion during session handling allows attacker to influence subsequent memory allocation, crafting oversized strings that leak ~67KB of process memory via `PHPSESSID` response headers
   - **Fatal-error backtrace use-after-free:** Fatal error with backtrace enabled triggers use-after-free during backtrace generation, causing worker crash
   [684a5f3e60929bad, 38d544366d226f40]

7. **Assess memory disclosure and credential theft risk.** The memory disclosure path allows extraction of passwords, authentication tokens, API keys, and certificates from other requests processed by the same PHP worker. This is high-value even without RCE. Check:
   - Oversized `Set-Cookie: PHPSESSID` headers in response logs (normal 26-32 chars, >128 chars warrants investigation, >1KB is high-confidence indicator)
   - Credential rotation logs to identify which secrets were accessible from compromised worker memory
   - Adjacent requests processed by the same worker during the exposure window
   [684a5f3e60929bad, 38d544366d226f40]

8. **For confirmed exploitation, perform post-compromise artifact hunting:**
   - Scan for unfamiliar PHP files in web directories (webshells)
   - Check for unexpected scheduled tasks, cron jobs, or systemd timers
   - Identify unknown administrative accounts in application databases or system users
   - Review outbound network connections from web server processes for C2 communication
   - Examine file uploads or modifications to core PHP files
   - Look for persistence mechanisms (backdoor accounts, SSH keys, modified application code)
   [dbd6b47d4a3410b2, 684a5f3e60929bad]

9. **Analyze public proof-of-concept code to understand attacker TTPs.** Initial PoCs (poc0_109618.py, poc1_109619.py from J4ck3LSyN) targeted session upload-progress functionality but were later invalidated by the researcher. However, other memory-safety issues were reproduced. Treat public PoCs as indicators of attacker experimentation rather than confirmed exploitation paths; focus on vendor-confirmed attack surfaces. [38d544366d226f40]

10. **Scope exposure across the PHP server estate.** Internet scans found ~5.1 million exposed PHP servers, with only ~1.1 million disclosing versions. Of those disclosing versions, ~758K were on EOL branches vs ~272K on supported branches. Approximately 79% of PHP services run on unsupported branches. Assume hidden servers (no version banner) are running EOL versions. Combine fingerprinting via application frameworks, session cookies, and HTTP headers to estimate true exposure. [38d544366d226f40]

## Detection ideas
- Alert on HTTP POST requests with `multipart/form-data` content-type and `PHP_SESSION_UPLOAD_PROGRESS` parameters, especially with rate >10 requests per 5 minutes from a single source, or >5 unique endpoints targeted per source IP per 5 minutes. [dbd6b47d4a3410b2, 684a5f3e60929bad, 38d544366d226f40]
- Flag requests with unusually large `Content-Length` values combined with incomplete request bodies (attempting to trigger out-of-memory). [dbd6b47d4a3410b2, 684a5f3e60929bad, 38d544366d226f40]
- Monitor for multiple rapid requests to the same PHP endpoint with session parameters within short time windows. [dbd6b47d4a3410b2, 684a5f3e60929bad]
- Alert on PHP process crashes, segmentation faults, or out-of-memory errors, especially when correlated with incoming HTTP requests. [dbd6b47d4a3410b2, 684a5f3e60929bad, 38d544366d226f40]
- Detect `Set-Cookie: PHPSESSID` response headers with values >128 characters (investigation threshold) or >1KB (high-confidence indicator of memory disclosure). [684a5f3e60929bad]
- Flag PHP workers spawning unexpected child processes or making outbound network connections inconsistent with application behavior. [dbd6b47d4a3410b2, 684a5f3e60929bad, 38d544366d226f40]
- Baseline expected PHP error rates and alert on significant deviations, particularly memory-related errors (out-of-memory, segmentation faults, use-after-free crashes). [38d544366d226f40]
- Monitor web server logs for HTTP 500 errors combined with PHP memory exhaustion indicators. [38d544366d226f40]
- Suricata rule pattern: detect POST with `PHP_SESSION_UPLOAD_PROGRESS` in request body + `multipart/form-data` content-type, with rate-limiting (threshold: type limit, track by_src, count 1, seconds 60). [dbd6b47d4a3410b2]

## Response checks
- **Immediately patch PHP to fixed versions:** 8.5.12, 8.4.27, 8.3.36, 8.2.35, or emergency backports for 7.4, 8.0, 8.1. Patching is the only complete solution. [dbd6b47d4a3410b2, 38d544366d226f40]
- **Rotate all credentials accessible from compromised PHP worker memory:** database credentials, API keys, authentication tokens, certificates, and any secrets stored in application configuration files accessible to the PHP process. [dbd6b47d4a3410b2, 684a5f3e60929bad, 38d544366d226f40]
- **Deploy virtual patching via WAF if immediate PHP patching is not possible.** Existing Sucuri WAF rules block some malicious request patterns; refined rules can identify and block known PHP2Shell exploitation attempts before reaching vulnerable PHP runtime. However, virtual patching provides protection only when traffic passes through the control point—verify origin server access restrictions to prevent direct exploitation bypassing WAF/CDN layers. [dbd6b47d4a3410b2, 38d544366d226f40]
- **Assess temporary workaround limitations.** Disabling `session.upload_progress.enabled` provides limited mitigation only for confirmed session-related CVE-2026-109619 paths; it does NOT address CVE-2026-109618 or all CVE-2026-109619 vectors (OPcache, fatal-error backtrace paths remain exposed). [dbd6b47d4a3410b2, 684a5f3e60929bad]
- **Hunt for post-exploitation artifacts:** unfamiliar PHP files, unexpected scheduled tasks/cron jobs, unknown administrative accounts, suspicious outbound network connections, file modifications. [dbd6b47d4a3410b2, 684a5f3e60929bad]
- **Review and enforce web server access restrictions.** For PHP services behind WAF/CDN, ensure origin servers are not directly accessible via IP address or alternate routing, as this bypasses protection layers. [38d544366d226f40]
- **Inventory PHP server estate and prioritize patching.** Use application framework fingerprinting, session cookies, and HTTP headers to identify hidden PHP servers not disclosing version banners; assume these are running EOL versions and prioritize accordingly. [38d544366d226f40]

## Pitfalls
- **Patching PHP alone does not remove post-exploitation artifacts.** Hunt for webshells, backdoor accounts, persistence mechanisms, and rotate credentials even after patching. [dbd6b47d4a3410b2]
- **Hash count or file reputation alone will not catch this exploitation.** PHP2Shell exploitation occurs at the interpreter level before application code runs; traditional application-layer security controls (input validation, WAF rules targeting application vulnerabilities) are bypassed. Focus on process-tree and egress telemetry. [dbd6b47d4a3410b2, 38d544366d226f40]
- **CVSS scores can be misleading for chained vulnerabilities.** CVE-2026-118527 (a component in some chains) was rated CVSS 4.3 (low-medium severity) but was critical when chained. Assess cumulative risk when multiple vulnerabilities are chained, not individual scores. [dbd6b47d4a3410b2]
- **Public PoCs may be unreliable or invalidated.** Initial PoCs (poc0_109618.py, poc1_109619.py) were later invalidated by their author. Treat public PoCs as indicators of attacker experimentation, not confirmed exploitation paths, until vendor-confirmed reproductions emerge. [38d544366d226f40]
- **Session upload-progress is enabled by default since PHP 5.4.0.** Assume all PHP installations are reachable unless configuration audits prove otherwise; default-on features with no application-level visibility are ideal exploitation targets. [38d544366d226f40]
- **Internet scan coverage that relies on version banners misses ~80% of PHP exposure.** Combine fingerprinting methods and assume hidden servers are running EOL versions. [38d544366d226f40]
- **Absence of WAF alerts does not equal absence of exploitation.** PHP2Shell exploitation can succeed even when WAF rules exist if traffic bypasses WAF (direct IP access, alternate routing) or if rules are incomplete. [dbd6b47d4a3410b2, 38d544366d226f40]
- **Memory disclosure enables credential theft without RCE.** Prioritize credential rotation after exposure even if RCE exploitation is uncertain. [38d544366d226f40]
- **Exploitation window began before official patch release.** Leaked vulnerability details were publicly available by October 21, 2026 at 02:29 UTC, hours before patches released at 13:52 UTC. Active exploitation occurred during this window. Extend threat hunting lookback to October 20, 2026 or earlier. [38d544366d226f40]

## Open questions
- What specific memory-corruption techniques are being used in successful wild exploitation beyond the invalidated cached-pointer UAF theory? [38d544366d226f40]
- What confirmed IOCs exist from actual compromise incidents, and what attacker objectives (webshell deployment, lateral movement, data exfiltration) are being observed? [38d544366d226f40]
- What are the specific request patterns or byte sequences that reliably trigger CVE-2026-109618 out-of-memory conditions? [dbd6b47d4a3410b2]
- Beyond session upload-progress, what other PHP features or code paths can trigger CVE-2026-109619 stale state exploitation? [dbd6b47d4a3410b2]
- What is the exact timing/race condition window for exploiting worker state retention in CVE-2026-109619? [dbd6b47d4a3410b2]
- Are there specific PHP configurations (memory limits, worker pool sizes, timeout values) that increase or reduce exploitability? [dbd6b47d4a3410b2]
- What post-exploitation artifacts or forensic indicators distinguish PHP2Shell compromises from application-level PHP webshell deployments? [dbd6b47d4a3410b2]
- Which threat actors or campaigns are actively weaponizing these vulnerabilities at scale? [dbd6b47d4a3410b2]
- What proportion of the ~5.1M exposed PHP servers have been successfully compromised, and what is the timeline of mass-exploitation campaigns? [38d544366d226f40]
- How effective are WAF protections against all exploitation paths, especially those not using session upload-progress? [38d544366d226f40]
- What is the exact memory layout and timing required to achieve reliable RCE versus crashes? [684a5f3e60929bad]
- Are there other PHP runtime bailout points beyond OOM and fatal errors that leave similar stale state? [684a5f3e60929bad]
- How does this vulnerability manifest in deployment models other than Apache prefork (e.g., PHP-FPM, nginx, IIS)? [684a5f3e60929bad]
- Can the OPcache shared-memory attack affect workers across different Apache processes, or is it limited to same-worker exploitation? [684a5f3e60929bad]

## Sources
- dbd6b47d4a3410b2-threat: https://blog.sucuri.net/2026/10/critical-php-security-update-two-rce-flaws-cve-2026-109618-cve-2026-109619.html
- 684a5f3e60929bad-threat: https://www.imperva.com/blog/php2shell-vulnerability-updates/
- 38d544366d226f40-threat: https://www.recordedfuture.com/blog/php2shell-vulnerability-exploitation
