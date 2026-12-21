---
agent: vuln
version: 4
updated: '2026-12-15'
last_confirmed: '2026-12-15'
sources: 3
claims: 35
single_source_claims: 29
uncited_claims: 3
confidence: medium
from_proposal: 20261204-082832.json
---

# PHP Worker Process Reuse: OOM and Stale State Exploitation

## When it applies
- PHP applications deployed with worker process reuse: Apache mod_php (prefork MPM), PHP-FPM, php-cgi, LiteSpeed, FrankenPHP
- Attack surface includes endpoints that trigger memory exhaustion (multipart requests, large payloads, deeply nested structures) or fatal errors (timeouts, unhandled exceptions)
- Exploitation possible **before application code runs** in mod_php when cleanup handlers execute after failed request startup

## Root cause pattern
Two related bug classes in PHP's request lifecycle:

### 1. OOM Corruption (CVE-2026-109618)
PHP abruptly abandons request processing on allocation failure (`zend_bailout` via longjmp), leaving partially initialized request data in memory. Cleanup handlers that run afterward (especially in Apache mod_php, which cleans up even on failed startup) dereference pointers and structures that were only partially set up before the OOM, causing memory corruption **before any application PHP code executes**. [641b5d18b227b320-vuln, 684a5f3e60929bad-vuln]

### 2. Stale State Use-After-Free (CVE-2026-109619)
Worker processes reuse global/static state across multiple HTTP requests. When a fatal error or timeout interrupts normal cleanup, pointers to per-request memory remain in global state. The next request to the same worker (different HTTP connection) accesses freed memory through features that run before normal initialization: session upload progress (enabled by default, no `session_start()` required) and fatal error backtraces (PHP 8.5+ default-enabled). [641b5d18b227b320-vuln, 684a5f3e60929bad-vuln]

Both patterns exploit the gap between allocation/initialization and cleanup/reuse, using PHP's `longjmp`-based error handling to skip intermediate safety steps. [684a5f3e60929bad-vuln]

## Investigation path

### Finding OOM corruption bugs
1. **Identify cleanup handlers that run after allocation failure.** Grep PHP source for functions registered as shutdown callbacks, request cleanup hooks, or called from `zend_bailout` paths. Check what request data they dereference. [641b5d18b227b320-vuln, 684a5f3e60929bad-vuln]
2. **Trace request initialization order.** Map which pointers/structures are allocated, which are published to globals, and where initialization can bail out early. If a cleanup handler uses a pointer that's published before its target is fully initialized, that's an OOM corruption candidate. [684a5f3e60929bad-vuln]
3. **Test with multipart requests near memory limits.** Craft POST requests with many multipart boundaries or deeply nested parameters (`name[0][1][2]...`) to multiply allocations. Set `memory_limit` to a value that causes failure mid-processing. Observe whether the worker crashes or produces corruption. [641b5d18b227b320-vuln]
4. **Check mod_php vs. FPM behavior.** Apache mod_php runs cleanup on startup failure (before application code); PHP-FPM requires the application to start successfully and leave state during shutdown. Test both to understand attack surface. [641b5d18b227b320-vuln]

### Finding stale-state use-after-free bugs
1. **Enumerate global/static state in PHP.** Grep for `static` pointers, `ZEND_TSRMG_*` macros, module globals (`PS(` for session, `EG(` for execution), and cached bookkeeping structures. These persist across requests in worker deployments. [684a5f3e60929bad-vuln]
2. **Map early consumers before normal initialization.** Find features that read global state before `php_request_startup()` completes or in shutdown hooks: session upload progress (`session.upload_progress.enabled`), fatal error backtraces (`zend.fatal_error_backtraces`), autoloaders, stream wrappers, and logging callbacks. [641b5d18b227b320-vuln, 684a5f3e60929bad-vuln]
3. **Identify fatal error paths that skip cleanup.** Memory exhaustion, script timeouts (`max_execution_time`), and unhandled exceptions can trigger `zend_bailout` before normal cleanup. Check which global state is **not** reset in these paths. [684a5f3e60929bad-vuln]
4. **Force worker reuse in testing.** Send two requests to the same worker PID: first request triggers fatal error or timeout leaving stale state, second request hits an early consumer (e.g., POST with `PHP_SESSION_UPLOAD_PROGRESS` field). Observe crashes or memory corruption. [641b5d18b227b320-vuln]
5. **Check for cleanup re-population bugs.** Some nonfatal diagnostics during shutdown can re-populate error state **after** it's been cleared. If an early consumer in the next request reads that state, it accesses freed memory. [641b5d18b227b320-vuln]

### Reproducing and confirming impact
1. **Build PHP with AddressSanitizer** (`-fsanitize=address`) to catch OOB writes and use-after-free at the exact instruction. Sanitizer output shows the freed allocation site and the use site. [684a5f3e60929bad-vuln]
2. **Monitor worker PIDs** to confirm requests hit the same worker. In PHP-FPM, use `pm.max_children=1` to force single-worker reuse. In mod_php, reduce `MaxRequestWorkers` or send rapid requests to the same backend. [641b5d18b227b320-vuln]
3. **Validate pre-application execution.** In mod_php, confirm that crash or memory corruption occurs **before** any `<?php` application code runs by removing all application files except a minimal `info.php`. If exploitation still works, it's pre-application. [641b5d18b227b320-vuln]
4. **Setup isolated Docker environment** with specific configuration matching exploit requirements. For PHP2Shell reproduction, use: PHP 8.4.26, Apache prefork MPM, x86_64, 128MB memory limit, 150 workers. [6055c84e9c4cd285-vuln]
5. **Execute multi-stage exploit chain**: Monitor progression through stages (OOM Trigger → Stale-ID Memory Read → Address Calculation → RCE). Each stage creates distinct detection opportunities. Document successful completion of each stage. [6055c84e9c4cd285-vuln]
6. **Verify command execution primitive**: Confirm RCE by executing identity commands (id, uid) and capturing output. Check that command executes with web server account privileges (www-data, apache). [6055c84e9c4cd285-vuln]

## Variant hypotheses
- **Other worker-reuse runtimes.** Node.js worker threads, Python WSGI with preforked workers, Ruby Puma/Unicorn, and Java servlet containers all reuse process state. Check for global variables that point to request-scoped memory and features that execute before application code. [641b5d18b227b320-vuln]
- **Session and upload-progress siblings.** If session upload progress is exploitable, check session deserializers (`session.serialize_handler`), custom session handlers (`session_set_save_handler`), and auto-prepend/append files (`auto_prepend_file`) for similar early-execution attack surfaces. [641b5d18b227b320-vuln]
- **OPcache shared-memory bugs.** OPcache stores compiled scripts in shared memory across workers. CVE-2026-109619 included an OPcache class-cache slot left unpublished after bailout. Check for other shared structures (function tables, constant caches) that can be corrupted by partial initialization. [684a5f3e60929bad-vuln]
- **Other longjmp-based runtimes.** Any runtime using `setjmp`/`longjmp` for error handling (Lua, some Scheme/Lisp implementations) can have similar issues. Audit cleanup paths reachable via longjmp to see if they assume complete initialization. [684a5f3e60929bad-vuln]

## Detection ideas
- **Correlate OOM errors with crashes.** Alert on sequences where a worker logs OOM or fatal error, then crashes or logs memory-access violation in the **next** request to the same PID. Time window: typically <1 second. [641b5d18b227b320-vuln]
- **Flag large multipart requests near memory_limit.** Monitor POST requests with `Content-Type: multipart/form-data` and body size within 90-110% of `memory_limit`. Multiple such requests to the same endpoint in quick succession may indicate OOM exploitation attempts. [641b5d18b227b320-vuln]
- **Detect session upload progress without session use.** Alert on POST requests containing `PHP_SESSION_UPLOAD_PROGRESS` in the body but no `PHPSESSID` cookie or `session_start()` call in application code. Legitimate upload progress requires active session; presence without session indicates pre-application exploitation. [641b5d18b227b320-vuln]
- **Monitor worker lifecycle anomalies.** Track workers that handle ≥2 requests where: request N causes fatal error or OOM, and request N+1 to the same PID generates segfault, memory-access error, or unexpected termination. [641b5d18b227b320-vuln]
- **Stage-based detection for multi-stage exploits.** Monitor for each exploitation stage separately: (1) OOM in logs, (2) memory anomalies/stale-ID reads, (3) address calculation artifacts, (4) command execution. Each stage provides distinct detection opportunities. [6055c84e9c4cd285-vuln]
- **Post-exploitation process behavior.** Alert on web server processes (httpd, nginx, php-cgi, php-fpm) spawning shells or executing identity commands (whoami, id) from www-data/apache user. [6055c84e9c4cd285-vuln]
- **Temporal correlation.** Search for Apache memory errors (OOM/segfault) followed by www-data command execution within seconds/minutes to reduce false positives. [6055c84e9c4cd285-vuln]
- **Post-exploitation file artifacts.** Monitor for file creation in web server temp/output directories as evidence of successful exploitation. [6055c84e9c4cd285-vuln]

## Pitfalls
- **Heap layout sensitivity.** Public exploits may only work reliably on specific PHP builds, extension load orders, allocator implementations (glibc vs. musl vs. jemalloc), and ASLR configurations. Lab-only reproduction does not mean low exploitability; attackers can brute-force heap layout or fingerprint target environments. [641b5d18b227b320-vuln, 6055c84e9c4cd285-vuln]
- **Not all OOMs are exploitable.** Memory exhaustion in pure application code (e.g., large array allocation in a script) typically doesn't trigger cleanup-handler corruption. The OOM must occur during **PHP runtime initialization** of request data structures. [641b5d18b227b320-vuln]
- **Stale state requires same-worker routing.** In multi-worker PHP-FPM, attacker cannot reliably control which worker receives the second request unless they can fingerprint worker PIDs or the deployment uses a single worker. Mod_php with `MaxRequestWorkers=1` or low values is highest risk. [641b5d18b227b320-vuln]
- **Detection requires PID visibility.** Correlating requests to the same worker needs access to worker PIDs in logs or a request-tracing layer (eBPF, kernel audit, application instrumentation). WAF/SIEM alone cannot detect this without backend telemetry. [641b5d18b227b320-vuln]
- **Architecture and configuration specificity.** Exploits are sensitive to prefork vs worker MPM, memory limits, PHP version, and ASLR configuration. A PoC that works on one build may fail on others; always check environmental preconditions. [6055c84e9c4cd285-vuln]

## Real-world context
Both CVE-2026-109618 and CVE-2026-109619 achieved **unauthenticated RCE** with default PHP configurations and were added to CISA KEV after evidence of active exploitation. Apache mod_php is highest-risk because exploitation occurs before application code runs, bypassing all application-level input validation. PHP-FPM is somewhat harder (requires the application to successfully start and leave state during a fatal error) but still broadly exploitable. [641b5d18b227b320-vuln]

Public exploit reliability depends on memory layout, but the bugs themselves are deterministic: OOM at the right point leaves corrupt state, and fatal errors reliably leave stale pointers. Treat patch availability as the mitigation boundary; unpatched systems should be assumed vulnerable regardless of application code quality. [641b5d18b227b320-vuln]

## Sources
- 641b5d18b227b320-vuln: https://www.rapid7.com/blog/post/etr-cve-2026-109618-and-cve-2026-109619-critical-unauthenticated-remote-code-execution-in-php (Rapid7 analysis of CVE-2026-109618 and CVE-2026-109619)
- 684a5f3e60929bad-vuln: https://www.imperva.com/blog/php2shell-vulnerability-updates/ (Imperva PHP2Shell deep-dive on longjmp-based bailout bugs)
- 6055c84e9c4cd285-vuln: https://infosecwriteups.com/php2shell-practical-rce-reproduction-in-a-docker-lab-fc00fb2a8cf8 (PHP2Shell reproduction in Docker lab: multi-stage exploit chain, OOM trigger, stale-ID read, address calculation, RCE confirmation)
