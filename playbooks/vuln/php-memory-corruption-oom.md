---
agent: vuln
version: 2
updated: '2026-12-15'
last_confirmed: '2026-12-15'
sources: 5
claims: 38
single_source_claims: 28
uncited_claims: 2
confidence: medium
from_proposal: 20261129-130554.json
---

# PHP Memory Corruption via Out-of-Memory Conditions (PHP2Shell)

## When it applies
- Auditing PHP runtime or extensions for memory-safety issues, especially fatal-error/OOM paths and request lifecycle in long-lived workers (PHP-FPM, mod_php) [623b51c78d99d437-vuln]
- Investigating critical PHP RCE affecting web applications (CVE-2026-109618, CVE-2026-109619) [230192ea3ba06d80-vuln, 38d544366d226f40-vuln]
- Investigating appliances that embed PHP web portals (e.g. Check Point Mobile Access), where PHP2Shell became the initial-access link [52ee0d09c435f0dd-vuln]
- Hunting variants in other interpreted runtimes with worker reuse
- Related: playbooks/php-core-memory-safety.md and playbooks/php-worker-reuse-oom-corruption.md cover overlapping ground

## Root cause pattern (primary source: Wiz)
A fatal OOM error destroys the request heap but does not reset worker/process globals that point into it. The next request handled by the same worker uses the stale pointer before normal init resets it, which gives a cross-request use-after-free. [623b51c78d99d437-vuln] Wiz describes four instances:
1. **`PS(id)` via session upload-progress**: upload-progress can set `PS(id)` during RFC1867 multipart parsing, before normal Session module init. An OOM abort frees the heap, but `PS(id)` stays dangling. The next multipart request reaches upload-progress cleanup, treats the stale pointer as a live `zend_string` (length + data), URL-encodes the reclaimed heap and returns it in the `PHPSESSID` cookie. That is unauthenticated memory disclosure with no `session_start()` needed. [623b51c78d99d437-vuln]
2. **`BG(unserialize)`**: a fatal allocation failure during session decode leaves the unserializer bookkeeping published in a global. A later request uses attacker-reclaimed memory as live unserializer state, which is a corruption primitive. [623b51c78d99d437-vuln]
3. **`EG(last_fatal_error_backtrace)`**: not cleared after a fatal OOM. An early diagnostic in the next request touches it before re-init, giving a UAF. Pre-auth RCE was shown on Drupal. [623b51c78d99d437-vuln]
4. **OPcache cross-worker type confusion**: `zend_accel_script_persist()` fails after advancing the local `CG(map_ptr_last)` but before publishing the shared frontier. Partially persisted objects then refer to map_ptr slots that other workers reuse for different types. Pre-auth RCE was shown on WordPress. [623b51c78d99d437-vuln]
- The chain was disclosure (to defeat ASLR) plus unserializer UAF corruption, giving pre-auth RCE on WordPress, Drupal and Joomla container images. [623b51c78d99d437-vuln] Secondary sources describe the same CVEs as triggerable on default configs. [230192ea3ba06d80-vuln, 38d544366d226f40-vuln]
- Disclosure reads other requests' secrets (passwords, tokens, keys) from the same FPM worker. [623b51c78d99d437-vuln, 38d544366d226f40-vuln]

## Investigation path

### Finding fatal-error stale-global bugs
1. **List every global macro holding request-scoped pointers** (`EG(*)`, `BG(*)`, `PS(*)`, `CG(*)`, plus extension globals). For each, find where it is assigned during early phases (pre-init, RFC1867 upload handling, session decode) and check whether every fatal-error/bailout exit resets it before the worker serves another request. [623b51c78d99d437-vuln]
2. **Flag components that initialise before their module-init phase** (Session during multipart parsing). Trace their fatal-exit paths with the request heap destroyed. [623b51c78d99d437-vuln]
3. **Cross-request UAF checklist**: (a) a request heap allocation is referenced from a worker global, (b) a fatal error can skip cleanup, (c) the same worker handles the next request before re-init. Candidates: upload-progress, error backtraces, any pre-init code. [623b51c78d99d437-vuln]
4. **Shared-memory coordination**: in OPcache-like structures where per-worker indices are coordinated through a shared frontier, look for allocation failures between advancing local state and publishing shared state. [623b51c78d99d437-vuln]
5. **Disclosure sinks**: prioritise cookie-setting and serialisation code that runs before full init and trusts a pointer+length pair. [623b51c78d99d437-vuln]
6. **AI-assisted audit**: Wiz used frontier models (Gemini 4 Argon, GPT-5.6 Sol, Wiz Atlas) focused on fatal-error handling and memory management. See playbooks/shared-runtime-intrinsic-bugs-and-ai-triage.md. [623b51c78d99d437-vuln, 38d544366d226f40-vuln]

### Reproducing
1. Version check: PHP 5.4.0 through releases without the October 21, 2026 patches. `session.upload_progress.enabled` is on by default. [230192ea3ba06d80-vuln, 38d544366d226f40-vuln]
2. Send a multipart upload-progress request that hits `memory_limit` during parsing. Then send a second multipart request to the same worker and inspect the `Set-Cookie: PHPSESSID` for leaked heap bytes. An oversized or binary-looking session cookie proves the disclosure primitive. [623b51c78d99d437-vuln]
3. For RCE, combine the leak with the `BG(unserialize)` or backtrace UAF. Expect per-target layout tuning. Wiz used LLMs in a test/debug loop to adapt the exploit across PHP versions, configs and layouts. [623b51c78d99d437-vuln]
4. Capture against a real CMS container before calling it confirmed. [623b51c78d99d437-vuln]

### Patch diffing
- Focus on cleanup/shutdown sequences: added `zval_ptr_dtor()`, `efree()` or pointer-nulling after fatal errors signals a previously stale global. [623b51c78d99d437-vuln]
- Key files: `main/rfc1867.c`, `ext/session/session.c`, OPcache persistence code. [38d544366d226f40-vuln, 623b51c78d99d437-vuln]
- Wiz says other tracked and likely untracked instances exist, so check whether the patch fixes the pattern or only the four sites. [623b51c78d99d437-vuln]

## Variant hypotheses
- More globals with the same fatal-error-leaves-stale-pointer pattern in PHP core and default extensions. Check whether each global is re-initialised at RINIT or only lazily. [623b51c78d99d437-vuln]
- Other shared-memory caches with per-worker index tables (APCu, JIT buffers). [623b51c78d99d437-vuln]
- Other runtimes with worker reuse and process globals (mod_wsgi/uWSGI, Rack servers): stale references after OOM abort. [38d544366d226f40-vuln]
- JIT/optimiser tiers with type assumptions, by analogy to the OPcache confusion. [38d544366d226f40-vuln]

## Detection ideas
- Unusual multipart requests followed by memory-limit errors or repeated HTTP 500s. Large or malformed `PHPSESSID` response cookies. Unexplained worker churn or crashes. Application logs show little, because the bug runs below the app layer. [623b51c78d99d437-vuln]
- Web server processes spawning shells, writing script files into document roots, or running recon commands (Kaspersky rules R300_04_Windows, R152_08_A, R286_05). [230192ea3ba06d80-vuln]
- On appliances: PHP execution on a Mobile Access portal followed shortly by new root processes or connections to `/tmp/dynamic_socket` (Check Point chain). [52ee0d09c435f0dd-vuln]

## In-the-wild use
- Attackers used PHP2Shell against the Check Point Mobile Access portal for initial access. They then chained CVE-2026-123039 (root daemon on a world-writable socket) for root, deployed webshells and the TSGA backdoor, and ran a wiper against ESXi (Oct 30 and Nov 2, 2026 waves). See playbooks/privileged-ipc-caller-authentication.md. [52ee0d09c435f0dd-vuln]
- Details leaked on Oct 20, 2026, ahead of the coordinated release, and exploitation attempts came before patches. [38d544366d226f40-vuln]

## Pitfalls
- **CONFLICT**: Recorded Future reported that the "original cached-pointer theory was invalidated" for the public PoCs. [38d544366d226f40-vuln] Wiz's primary write-up shows a stale `PS(id)` pointer being reused to leak memory. [623b51c78d99d437-vuln] Prefer the primary source for root cause. The invalidated theory may refer to a third-party PoC's mechanism, so test public PoCs before relying on them.
- Exploitability depends on `memory_limit`, OPcache config and heap layout. AI-assisted adaptation lowers that barrier, so don't downgrade severity for "layout-dependent". [623b51c78d99d437-vuln]
- Evidence lives in worker memory. Snapshot it before restarting. [94038dc2cb0714ac-vuln]

## Open questions
- Exact CVE-to-bug mapping across the four Wiz instances (secondary sources disagree on which CVE covers which). [623b51c78d99d437-vuln, 38d544366d226f40-vuln]
- Reliability across configs, and how many untracked variants remain. [623b51c78d99d437-vuln]

## Sources
- 623b51c78d99d437-vuln: https://www.wiz.io/blog/php2shell-php-rce (Wiz primary: PS(id), BG(unserialize), EG(last_fatal_error_backtrace), OPcache map_ptr; AI-assisted discovery and exploit adaptation)
- 230192ea3ba06d80-vuln: https://securelist.com/tr/php2shell-critical-vulnerabilities-in-php/121596/
- 38d544366d226f40-vuln: https://www.recordedfuture.com/blog/php2shell-vulnerability-exploitation
- 52ee0d09c435f0dd-vuln: https://securityaffairs.com/203040/hacking/u-s-cisa-adds-check-point-and-unrealircd-flaws-to-its-known-exploited-vulnerabilities-catalog.html
- 94038dc2cb0714ac-vuln: https://cloud.google.com/blog/products/identity-security/responding-to-core-php-vulnerabilities-cve-2026-109618-cve-2026-109619
