---
agent: webapp
version: 2
updated: '2026-12-15'
last_confirmed: '2026-12-15'
sources: 2
claims: 25
single_source_claims: 25
uncited_claims: 0
confidence: medium
from_proposal: 20261205-170217.json
---

# PHP Runtime Memory Corruption and State Reuse

Exploiting PHP's bailout mechanism during memory exhaustion or fatal errors to leave stale pointers and incomplete cache state accessible across subsequent requests on the same worker process. Enables use-after-free, arbitrary file reads, and memory disclosure without vulnerable application code [684a5f3e60929bad].

## When this applies

- PHP web applications on Apache prefork (mod_php) or PHP-FPM where workers serve multiple requests [684a5f3e60929bad]
- PHP2Shell (CVE-2026-109618 OOM handling, CVE-2026-109619 stale state) fixed in 8.2.35, 8.3.36, 8.4.27, 8.5.12 [44c1166157fe2c30]
- Session upload-progress enabled; OPcache enabled [684a5f3e60929bad]

## Triage signals

- Version banner (X-Powered-By, Server, error pages, phpinfo) below the fixed versions [44c1166157fe2c30]
- `session.upload_progress.enabled=On`, `opcache.enable=1` [684a5f3e60929bad]
- Multipart upload endpoints [684a5f3e60929bad]

## Investigation path

### Step 0: version triage is a lead, not a finding

1. Read the banner and compare to fixed versions [44c1166157fe2c30]
2. Where you can verify (own lab, or vendor-provided test instance), confirm runtime version (`php -r "echo PHP_VERSION;"`, dpkg/rpm) — distro backports keep old version strings [44c1166157fe2c30]
3. Determine SAPI (mod_php vs PHP-FPM); worker/startup behaviour differs and a chain for one may not apply to the other [44c1166157fe2c30]
4. Public tooling (detect.py, php2shell-exploit, php2shell-poc) reproduces in a local container; in the lab writeup the exploit tool only reached "stage 1 of 8" — reproduce locally before touching a target [44c1166157fe2c30]

### Exploitation path

1. Check `session.upload_progress.enabled` via phpinfo or docs; it processes multipart data before app code [684a5f3e60929bad]
2. Send multipart with excessive field counts and large payloads targeting upload-progress to hit memory_limit pre-application [684a5f3e60929bad]
3. Observe fatal errors; `longjmp` bailout leaves stale bookkeeping [684a5f3e60929bad]
4. Immediately send a follow-up request to the same worker (connection reuse) [684a5f3e60929bad]
5. Oversized `Set-Cookie: PHPSESSID` (~67 KB) indicates memory disclosure [684a5f3e60929bad]
6. OPcache: interrupt compilation to leave an unpublished slot [684a5f3e60929bad]
7. Map producer (what leaves stale state) and consumer (what later dereferences it) separately and confirm both run on the same persistent worker (vuln-specialist view) [44c1166157fe2c30]
8. Check for session serialization format mismatch (php / php_binary / php_serialize) across components — format confusion injection ("Chain C", one source) [44c1166157fe2c30]

## Where else it lives

- Persistent-worker interpreters (Python WSGI, Ruby Rack): audit startup→script→shutdown transitions for cleanup skipped after allocation failure or early exit (one source) [44c1166157fe2c30]

## Detection ideas

```heuristic
Monitor for unusually large multipart payloads with excessive field counts and session.upload_progress parameters, correlated with PHP memory exhaustion or worker crashes
```
[684a5f3e60929bad]

```heuristic
Alert on Set-Cookie: PHPSESSID values approaching 67 KB
```
[684a5f3e60929bad]

## Pitfalls

- Per-request PHP-CGI is not vulnerable; document deployment model [684a5f3e60929bad]
- Programs generally reject version-only submissions; they want demonstrated execution or disclosure [44c1166157fe2c30]
- OOM payloads against production can degrade service — this edges toward DoS; get explicit program permission or prove on a lab replica [684a5f3e60929bad]
- Narrow timing windows; crash/disclosure is more reliable than full RCE [684a5f3e60929bad]

## Real-world cases

- PHP2Shell: upload-progress OOM → stale pointers → UAF, file reads, ~67 KB disclosure via PHPSESSID [684a5f3e60929bad]
- Local lab: banner 8.4.26 matched container runtime; scanner flagged pre-fix but no exploitation shown [44c1166157fe2c30]

## Sources

- [684a5f3e60929bad](https://www.imperva.com/blog/php2shell-vulnerability-updates/)
- [44c1166157fe2c30](https://infosecwriteups.com/testing-php2shell-in-local-php-lab-15496b51972a)
