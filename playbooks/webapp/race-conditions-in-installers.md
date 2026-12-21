---
agent: webapp
version: 1
updated: '2026-12-15'
last_confirmed: '2026-12-15'
sources: 1
claims: 55
single_source_claims: 35
uncited_claims: 20
confidence: low
from_proposal: 20261202-090744.json
---

# Race Conditions in Application Installers (TOCTOU)

Web application installers that check "already installed" state via database connectivity are vulnerable to time-of-check/time-of-use (TOCTOU) race conditions. By exhausting database connection pools or server resources during installer checks, attackers force early checks to fail while later checks succeed within the same request, reopening the installer on live production sites for complete takeover.

## When this applies

- CMS platforms with web-based installers (Drupal, WordPress, Joomla)
- Applications that use database connectivity to determine installation state
- Sites with exposed /install.php, /setup/, or similar installer endpoints
- Deployments using database connection pooling (PostgreSQL, MySQL)
- PHP-FPM or Apache prefork worker models handling multiple sequential requests
- Official Docker images or deployment guides that don't block installer post-setup

## Triage signals

- Installer endpoints like /core/install.php, /install/, /setup/ accessible on production URLs
- Error messages indicating database connection limits ("too many clients", "cannot assign requested address")
- Application configuration files in web root (settings.php, config.php) with write permissions
- Database connection pool size visible in configuration (default 100 for PostgreSQL, 151 for MySQL)
- Web server user owns writable directories in web root (modules, themes, uploads)

## Investigation path

1. **Identify installer endpoint** → Enumerate common installer paths on production site *(via web request to /core/install.php, /install/, /setup/)* → If endpoint returns installer interface instead of 403/404, site may be vulnerable [6615e25125b13cfb-webapp]
2. **Analyze patch commit** → Review security advisory and examine patch diff *(via GitHub commit, CVE advisory)* → Look for TOCTOU patterns where early database checks are treated differently than later checks; patches often add requirement gates that fail on database errors [6615e25125b13cfb-webapp]
3. **Identify database connection pool limits** → Check application configuration or database server defaults *(via config files, database server settings)* → PostgreSQL defaults to 100 connections, MySQL to 151; smaller pools make race condition easier to trigger [6615e25125b13cfb-webapp]
4. **Test resource exhaustion for race condition** → Flood site with requests to uncached pages while repeatedly requesting installer endpoint *(via concurrent HTTP flood + installer requests)* → Monitor for installer forms appearing during flood; 12% success rate observed in research [6615e25125b13cfb-webapp]
5. **Monitor database connection exhaustion** → Check database logs during flood *(via database server logs)* → Look for "FATAL: sorry, too many clients already" (PostgreSQL) or "Too many connections" (MySQL) errors correlating with installer access [6615e25125b13cfb-webapp]
6. **Analyze code-execution paths** → Trace installer's database driver selection and file creation logic *(via source code review)* → SQLite driver often allows writing .php files to web root; check if .htaccess rules can be bypassed with path tricks like /modules/file.php/core/x.php [6615e25125b13cfb-webapp]
7. **Test settings.php overwrite** → If installer reopens, complete database configuration form *(via installer web interface)* → Installer overwrites settings.php with attacker-controlled database credentials, redirecting live site to attacker's database [6615e25125b13cfb-webapp]
8. **Test SQLite .php file drop** → Select SQLite driver during reinstall and inject PHP payload in site name field *(via installer form submission)* → SQLite database file created as .php in web root; request with path pattern bypassing .htaccess executes embedded PHP [6615e25125b13cfb-webapp]
9. **Verify patch effectiveness** → Repeat flood test on patched version *(via lab environment with patched code)* → Confirm installer cannot be reopened during identical resource exhaustion conditions [6615e25125b13cfb-webapp]

## Exploitation techniques

### Database pool exhaustion methods

- **PostgreSQL (default 100 connections)**: Flood with fast requests to single uncached page; Apache's 150 workers exceed pool capacity [6615e25125b13cfb-webapp]
- **MySQL (151 connections)**: Send requests with invalid UTF-8 in Referer header; database logger retries, holding 2 connections per request [6615e25125b13cfb-webapp]
- **PHP-FPM ephemeral ports**: Open ~471 new connections/second to exhaust 28,232 Linux ephemeral ports (TIME_WAIT state) [6615e25125b13cfb-webapp]

### Code execution after installer reopens

1. **SQLite + path traversal**: Select SQLite driver, place database in web/modules/x.php, embed PHP in site name field, request /modules/x.php/core/allowed.php to bypass .htaccess suffix check [6615e25125b13cfb-webapp]
2. **Settings overwrite**: Complete installer with attacker's database credentials; settings.php overwritten, site connects to attacker-controlled database containing malicious content [6615e25125b13cfb-webapp]
3. **Admin account creation**: Installer creates new user 1 (administrator) with attacker's credentials, granting full site control [6615e25125b13cfb-webapp]

## Proof of impact

- **Installer reopened on production**: Show installer form ("Database configuration" title) appearing on live, finished site during resource exhaustion [6615e25125b13cfb-webapp]
- **Database exhaustion correlation**: Demonstrate burst of connection refusal errors in database logs coinciding with installer access [6615e25125b13cfb-webapp]
- **Settings file overwrite**: Show modified settings.php with attacker-controlled database credentials or SQLite path [6615e25125b13cfb-webapp]
- **Code execution proof**: Execute benign command demonstrating RCE (compute sum, echo username) via planted .php file [6615e25125b13cfb-webapp]
- **Multi-server impact**: Document hostname changes on repeated requests proving multiple backend servers vulnerable [6615e25125b13cfb-webapp]

## Detection ideas

```heuristic
Alert on burst of database connection refusal errors (PostgreSQL 'FATAL: sorry, too many clients already', MySQL 'SQLSTATE[HY000] [1040] Too many connections', 'SQLSTATE[HY000] [2002] Cannot assign requested address') especially if correlated with requests to installer endpoints (/core/install.php, /install/, /setup/) within same time window
```

```heuristic
Monitor for HTTP requests to installer endpoints on sites known to be fully installed; legitimate traffic should never reach these paths post-setup
```

```heuristic
Detect burst of HTTP 500 responses clustered from one source in short window; indicates resource exhaustion attack pattern
```

```heuristic
Alert when HTTP response to anonymous request to installer endpoint contains page titles like 'Database configuration', 'Site configuration', or form elements on a site known to be fully installed
```

```query
grep -E '"(GET|POST) /core/install\.php' /var/log/apache2/access.log
```

```query
grep -cE '" 50[0-9] ' /var/log/apache2/access.log
```

```query
grep -rla --include='*.php' '^SQLite format 3' web/
```

```query
grep -E '\.php/core/[^ ]*\.php' /var/log/apache2/access.log
```

## Pitfalls

- Race conditions require precise timing and resource exhaustion; success rates vary (12% observed in research) [6615e25125b13cfb-webapp]
- Legitimate traffic spikes can mimic attack patterns; correlate database errors with installer access for high confidence
- Smaller database connection pools make exploitation easier; production deployments may have tuned pools that resist attack
- File write paths require web server to own target directories; deployment guides and Docker images often grant these permissions by default [6615e25125b13cfb-webapp]
- .htaccess bypass techniques are version and configuration dependent; test on target's exact setup
- Testing resource exhaustion on production may impact availability; coordinate with program or use lab environment

## Related techniques

- Classic race conditions in multi-step authentication flows
- TOCTOU in file upload validation
- Session fixation during authentication processes
- Database connection pool exhaustion for DoS

## Mitigations (for defenders)

- Block installer endpoints at web server level after initial setup [6615e25125b13cfb-webapp]:
  ```apache
  <Location '/core/install.php'>
    Require all denied
  </Location>
  ```
- Implement connection rate limiting per source IP [6615e25125b13cfb-webapp]:
  ```nftables
  nft add rule filter input ip saddr {target} ct count over 20 drop
  ```
- Remove web server write permissions on configuration files and module directories post-install [6615e25125b13cfb-webapp]
- Increase database connection pool size relative to web server worker count
- Add install timestamp or flag to database that cannot be overridden by connectivity checks [6615e25125b13cfb-webapp]
- Monitor install_time state value and user 1 modification timestamps for unexpected changes [6615e25125b13cfb-webapp]

## Takeaways

- On Composer-based PHP apps with installer scripts, check if installer relies on database connectivity to determine 'already installed' state; treat database errors as authentication bypass opportunity. Test by forcing connection failures (pool exhaustion, port exhaustion) during installer checks [6615e25125b13cfb-webapp]
- When an endpoint should only be reachable during initial setup, verify that server config (not just application logic) blocks it after installation. Apache <Location> and nginx location ^~ are enforceable; .htaccess can be bypassed with path tricks like /target.php/allowed/path.php [6615e25125b13cfb-webapp]
- Race conditions triggered by resource exhaustion (database pools, ephemeral ports) are loud: they produce bursts of logged errors and HTTP 500s. Alert on database connection-refusal errors correlated with requests to sensitive endpoints; legitimate traffic spikes rarely exhaust pools [6615e25125b13cfb-webapp]
- File-write paths that let you control the extension (.php) and directory (web root or module paths) are code execution if the web server owns those directories. Check official Docker images and deployment guides for who owns web/modules, web/themes—if it's the web server user, that's a privilege boundary [6615e25125b13cfb-webapp]
- PHP apps often retry database operations on certain errors (charset issues, deadlocks). Requests that trigger retries can hold multiple connections per request, amplifying resource exhaustion. Look for Referer, User-Agent, or other logged fields that may contain invalid data for the database's charset [6615e25125b13cfb-webapp]
- Version strings in HTTP headers often show only major releases (X-Generator: Drupal 11, not 11.4.12). To confirm patch level in inventory, check dependency lock files (composer.lock for Drupal) rather than relying on banner scans. Build your own version-detection queries against those lock files [6615e25125b13cfb-webapp]
- When a patch adds authentication or state checks (session token, install-time flag) but does NOT fix the underlying resource-exhaustion or path-traversal primitives, treat those primitives as reusable for other bugs. The .htaccess bypass survived the Drupal patch and is a separate finding [6615e25125b13cfb-webapp]

## Real-world cases

- Drupal Fail2Install (CVE-2026-132165): TOCTOU race in installer reopened /core/install.php on production sites by exhausting database connection pools. Exploitation observed in wild within 24 hours of patch release. 12% success rate during PostgreSQL pool exhaustion; SQLite .php file drop + .htaccess bypass achieved RCE. Affected Drupal 10.x (before 10.6.22), 11.0.0-11.3.21, 11.4.0-11.4.12. ~31,500 of 55,800 Shodan-visible Drupal sites on affected branches; ~15,000 on EOL branches 8-9 with no patch. [6615e25125b13cfb-webapp]

## Sources

- [6615e25125b13cfb-webapp](https://www.stepsecurity.io/blog/fail2install-cve-2026-132165)
