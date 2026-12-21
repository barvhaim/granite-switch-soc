---
agent: vuln
version: 1
updated: '2026-12-15'
last_confirmed: '2026-12-15'
sources: 2
claims: 29
single_source_claims: 12
uncited_claims: 12
confidence: low
from_proposal: 20261205-165950.json
---

# Installer / setup-script re-entry on live sites (TOCTOU via resource exhaustion)

## When it applies
- A CMS or framework ships a web installer (install.php, setup.php, /installer) that stays reachable after installation. [2a09216dda16ef09, 6615e25125b13cfb]
- An advisory says "anonymous users can reinstall under specific conditions". Read "specific conditions" as state or error handling that an attacker can influence. [2a09216dda16ef09, 6615e25125b13cfb]

## Root cause (Drupal CVE-2026-132165, "Fail2Install")
The installer checks "is the site installed?" several times. The early checks swallow database errors as "not installed yet"; the source comment says "Do not trigger an error if the database query fails, since the database might not be set up yet". Only the later requirements check stops on a database error. An attacker who makes the early queries fail on a live site, by exhausting database connections, reaches the database-configuration form without authentication. [6615e25125b13cfb]

The bug was first found by an automated open-source scanner (Anthropic's OSS Scanner). It has been exploited in the wild since 2026-11-19, and it is in CISA KEV. [2a09216dda16ef09, 6615e25125b13cfb]

## Investigation path
1. **Find every installed-state check.** Grep the installer (Drupal: core/install.php, core/includes/install.core.inc) for each place it decides whether the site is installed. For each one, record what happens on error: fail open ("not installed") or fail closed. Grep for error-suppression comments near those checks. [6615e25125b13cfb]
2. **Ask whether an attacker can make the early check fail and the later one pass.** Shared resources that a request flood can exhaust in default deployments include:
   - Apache with PostgreSQL: 150 PHP workers against 100 database connections.
   - Apache with MySQL: 151 connections, and invalid UTF-8 in the Referer header makes each request open two connections.
   - PHP-FPM: about 28,232 outgoing ports, exhausted at roughly 471 connections per second because of TIME_WAIT. [6615e25125b13cfb]
   Read the default configuration of the official Docker image, not just the code. [6615e25125b13cfb]
3. **Turn installer access into code execution.** Look for installer fields that become file paths. Drupal's installer accepts a SQLite database path such as web/modules/x.php and creates the file. In the official image www-data owns web/modules, web/themes and web/sites. The site-name field is stored in that SQLite file, so PHP placed in the site name is written into a .php file. [6615e25125b13cfb]
4. **Bypass the path filter.** Drupal's stock .htaccess allows PHP only under /core and checks only the URL suffix. A request to /modules/x.php/core/x.php passes the check, and Apache runs /modules/x.php. Test extra path segments before and after the allowed part of any path filter. [6615e25125b13cfb]
5. **Reproduce.** The researchers used Drupal 11.4.12 with Apache, mod_php and PostgreSQL in the official-image layout. During a 20-second flood, about 12% of install.php requests returned "Database configuration" on the live site, and the planted file then executed. This is a reproduced result from one source. [6615e25125b13cfb]
6. **Diff the fix and re-test it under the same flood.** Commit a15a19b (11.4.13) makes four changes:
   - database errors stop the installer with "Requirements problem";
   - a finished installation cannot be resumed;
   - a session token blocks takeover of an install in progress;
   - the installer no longer runs chmod on settings.php.
   The .htaccess suffix bypass is **still present** in 11.4.13. [6615e25125b13cfb]

## Variant hypotheses (checks to run)
- For WordPress, Joomla and other CMS installers, check four things:
  - Is the installed state decided by a database query?
  - Do different checks handle errors differently?
  - Can the attacker exhaust connections, ports or locks?
  - Does the installer write files to paths the attacker controls? [6615e25125b13cfb, 2a09216dda16ef09]
- Elsewhere in Drupal, look for other code paths that treat a database error as "safe to proceed". [6615e25125b13cfb]
- Check whether nginx path handling allows the same `/x.php/core/x.php` style bypass. This is untested. [6615e25125b13cfb]

## Detection ideas
- Any GET or POST to /core/install.php on an installed site, especially a 200 response titled "Database configuration". [6615e25125b13cfb, 2a09216dda16ef09]
- Strongest signal: a burst of database refusals within about 60 seconds of install.php hits. Refusals are PostgreSQL "FATAL: sorry, too many clients already" and MySQL errors 1040 and 2002. Refusals alone may just be load, and install.php hits alone may just be scanning. Detect the exhaustion that makes a race winnable, not only the target endpoint. [6615e25125b13cfb]
- .php files that start with "SQLite format 3" under the web root. [6615e25125b13cfb]
- Access-log requests matching `\.php/core/[^ ]*\.php`. [6615e25125b13cfb]

## Pitfalls
- News coverage describes the condition as "web server can write settings.php". The real root cause is the fail-open early check, and write access is just one precondition. [2a09216dda16ef09, 6615e25125b13cfb]
- Banner scans cannot tell patched from vulnerable: X-Generator shows only the major version. [6615e25125b13cfb]
- Patching does not close the .htaccess bypass. You still need read-only code directories and to deny install.php. [6615e25125b13cfb]

## Sources
- 6615e25125b13cfb: https://www.stepsecurity.io/blog/fail2install-cve-2026-132165
- 2a09216dda16ef09: https://www.bleepingcomputer.com/news/security/hackers-now-exploit-critical-drupal-rce-flaw-to-hijack-sites/
