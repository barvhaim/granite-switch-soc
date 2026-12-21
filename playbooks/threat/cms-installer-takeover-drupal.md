---
agent: threat
version: 1
updated: '2026-12-15'
last_confirmed: '2026-12-15'
sources: 2
claims: 27
single_source_claims: 17
uncited_claims: 3
confidence: medium
from_proposal: 20261205-214928.json
---

# CMS installer reopening and site takeover (Drupal Fail2Install CVE-2026-132165 and bypass CVE-2026-136716)

## When it applies
- Drupal 10/11 sites (also EOL 8/9) where `core/install.php` is reachable from the web, especially official Docker images and Apache/mod_php or PHP-FPM with PostgreSQL/MySQL. [6615e25125b13cfb, 61e3be14c2b6cad9]
- Signs of site takeover: an unexpected user 1 (superuser) change, a reinstalled site, unexplained HTTP 500 storms. [61e3be14c2b6cad9, 6615e25125b13cfb]
- Generalises to any app whose setup/install path decides 'already installed?' by a check that can be made to fail (a resource-exhaustion race). [6615e25125b13cfb]

## How the attack works
- The attacker floods uncached pages until the DB connection pool is exhausted (PostgreSQL default 100, MySQL 151), or on PHP-FPM until about 28k ephemeral ports run out (~471 conn/s). The installer's early 'is the DB populated' check then fails while later checks pass, so the installer reopens on a live site. [6615e25125b13cfb]
- The researcher's lab: Apache with 150 workers (as in the Docker image) and PG at 100 connections. 12% of install.php requests during the flood got the 'Database configuration' form. Smaller pools (25) made it easier. A MySQL trick (invalid UTF-8 in the Referer header) holds 2 connections per request, halving the flood needed. [6615e25125b13cfb]
- The attacker then points the site at its own DB, or at a SQLite file path such as `web/modules/x.php`, and puts PHP in the site-name field. Requesting `/modules/x.php/core/x.php` gets past the .htaccess rule (it allows URLs ending in `/core/*.php`) and runs the code on BOTH vulnerable and patched versions. It works because the Docker image gives www-data ownership of modules/themes/sites. [6615e25125b13cfb]
- Exploitation in the wild started within about 24h of the patch (first wave around 19 Nov). [6615e25125b13cfb]
- **Incomplete fix:** CVE-2026-136716 is actively exploited against sites in 'unusual or incomplete install states' that stayed open after the 132165 patch. The vulnerable state may not show in the UI, and a site may stop showing it once compromised. [61e3be14c2b6cad9]

## Investigation path
1. **Check exposure:** version (composer.lock / drush, not banners), whether install.php returns HTTP 200 on a finished site, and the install state. Treat the three together as one hunt. [6615e25125b13cfb, 61e3be14c2b6cad9]
2. **Correlate logs in one 60-second window:** DB refusals (PG 'FATAL: sorry, too many clients already'; MySQL 1040 'Too many connections' or 2002 'Cannot assign requested address'), HTTP 500 bursts (15,490 in 20 s in the lab) and GET/POST to `/core/install.php`. [6615e25125b13cfb]
3. **Check user 1 and the install state.** Compare user 1's mail, password and changed timestamp against a baseline. Read Drupal state `install_time`. Review settings.php for a changed DB target. [61e3be14c2b6cad9, 6615e25125b13cfb]
4. **Hunt for code execution:** `.php/core/*.php` URLs in access logs, and `*.php` files that start with the 'SQLite format 3' magic bytes. [6615e25125b13cfb]
5. **Use historical data** (old logs, DB backups from before the suspected compromise). Current state misses sites that were already exploited and have 'healed'. [61e3be14c2b6cad9]
6. **Treat it as credential theft:** settings.php DB credentials and the hash salt should be assumed exfiltrated. Rotate them. [6615e25125b13cfb]
7. **Verify the patch in a lab** by repeating the flood. Patched 11.4.13 returned 'Requirements problem' and no DB-config form. Then run update.php to fix DB-level state. [6615e25125b13cfb, 61e3be14c2b6cad9]

## Detection ideas
- Any request to `/core/install.php` on a finished site (continuous monitoring, not just during IR). [6615e25125b13cfb, 61e3be14c2b6cad9]
- DB pool-exhaustion errors together with installer requests (high fidelity, because the attack cannot be quiet). [6615e25125b13cfb]
- `\.php/core/[^ ]*\.php` in access logs, and SQLite-magic PHP files. [6615e25125b13cfb]
- Unexpected changes to user 1 (email/password/permissions). [61e3be14c2b6cad9]

## Response and hardening
- Patch, block install.php at the web-server level even after patching, chown web/modules away from the web-server UID (this breaks the SQLite drop), and set per-source DB/connection limits. A 20-connection per-source limit stopped single-origin floods in testing but not distributed ones. [6615e25125b13cfb]

## Pitfalls
- X-Generator banners show only the major version ('Drupal 11'), so banner scans cannot tell patched from vulnerable. [6615e25125b13cfb]
- **Conflict on exposure numbers:** one card says 31,500 sites are 'vulnerable' per StepSecurity scanning. The primary source says these are Shodan hits on affected branches (10/11), with about 15,000 more on EOL 8/9, and that banner scanning cannot confirm vulnerability. Read 31.5k as 'on affected branches', not confirmed vulnerable. [61e3be14c2b6cad9, 6615e25125b13cfb]
- The patch does not close the post-compromise `.php/core/` execution path. [6615e25125b13cfb]
- The exact install states targeted by CVE-2026-136716, and how it works, are undisclosed (one news source). [61e3be14c2b6cad9]

## Open questions
- What install states and request sequence does CVE-2026-136716 use? Is there a programmatic state check?
- Does the `.php/core/` bypass work on nginx + PHP-FPM?
- What infrastructure and targeting did the 19 Nov first-wave exploiters use?

## Sources
- 6615e25125b13cfb-threat: https://www.stepsecurity.io/blog/fail2install-cve-2026-132165
- 61e3be14c2b6cad9-threat: https://thehackernews.com/2026/11/drupal-warns-of-new-highly-critical.html
