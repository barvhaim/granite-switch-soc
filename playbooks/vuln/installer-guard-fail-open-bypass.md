---
agent: vuln
version: 1
updated: '2026-12-15'
last_confirmed: '2026-12-15'
sources: 1
claims: 32
single_source_claims: 22
uncited_claims: 10
confidence: low
from_proposal: 20261205-165618.json
---

# Fail-open "already installed" guards and installer re-entry (resource exhaustion as a security primitive)

## When it applies
- Web applications that ship a web installer or setup wizard (install.php, /setup, /installation) that is supposed to refuse to run once the site is installed. [f8d0d1935ac4bbfb-vuln]
- Any security check that decides state by attempting an operation (database connection, file read, remote call) and treats an error as a negative answer ("not installed", "not licensed", "not in maintenance"). [f8d0d1935ac4bbfb-vuln]
- Exploited-in-the-wild example: Drupal Fail2Install (CVE-2026-132165), Drupal 8.9 through 11, pre-auth RCE, added to KEV. One source. [f8d0d1935ac4bbfb-vuln]

## Root cause in one sentence
The installer decides "is this site installed?" by checking database connectivity, and it reads a connection failure as "not installed" when it should fail closed. An attacker who can force failures re-opens the installer on a live site. [f8d0d1935ac4bbfb-vuln]

## The Drupal chain (how it was found and exploited)
Searchlight Cyber found this by reading Drupal core's installer guard logic, then testing failure induction against live Apache and PHP-FPM deployments with MySQL and PostgreSQL. [f8d0d1935ac4bbfb-vuln]
1. **Force check failures with resource exhaustion.** Three techniques worked:
   - file-descriptor exhaustion (EMFILE);
   - exhausting the database connection pool;
   - exhausting TCP source ports. [f8d0d1935ac4bbfb-vuln]
2. **Win the race across sequential checks.** The guard runs several connectivity checks. The attacker needs FAIL, FAIL, SUCCESS: the first two failures open the installer and the third success lets installation proceed. [f8d0d1935ac4bbfb-vuln]
3. **Get a file write from the installer.** The database form accepts an arbitrary SQLite path with no extension restriction, so the attacker creates a `.php` database file under the document root. [f8d0d1935ac4bbfb-vuln]
4. **Inject content into the file.** PHP code submitted as the site name is written into that SQLite file. [f8d0d1935ac4bbfb-vuln]
5. **Execute it.** The stock .htaccess blocks direct access, but an Apache RewriteRule path-handling weakness lets the attacker run the file. The post does not detail the exact pattern. [f8d0d1935ac4bbfb-vuln]

## Investigation path (audit)
1. Find the installer entry guard. List every check it runs, in order, and what each one does on an exception or timeout. Flag any `catch` that leads to "not installed" or "continue". [f8d0d1935ac4bbfb-vuln]
2. Check whether the guard runs the same check several times (per request, per step, per form). Repeated checks are where FAIL/FAIL/SUCCESS sequences come from. [f8d0d1935ac4bbfb-vuln]
3. In a lab, induce failures between checks and see which ones flip state:
   - lower `ulimit -n` (EMFILE);
   - lower the database's max_connections;
   - narrow the ephemeral port range. [f8d0d1935ac4bbfb-vuln]
4. Once past the guard, list the installer's write primitives:
   - database paths (SQLite), config file paths, upload or log locations;
   - whether the extension is validated;
   - whether the target can sit under the webroot;
   - which user-supplied fields (site name, admin name) end up inside the written file. [f8d0d1935ac4bbfb-vuln]
5. Check whether the server will execute that file. Test path-encoding and RewriteRule variants against the stock .htaccess or nginx rules, not just a direct request. [f8d0d1935ac4bbfb-vuln]
6. Reproduce end to end on a lab instance before calling it confirmed. Note that the race's reliability under real latency is unquantified. [f8d0d1935ac4bbfb-vuln]

## Variant hypotheses (checks to run)
- Other CMSes with web installers (WordPress wp-admin/install.php, Joomla installation/, PrestaShop install/): does an "installed?" check fail open on a database error? [f8d0d1935ac4bbfb-vuln]
- Upgrade and update scripts, maintenance-mode flags and license checks that read state from the database and default to permissive on error. [f8d0d1935ac4bbfb-vuln]
- Installers and config tools that let a user choose a SQLite path: grep for SQLite DSN construction from request input, then check extension and webroot validation. [f8d0d1935ac4bbfb-vuln]

## Detection ideas
- Requests to install.php (or the platform's equivalent) on instances whose installation has already completed. Track install state as a prerequisite for this alert. [f8d0d1935ac4bbfb-vuln]
- EMFILE, too_many_connections or connection_refused errors within seconds to minutes of an install.php access. [f8d0d1935ac4bbfb-vuln]
- New `.php` files under the webroot that are actually SQLite databases (the file begins with the SQLite header). Also watch for admin accounts created by an installer run on a live site. [f8d0d1935ac4bbfb-vuln]

## Pitfalls
- Do not file resource exhaustion as "just DoS". Here it was the primitive that crossed the trust boundary. [f8d0d1935ac4bbfb-vuln]
- The affected-targets list includes PHP-FPM stacks, but the final execution step is described for Apache. Verify the execution step separately on each stack. [f8d0d1935ac4bbfb-vuln]

## Sources
- f8d0d1935ac4bbfb-vuln: https://thehackernews.com/2026/11/drupal-fail2install-exploit-details.html (Drupal Fail2Install CVE-2026-132165)
