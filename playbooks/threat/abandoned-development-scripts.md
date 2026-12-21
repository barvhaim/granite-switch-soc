---
agent: threat
version: 1
updated: '2026-12-15'
last_confirmed: '2026-12-15'
sources: 1
claims: 56
single_source_claims: 19
uncited_claims: 37
confidence: low
from_proposal: 20261118-163111.json
---

# Scanning for abandoned development and test scripts (mail relay, debug endpoints, config backups)

## When it applies
- Web application security audits where development artifacts (test scripts, debug endpoints, config backups) may have been left in production.
- Incident response to spam relay abuse, unauthorized email sending, or reconnaissance scanning targeting web servers.
- Investigations of opportunistic scanning campaigns that target filename patterns (test, debug, mail, config) rather than specific CVEs.
- Security assessments of e-commerce, PHP-based platforms, or organizations with poor code deployment hygiene.

## Triage signals
- HTTP requests targeting email-related PHP scripts with 'test' or 'mail' in the filename: `/mailtest.php`, `/sendmail.php`, `/test-mail.php`, `/testemail.php`, `/email-test.php`. [a560b2ea40ec8740-threat]
- Requests to config or debug endpoints: `/config/mail_config.php`, `/mail_config.php`, `/debug.php`, `/test.php`. [a560b2ea40ec8740-threat]
- Query parameters attempting to control email recipients: `?email=`, `?to=`, `?recipient=`, `?send=`. [a560b2ea40ec8740-threat]
- Web server processes spawning mail binaries (sendmail, postfix, exim) or making SMTP connections from PHP/web scripts. [a560b2ea40ec8740-threat]
- Files matching test/debug/temp patterns in publicly accessible web directories discovered via Google dorking, GitHub Gist, or Shodan. [a560b2ea40ec8740-threat]

## Investigation path
1. **When investigating scanning campaigns targeting web paths with 'test', 'debug', 'config', or 'mail' substrings, prioritize the hypothesis that attackers are hunting for forgotten development artifacts rather than exploiting specific CVEs.** Analyze request patterns in web logs for common development script names: `mailtest.php`, `test-mail.php`, `sendmail.php`, `email-test.php`, `config.php`, `debug.php`, `temp.php`. Also check for patterns in directory names: `/test/`, `/debug/`, `/config/`, `/backup/`, `/old/`. These scans are opportunistic, targeting poor deployment hygiene rather than known vulnerabilities. [a560b2ea40ec8740-threat]

2. **For email relay abuse patterns, check honeypot or web logs for parameter patterns indicating arbitrary recipient control.** Look for query parameters like `email=`, `to=`, `recipient=`, `send=` in GET or POST requests to mail-related PHP scripts. Attackers test whether the script accepts arbitrary recipient addresses for spam relay abuse. Example from card: a mailtest.php script that accepts `?email=attacker@example.com` and sends server configuration details to that address. [a560b2ea40ec8740-threat]

3. **Search for representative vulnerable script examples using Google dorking, GitHub Gist, or Shodan to understand the full attack surface.** When the post describes scanning patterns but lacks payload details, use search operators:
   - Google: `inurl:mailtest.php` or `inurl:sendmail.php`
   - GitHub Gist: search for `mailtest.php` or `sendmail.php`
   - Shodan: `http.html:"mailtest"` or `http.title:"test mail"`
   
   Example from card: researcher found a representative mailtest.php script on GitHub Gist that accepts arbitrary `$_GET['email']` parameter, includes explicit warning comment 'DONT FORGET TO DELETE THIS SCRIPT WHEN FINISHED', and exfiltrates server configuration (HTTP_HOST, SERVER_NAME, REMOTE_ADDR) via PHP `mail()` function. This reveals that these are debug tools left in production, not intentional features. [a560b2ea40ec8740-threat]

4. **Enumerate PHP files on web servers matching test/debug/mail/sendmail/config patterns and grep for vulnerable code patterns.** Use file system access (via incident response, pentest, or security scanning) to:
   - List PHP files containing 'test', 'mail', 'sendmail', 'debug', 'config', 'temp', 'backup' in filename
   - Grep for `mail()` function calls with `$_GET`, `$_POST`, or `$_REQUEST` variables as the first parameter (recipient address)
   - Flag scripts without input validation (no filter_var, regex, whitelist checks on email parameter)
   - Flag scripts with comments like 'DELETE', 'TODO', 'REMOVE', 'TEST ONLY'
   - Cross-reference against deployment manifests or source control to identify unauthorized files
   
   This proactive hunt identifies vulnerable scripts before attackers do. [a560b2ea40ec8740-threat]

5. **Test discovered mail endpoints manually following this reconnaissance order:** (a) Supply your own email address to the `to=`/`email=`/`recipient=` parameter and check if mail is received (confirms functionality). (b) Test for header injection by inserting newlines in the recipient field: `to=victim@example.com%0ABcc:attacker@example.com`. (c) Test arbitrary recipient control by supplying an unrelated address and checking if mail is delivered. This establishes whether the script can be abused for spam relay. [a560b2ea40ec8740-threat]

6. **Expand enumeration checklist beyond obvious paths.** Check:
   - Root web directory: `/mailtest.php`, `/sendmail.php`, `/test.php`, `/debug.php`
   - `/config/` directory: `/config/mail_config.php`, `/config/test.php`
   - Expand patterns to `*test*.php`, `*debug*.php`, `*temp*.php`, `mail*.php`, `send*.php`, `*backup*.php`, `*.old`, `*.bak`, `*.swp`
   - Common directories: `/admin/`, `/test/`, `/debug/`, `/temp/`, `/backup/`, `/old/`, `/dev/`
   
   This broader scope captures more development artifact patterns. [a560b2ea40ec8740-threat]

7. **Cross-reference scanning activity with spam infrastructure trends and underground forum activity to determine campaign scope.** When honeypots show resurgence of 'classic' attack patterns like mail relay abuse:
   - Check underground forums for recent tutorials, tool releases, or discussions about mail relay abuse
   - Correlate source IPs with known spam infrastructure, residential proxies, or cloud providers
   - Analyze whether scanning is isolated probing or part of coordinated campaign (volume, timing, target overlap)
   - Track whether scans are followed by actual exploitation attempts (mail relay usage, spam sending)
   
   This distinguishes opportunistic rotational scanning from targeted campaigns. [a560b2ea40ec8740-threat]

8. **Correlate mail relay abuse with spam monetization vectors, not payload delivery chains.** Treat mail relay abuse separate from infostealer/loader traffic unless you observe chaining behavior (e.g., phishing emails leading to malware downloads). Mail relay is typically monetized via spam, not as part of multi-stage intrusion chains. [a560b2ea40ec8740-threat]

## Detection ideas
- **WAF/log rule for test/debug script access:** Alert on requests to paths matching `/(mailtest|sendmail|test-?mail|testemail|mail_?config|email-?test|debug|temp|backup|old)\.php` or directories `/test/`, `/debug/`, `/config/`, `/backup/`, `/old/`. [a560b2ea40ec8740-threat]
- **Parameter-based detection:** Flag requests where URI query contains `email=` or `to=` or `recipient=` AND URI path ends with `.php` AND path contains 'mail' or 'test' or 'send'. [a560b2ea40ec8740-threat]
- **Code-level detection during CI/CD:** In deployment pipeline or security scanning, flag PHP scripts in web root containing both `mail()` function calls AND direct `$_GET`/`$_POST`/`$_REQUEST` parameter usage for recipient addresses without validation (no `filter_var()`, no regex checks, no whitelist). [a560b2ea40ec8740-threat]
- **Deployment manifest diff:** CI/CD controls that diff production deployments against approved manifests and block files matching test/debug/temp/backup patterns that were not explicitly approved. [a560b2ea40ec8740-threat]
- **Process monitoring:** Alert on web server processes (php-fpm, apache, nginx worker) spawning mail binaries (sendmail, postfix, exim) or making SMTP connections (port 25, 587, 465) without corresponding approved mail functionality. [a560b2ea40ec8740-threat]

## Response checks
- Remove all development artifacts from production web servers: test scripts, debug endpoints, config backups, temp files.
- Implement CI/CD controls that diff production deployments against approved manifests and block unapproved files.
- Enforce code review and deployment checklists that explicitly verify removal of test/debug code before production release.
- Rotate credentials and secrets that may have been exposed via test scripts (API keys, database passwords, SMTP credentials).
- Review mail server logs for unauthorized relay attempts or spam sending from production web servers.
- Implement input validation on any legitimate mail functionality: use `filter_var(FILTER_VALIDATE_EMAIL)`, whitelist allowed recipient domains, implement rate limiting.
- Consider dedicated mail services (SendGrid, Mailgun) with API authentication instead of exposing SMTP or mail() functionality directly from web applications.

## Pitfalls
- **Mail relay abuse is opportunistic, not CVE-driven.** These scans target poor deployment hygiene (leftover test scripts) rather than specific CVEs. CVE-2000-0411 is cited as historical context but is not the exploitation vector. Do not wait for CVE disclosures to trigger remediation; proactively hunt for development artifacts. [a560b2ea40ec8740-threat]
- **Google dorking and GitHub Gist searches reveal the attack surface.** When investigating scanning patterns without payload details, use search operators to find representative vulnerable scripts. This often uncovers the full functionality and risk. [a560b2ea40ec8740-threat]
- **Code comments like 'DONT FORGET TO DELETE THIS SCRIPT WHEN FINISHED' are smoking guns.** These indicate the script was intended as temporary tooling, not production code. Flag such comments during code review and security scanning. [a560b2ea40ec8740-threat]
- **File reputation will not catch development artifacts.** As noted in the card, dropper scripts had 0% detection on VirusTotal. Leftover test scripts are legitimate code with vulnerable functionality, not malware. Use process-tree monitoring, egress telemetry, and code hygiene checks instead of relying on AV/EDR signatures. [a560b2ea40ec8740-threat]
- **Scanning volume and source IP analysis is critical for attribution.** Determine whether scans represent isolated probing, coordinated campaign, or rotational scanning by analyzing volume, timing, source IPs, and follow-on exploitation attempts. Correlate with underground forum activity and spam infrastructure trends. [a560b2ea40ec8740-threat]

## Open questions
- What volume of scanning traffic was observed in the SANS honeypot data—isolated probing or coordinated campaign?
- Are these scans followed by actual exploitation attempts (spam relay usage) or just reconnaissance?
- Which source IPs or ASNs are driving this scanning activity—residential proxies, cloud providers, or known spam infrastructure?
- Is there overlap between the IPs scanning for mail scripts and IPs scanning for credential/secret files mentioned in the SANS 'Leaderboard'?
- What parameters are being supplied in the requests—are attackers testing with probe email addresses or just enumerating endpoints?
- Has there been a recent release of a scanning tool or underground tutorial that would explain the timing of this resurgence?

## Sources
- a560b2ea40ec8740-threat: https://isc.sans.edu/diary/rss/33488
