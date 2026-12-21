---
agent: hunter
version: 1
updated: '2026-11-04'
last_confirmed: '2026-11-04'
sources: 1
claims: 26
single_source_claims: 23
uncited_claims: 3
confidence: low
from_proposal: 20261104-102309.json
---

# WordPress plugin missing-authorization flaws leading to RCE, file deletion or credential exposure

## When it applies
- A WordPress plugin with a missing authorization check on an admin AJAX endpoint, allowing unauthenticated callers to reach administrative functions. Example: CryptoPayment Gateway plugin CVE-2026-81648 (CVSS 10.0), which allows unauthenticated delete of arbitrary files, overwrite of payment gateway config, and cleartext wallet credential recovery [d80473442c7abc76].
- Observed exploitation attempts against the plugin from hosting/VPS infrastructure marketed as KYC-free [d80473442c7abc76].

## Triage signals
- Unauthenticated POST requests to /wp-admin/admin-ajax.php with plugin-specific action parameters [d80473442c7abc76].
- Web server account (www-data, apache, nginx, php-fpm pool user) issuing unlink/unlinkat against wp-config.php, wp-content/plugins/ or gateway config files [d80473442c7abc76].
- Plugin pulled from the WordPress directory with no vendor fix [d80473442c7abc76].
- Attack traffic from VPS/hosting ASNs marketing as anonymous or KYC-free [d80473442c7abc76].

## Investigation path
1. Public reports of exploitation attempts (e.g. Defused Cyber sensor/telemetry) confirm active exploitation of an unpatched CVSS 10.0 flaw [d80473442c7abc76].
2. Pull the vulnerability description and affected version range from NVD or WPScan [d80473442c7abc76].
3. Check for vendor fix and plugin status on the WordPress Plugin Directory [d80473442c7abc76].
4. For CryptoPayment Gateway: no known fix, plugin closed around 28 Aug 2026 for unspecified 'security issue', roughly 1,845 lifetime downloads [d80473442c7abc76].
5. Across web logs for the last 90 days, list unauthenticated POSTs to admin-ajax.php whose source ASN is a VPS/hosting provider and whose response status is 200 with a body length differing from the normal anonymous response. Group by source IP and by action parameter [d80473442c7abc76].
6. Hunt for file-system damage by the web server user: alert when the web server account issues unlink or unlinkat against wp-config.php, wp-content/plugins/*cryptopayment*/ or any gateway config file, and the event is not paired with a legitimate WordPress plugin update or admin session [d80473442c7abc76].
7. For crypto payment plugins, check for wallet key or config exposure as a separate hunt, and recommend key rotation as part of response [d80473442c7abc76].
8. Recommended remediation: remove the plugin, rotate wallet keys and audit for suspicious changes [d80473442c7abc76].

## Detection ideas
- Sigma (web access logs): unauthenticated admin-ajax POST to plugin action. Plugin AJAX action name is not given in the post, so the filter is generic and must be tuned to the real action name once known. FP risk: legitimate admin-ajax traffic from anonymous front-end visitors is common, so restrict to POST requests with action values not in the site's known-action allowlist, or to sources that are VPS/hosting ASNs. Breaks if the attacker uses GET or a renamed action [d80473442c7abc76].
```sigma
title: Unauthenticated admin-ajax POST to CryptoPayment plugin action
logsource:
  category: webserver
detection:
  selection:
    cs-method: POST
    cs-uri-stem|endswith: '/wp-admin/admin-ajax.php'
  plugin_action:
    cs-uri-query|contains:
      - 'cryptopayment'
      - 'crypto_payment'
      - 'cpg_'
  condition: selection and plugin_action
level: high
```
- Heuristic (auditd/EDR): hunt for file-system damage by the web server user. Only useful if auditd or EDR captures unlink/unlinkat syscalls. Expect noise from normal WordPress cache and upload cleanup, so scope to wp-config.php, the plugin directory, and the payment gateway config files. Breaks if the attacker deletes via a PHP call that is not audited [d80473442c7abc76].
```
Hunt: alert when the web server account (www-data, apache, nginx, or the php-fpm pool user) issues unlink or unlinkat against wp-config.php, wp-content/plugins/*cryptopayment*/ or any gateway config file, and the event is not paired with a legitimate WordPress plugin update or admin session. Example auditd filter: -a always,exit -F arch=b64 -S unlink,unlinkat -F uid=33 -F dir=/var/www/html/wp-content/plugins/ -k wp_delete
```
- Heuristic (web logs + IP reputation): hunt for the source of the attack. Hosting ASNs carry legitimate traffic too, so use this as a triage prioritiser, not a block list. Pair with the Sigma rule above to cut false positives [d80473442c7abc76].

## Pitfalls
- For unauthenticated WordPress plugin flaws, start with web logs for POST requests to /wp-admin/admin-ajax.php and filter by the plugin's action parameter. Build the allowlist of legitimate actions per site first to limit false positives [d80473442c7abc76].
- When a plugin is pulled from the directory with no fix, treat every installed copy as compromised until proven otherwise. Hunt for file deletion or config changes by the web server user, not only for the exploit request [d80473442c7abc76].
- Crypto payment plugins hold wallet secrets. Check for wallet key or config exposure as a separate hunt, and recommend key rotation as part of response, because the attacker may have already read the secrets [d80473442c7abc76].
- Attack infrastructure that advertises KYC-free or anonymous VPS hosting is a triage signal. Use it to prioritise alerts, but never block on hosting type alone because legitimate traffic also comes from VPS ranges [d80473442c7abc76].
- Vendor and news write-ups often omit the endpoint name and request format. When that happens, say so in the detection notes and reconstruct the rule with a generic action pattern, then tune it once a PoC or WPScan entry is available [d80473442c7abc76].
- Check the NVD description and WPScan entry for the exact affected version range and the fix status before assuming a patch exists [d80473442c7abc76].

## Sources
- d80473442c7abc76-hunter: https://thehackernews.com/2026/11/attackers-target-unpatched.html