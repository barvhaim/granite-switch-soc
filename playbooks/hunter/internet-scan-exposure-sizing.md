---
agent: hunter
version: 1
updated: '2026-12-15'
last_confirmed: '2026-12-15'
sources: 2
claims: 18
single_source_claims: 18
uncited_claims: 0
confidence: medium
from_proposal: 20261129-125015.json
---

# Sizing exposure for disclosed or leaked vulnerabilities with Internet scanning data

## When it applies
- A vendor pre-announces or leaks a critical flaw (often before patches) and you need to know how many assets are exposed, which matter most, and whether your own origins are reachable. Example: PHP CVE-2026-109618/-109619 in session.upload_progress, which is on by default since 5.4.0 [817b6690dc9bdf3f].
- This is research or exposure hunting, not incident response. The output is a prioritised remediation list, not a forensic plan [817b6690dc9bdf3f].
- Same pattern as appliance/NAS cases: asset exposure and version inventory come before endpoint detections [9c59a38943c4d0ce].

## Investigation path (ordered, from broad to narrow)
1. **Advisory first**: list affected branches, fixed releases, default-on features and EOL branches. EOL branches with the feature enabled will never be patched [817b6690dc9bdf3f].
2. **Broad fingerprint**: count every host identifiable as the product, including those that hide versions. In VT Internet Scanning: `entity:ip port_service_cpe:php` gave ~5.1M PHP hosts, ~3.8M with open ports [817b6690dc9bdf3f].
3. **Version disclosure split**: only ~1.1M (about 1 in 5) disclosed a version string. Group them into supported, EOL-vulnerable and predates-the-feature buckets with `port_banner:"PHP/x.y."` [817b6690dc9bdf3f].
4. **"Up to date but still vulnerable"**: filter on the exact latest pre-fix release strings. ~85K hosts ran the newest available build, so even diligent operators had no lead time [817b6690dc9bdf3f].
5. **Stack/app context**: add web server and application CPEs (Apache, nginx, WordPress, Laravel, Nextcloud, phpMyAdmin, Roundcube) to rank high-value targets [817b6690dc9bdf3f].
6. **Match the leaked exploit profile**: if leaked material names a specific stack/OS, pivot from the HTTP banner to a co-exposed SSH banner to identify the OS build. Bracket syntax pins conditions to a port: `port_service_version[22]:"9.6p1 Ubuntu"`. This cut ~3.5K LiteSpeed+PHP hosts down to a few hundred with known Ubuntu/Debian builds [817b6690dc9bdf3f].
7. **Your own estate**: `entity:ip port_service_cpe:php asn:<your_ASN> port_status:open` finds origins that are directly reachable and so get no protection from edge WAF emergency rules [817b6690dc9bdf3f].
8. **Adversary infrastructure**: add `positives:5+` to find malicious hosts running the same stack (a stealer panel turned up here). Useful for takedown and pivoting [817b6690dc9bdf3f].
9. **Weaponisation clock**: watch `entity:collection collection_type:report "CVE-…"` and submissions. The leaked archive reached VT under 15 min after the write-up URL [817b6690dc9bdf3f].

## Detection / hunt ideas
- VT Internet Scanning queries, one per EOL branch (from card) [817b6690dc9bdf3f]:
```query
entity:ip port_service_cpe:php port_banner:"PHP/7.4." port_status:open
entity:ip port_service_cpe:php port_banner:"LiteSpeed" port_banner:"PHP/8.2.34" port_service_version[22]:"9.6p1 Ubuntu"
entity:ip port_service_cpe:php asn:<your_ASN> port_status:open
```
- Config exposure (heuristic): inventory `session.upload_progress.enabled` from php.ini/phpinfo across internal assets. Disabling it is an interim mitigation, though community analysis suggests it may not cover every vector [817b6690dc9bdf3f].
- Origin bypass test: for each WAF-fronted PHP origin, try a direct connection. If it's reachable, treat it as exposed [817b6690dc9bdf3f].

## Pitfalls
- About 80% of hosts hide versions (expose_php=Off, proxies). Fingerprint them with secondary signals (PHPSESSID cookies, framework headers, app CPEs) and report the undisclosed population separately rather than assuming it's safe [817b6690dc9bdf3f].
- Distro packages may backport fixes without changing the upstream version string. The card leaves this open, so check distro advisories before calling an EOL-looking banner unpatched [817b6690dc9bdf3f].
- Co-exposed services (SSH ~394K, MySQL ~233K, RDP ~68K among PHP hosts) are both fingerprinting pivots and fallback attack paths. Include them in remediation [817b6690dc9bdf3f].

## Sources
- 817b6690dc9bdf3f-hunter: https://blog.virustotal.com/2026/10/sizing-php-exposure-window-for-cve-2026.html
- 9c59a38943c4d0ce-hunter: https://thehackernews.com/2026/11/synology-nas-devices-targeted-in.html
