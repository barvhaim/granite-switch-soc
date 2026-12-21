---
agent: hunter
version: 1
updated: '2026-12-15'
last_confirmed: '2026-12-15'
sources: 2
claims: 27
single_source_claims: 18
uncited_claims: 0
confidence: medium
from_proposal: 20261129-125015.json
---

# Magento / Adobe Commerce skimmer loaders stored in cms_block (scanner-evading, reinfecting)

## When it applies
- JavaScript loaders injected into the Magento database (cms_block.content, sometimes cms_page) rather than theme files. Example: a campaign since July 2025 hit 953 stores across five rotating loader domains [7a7dfb0e092f89ab][233d9310693a5023].
- Initial access through Magento file-upload flaws (PolyShell CVE-2026-48356, SessionReaper CVE-2025-54236). Persistence through webshells, rogue admin accounts and GSocket, so the loaders come back after patching [7a7dfb0e092f89ab][233d9310693a5023].

## How it was found
- Sansec eComscan crawled storefronts and scanned databases, and found the newest loader domain in cms_block of 83 stores. It was never in core_config_data or theme files. Sansec Watch CSP reports captured the final-stage payload [7a7dfb0e092f89ab].

## Triage signals
- `<script>` in cms_block content that reads `localStorage.getItem` (a stored payload key such as `fpCode`) and runs it through an `onclick` attribute rather than eval [7a7dfb0e092f89ab].
- Loader code that fingerprints the browser: `navigator.webdriver`, Selenium globals, ChromeDriver `cdc_` properties, GPU/CPU/memory, screen, timezone, languages, client hints. Suspected bots get HTTP 200 with no payload, so urlscan.io sees nothing [7a7dfb0e092f89ab][233d9310693a5023].
- Older variants: base64-encoded Keitaro TDS URLs with 6–8 char campaign aliases and `se_referrer`. A decoy response goes to bots, with a 24 h tracking cookie [7a7dfb0e092f89ab].
- Loader domains sit behind Cloudflare, return 404 on the front page and rotate every 3–4 months, sometimes with parallel domains registered minutes apart [7a7dfb0e092f89ab].
- Any file except `.htaccess` in `pub/media/custom_options/` or `pub/media/customer_address/`. Webshells there are disguised as PNGs [7a7dfb0e092f89ab].
- Mass rewrites: 471 stores injected within one hour, which means automated access through webshells [7a7dfb0e092f89ab][233d9310693a5023].

## Investigation path (ordered)
1. **Database first**: query cms_block and cms_page for loader patterns, and record `update_time`. It shows the attacker's latest write [7a7dfb0e092f89ab].
2. **Decide reinfection or new victim**: check scan history and backups for earlier loader generations. 60 of 83 stores on the newest domain had carried earlier loaders, so database access survived cleanup [7a7dfb0e092f89ab].
3. **Webshell sweep**: the pub/media directories above, plus known webshell names and PHP in writable media paths [7a7dfb0e092f89ab].
4. **Accounts**: list admin_user entries with creation times. Correlate new admins with suspicious PHP writes or exploit-pattern POSTs within 24 h rather than a blind 90-day list [233d9310693a5023].
5. **Backdoors beyond webshells**: GSocket (gs-netcat) processes and connections. A fully patched 2.4.7-p10 store was reinfected one hour after a clean scan, through a rogue admin (Sept 16) and GSocket (Sept 24) found in earlier scan records [7a7dfb0e092f89ab][233d9310693a5023].
6. **Payload capture**: scanners get decoys, so use real-user CSP reports or browser telemetry. A Dec 2025 payload served to logged-in customers led to a crypto-wallet (Ledger) typosquat [7a7dfb0e092f89ab].
7. **Cross-store timing**: line up infection timestamps across stores to spot exploitation waves and rank patching [233d9310693a5023].
8. **Remediate fully**: patch, delete webshells and rogue admins, remove backdoors, then rotate DB, admin and integration credentials. Cleaning the loader alone is temporary [7a7dfb0e092f89ab][233d9310693a5023].

## Detection ideas
- SQL (from card; add a table prefix if one is used). FP: legitimate custom blocks using localStorage (rare) [7a7dfb0e092f89ab].
```sql
SELECT block_id, identifier, update_time FROM cms_block
WHERE content LIKE '%fpCode%' OR content LIKE '%se_referrer%' OR content LIKE '%localStorage.getItem%'
   OR (content LIKE '%<script%' AND (content LIKE '%fetch(%' OR content LIKE '%XMLHttpRequest%' OR content LIKE '%navigator.webdriver%'));
```
- Filesystem: `find pub/media/custom_options/ pub/media/customer_address/ -type f ! -name '.htaccess'`. No legitimate files are expected there [7a7dfb0e092f89ab].
- YARA over CMS content exports (from card). FP: bot-detection libraries checking webdriver [7a7dfb0e092f89ab].
```yara
rule magento_cms_block_loader {
  strings:
    $fp1 = "fpCode" ascii
    $fp2 = "se_referrer" ascii
    $storage = "localStorage.getItem" ascii nocase
    $onclick = ".setAttribute(\"onclick\"," ascii
    $webdriver = "navigator.webdriver" ascii
    $cdc = "cdc_" ascii
  condition:
    ($storage and ($fp1 or $onclick)) or ($webdriver and $cdc) or $fp2
}
```
- Change heuristic: cms_block/cms_page updates with no matching admin audit entry, off-hours, from new IPs, or many blocks within 5 min [7a7dfb0e092f89ab][233d9310693a5023].
- Admin creation within 24 h of PHP writes in media paths (tighter than auditing all new admins) [233d9310693a5023].
- Proxy/DNS: newly registered domains serving JS with 404 front pages and short path aliases. Pull rotating domains from the expiring IOC store [7a7dfb0e092f89ab].

## Pitfalls
- URL scanners and sandboxes get the decoy. Use real-browser CSP telemetry to confirm, and never treat a clean urlscan as a clean store [233d9310693a5023][7a7dfb0e092f89ab].
- The localStorage cache keeps executing even after the domain is blocked or taken down. Customer-side impact outlasts the cleanup [7a7dfb0e092f89ab].
- Patched does not mean clean. Check accounts and backdoors on patched stores before signing off [233d9310693a5023][7a7dfb0e092f89ab].
- The card's webshell KQL uses Windows paths and a non-standard table. Rewrite it for Linux EDR/auditd [233d9310693a5023].

## Sources
- 7a7dfb0e092f89ab-hunter: https://sansec.io/research/magento-cms-block-loader-deepveindrilling
- 233d9310693a5023-hunter: https://www.infosecurity-magazine.com/news/hackers-infect-953-online-stores/
