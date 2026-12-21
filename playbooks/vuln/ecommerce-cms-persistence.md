---
agent: vuln
version: 1
updated: '2026-11-04'
last_confirmed: '2026-11-04'
sources: 2
claims: 48
single_source_claims: 17
uncited_claims: 31
confidence: low
from_proposal: 20261104-142607.json
---

# E-commerce CMS database persistence (skimmers in CMS blocks/pages)

## When it applies
- Investigating compromised e-commerce platforms (Magento, WooCommerce, Shopify) where filesystem cleanup doesn't remove the infection.
- Hunting for payment skimmers or malicious JavaScript that survives reinstalls and patches.
- Analyzing campaigns that reinfect cleaned stores or target multiple victims with centralized C2.

## Root cause pattern
Traditional web shells live in the filesystem and are removed by reinstalling or patching. Database-persisted skimmers inject JavaScript into CMS content tables (Magento's `cms_block.content`, `cms_page.content`, WordPress `wp_posts`) where they survive filesystem cleanup. The injected JavaScript typically:
1. Loads an external C2 domain that serves conditional payloads.
2. Fingerprints the visitor to distinguish real browsers from scanners.
3. Caches payload code in `localStorage` for offline execution.
4. Targets payment forms or cryptocurrency wallets. [7a7dfb0e092f89ab-vuln]

The deepveindrilling.com campaign demonstrates this at scale: 953 Magento stores infected since July 2025, JavaScript loaders injected into `cms_block` table, domain rotation every 3-4 months, payload delivery gated by browser fingerprinting. [7a7dfb0e092f89ab-vuln]

## Investigation path
1. **Query CMS content tables** for JavaScript patterns. For Magento, run:
   ```sql
   SELECT block_id, identifier, update_time FROM cms_block WHERE content LIKE '%localStorage.getItem%' OR content LIKE '%se_referrer%' OR content LIKE '%setAttribute("onclick"%';
   SELECT page_id, identifier, update_time FROM cms_page WHERE content LIKE '%localStorage.getItem%' OR content LIKE '%se_referrer%' OR content LIKE '%setAttribute("onclick"%';
   ```
   Adjust for table prefixes and platform (WordPress `wp_posts`, WooCommerce extensions). [7a7dfb0e092f89ab-vuln]
2. **Extract and analyze the loader JavaScript**:
   - Identify the C2 domain(s) being loaded.
   - Check for localStorage read/write: what keys are used? (`fpCode`, `136c1e07507f4a97`, campaign-specific names).
   - Look for fingerprinting code: `navigator.webdriver`, `window.document.$cdc_`, `window.document.$wdc_`, WebGL GPU extraction, screen/CPU/memory checks.
   - Decode obfuscation: base64-encoded URLs, `setAttribute` with `onclick` for `eval` bypass. [7a7dfb0e092f89ab-vuln]
3. **Correlate C2 domain with registration dates**: Operators typically register C2 domains 1-7 days before mass deployment. Query domain WHOIS for registration date, then search logs for first-seen infection timestamps. This gives a hunting window in fresh domain feeds. [7a7dfb0e092f89ab-vuln]
4. **Check filesystem for file upload artifacts** (initial compromise vector):
   - Magento: `pub/media/custom_options/`, `pub/media/customer_address/` for files disguised as images (`*.png`, `*.jpg`) containing PHP code.
   - Look for PolyShell (CVE-2026-48356) and SessionReaper (CVE-2025-54236) upload paths.
   - Search for known backdoor filenames: `accesson.php`, GSocket artifacts. [7a7dfb0e092f89ab-vuln]
5. **Identify persistence mechanism beyond database**:
   - Query `admin_user` for rogue accounts created within 48 hours of infection.
   - Check for cron jobs or scheduled tasks that rewrite the CMS blocks if cleaned.
   - Look for processes that phone home to C2 infrastructure even after webshell removal. [7a7dfb0e092f89ab-vuln]
6. **Capture actual payload delivery** (requires real or realistic browser):
   - Visit an infected store with a real browser (not automated tooling).
   - Monitor CSP violation reports if CSP is deployed.
   - Use `urlscan.io` or similar to capture the full chain: loader → fingerprinting → payload.
   - Automated browsers receive empty or decoy responses (e.g., `QWE=123;`); real users receive the skimmer. [7a7dfb0e092f89ab-vuln]
7. **Hunt for campaign infrastructure**:
   - Track expired C2 domains that get re-registered; old victim stores may still load them, creating accidental data leaks.
   - Correlate infection timestamps for mass events (e.g., 471 stores in one hour indicates automated exploitation).
   - Search for Keitaro TDS patterns: `se_referrer=`, `&se_referrer=`, campaign aliases. [7a7dfb0e092f89ab-vuln]

## Variant hypotheses
- Other e-commerce platforms with CMS functionality (WooCommerce, PrestaShop, OpenCart, Shopify apps) may have similar database-injected JavaScript in content or theme tables. [7a7dfb0e092f89ab-vuln]
- To find variants of localStorage-cached payload execution, search for code that reads a key and executes it via `setAttribute`/event handlers instead of `eval`—this bypasses CSP and static analysis looking for direct `eval()` calls. [7a7dfb0e092f89ab-vuln]
- When one campaign domain is blocked, operators rotate to new domains; monitor for DNS changes in infected stores and recently-registered domains matching naming patterns (random strings, generic terms + TLDs like `.click`, `.top`). [7a7dfb0e092f89ab-vuln]
- For TDS-based malware campaigns, the same Keitaro or custom TDS infrastructure may be reused across multiple skimmer families; pivot on TDS-specific URL parameters and response patterns. [7a7dfb0e092f89ab-vuln]

## Detection ideas (runtime)
- Flag JavaScript in `cms_block.content` or `cms_page.content` that reads from localStorage and executes the value via `setAttribute`/`onclick` or `eval`.
- Monitor for CMS content updates that inject `<script>` tags loading recently-registered external domains behind Cloudflare with no legitimate business presence.
- Detect localStorage keys with random alphanumeric names (e.g., `136c1e07507f4a97`) being read and executed.
- Alert on JavaScript that sends browser fingerprints (checking `navigator.webdriver`, `$cdc_`, WebGL GPU, CPU/memory) to external domains.
- Track `authorization_servers` changes between sessions for the same resource URL (related OAuth pattern, but similar trust-boundary concept). [86776afe0b0cd739-vuln]

## Detection ideas (forensic)
- Query `cms_block` and `cms_page` tables for entries with `update_time` clustered around known mass infection dates.
- Search for `admin_user` accounts created within 48 hours of `cms_block` updates that injected JavaScript.
- Check for files in `pub/media/custom_options/`, `pub/media/customer_address/` with mismatched extensions (PHP code in `*.png` files).
- Correlate outbound DNS queries for C2 domains with admin login times to identify compromised accounts. [7a7dfb0e092f89ab-vuln]

## Pitfalls
- Filesystem cleanup (reinstall, patch, file restore) will not remove database-injected loaders. Always query CMS content tables. [7a7dfb0e092f89ab-vuln]
- Automated scanners receive decoy or empty responses from TDS-gated skimmers. Use real browsers or realistic fingerprints to capture actual payloads. [7a7dfb0e092f89ab-vuln]
- Patching CVE-2026-48356 (PolyShell) and CVE-2025-54236 (SessionReaper) stops initial compromise but doesn't remove persistence via rogue admin accounts, backdoors, or database injections. [7a7dfb0e092f89ab-vuln]
- CSP violation reports are useful for detection but only work if CSP is deployed and reports are monitored. Many e-commerce stores lack CSP or set it to report-only without monitoring. [7a7dfb0e092f89ab-vuln]

## Sources
- 7a7dfb0e092f89ab-vuln: https://sansec.io/research/magento-cms-block-loader-deepveindrilling (deepveindrilling.com campaign: 953 Magento stores, CMS block JavaScript loaders, localStorage payload caching, TDS fingerprinting)