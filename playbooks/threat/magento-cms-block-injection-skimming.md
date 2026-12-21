---
agent: threat
version: 1
updated: '2026-12-15'
last_confirmed: '2026-12-15'
sources: 1
claims: 84
single_source_claims: 24
uncited_claims: 60
confidence: low
from_proposal: 20261112-232554.json
---

# Magento CMS block injection for JavaScript skimming with localStorage persistence and domain rotation

## When it applies
- E-commerce compromise investigations on Magento/Adobe Commerce platforms.
- Skimming or card-theft incidents where no theme files were modified but JavaScript loaders appear on checkout pages.
- Campaigns with systematic domain rotation every 3-4 months.
- Incidents where stores are reinfected after cleanup, indicating persistent backdoor access.
- Targeting of cryptocurrency wallet users via typosquatted payment/wallet brand domains.

## Triage signals
- JavaScript loader references in Magento cms_block or cms_page database tables containing external script tags with recently registered domains (.click, .top, .com TLDs). [7a7dfb0e092f89ab]
- localStorage patterns in CMS content: `localStorage.getItem`, `localStorage.setItem`, non-standard keys like `fpCode` or random hex strings. [7a7dfb0e092f89ab]
- Base64-encoded URLs in CMS content combined with dynamic code execution via `onclick` or `setAttribute` patterns. [7a7dfb0e092f89ab]
- Script tags pointing to domains registered within the past 6 months with tight registration-to-deployment timing (1 day). [7a7dfb0e092f89ab]
- Bot-detection fingerprinting checks in loader code: `navigator.webdriver`, Selenium globals (`window._selenium`, `__selenium_unwrapped`), ChromeDriver `cdc_` properties, WebGL GPU enumeration. [7a7dfb0e092f89ab]
- PolyShell webshells disguised as PNG files in `pub/media/custom_options/quote/` or `pub/media/customer_address/` directories. [7a7dfb0e092f89ab]
- GSocket backdoor processes on Linux web servers. [7a7dfb0e092f89ab]
- Rogue admin accounts in `admin_user` table with no corresponding legitimate user. [7a7dfb0e092f89ab]
- Keitaro TDS integration: base64-encoded URLs with campaign alias paths (e.g., `/Mb2z8J`), `se_referrer` parameters, decoy responses like `QWE=123;`. [7a7dfb0e092f89ab]

## Investigation path
1. **Query CMS database tables for loader patterns.** Run SQL queries against `cms_block` and `cms_page` tables:
   ```sql
   SELECT block_id, identifier, update_time FROM cms_block WHERE content LIKE '%fpCode%' OR content LIKE '%se_referrer%' OR content LIKE '%localStorage.getItem%';
   SELECT page_id, identifier, update_time FROM cms_page WHERE content LIKE '%fpCode%' OR content LIKE '%se_referrer%' OR content LIKE '%localStorage.getItem%';
   ```
   Look for external script tags, localStorage patterns, base64-encoded URLs, and recently updated entries. This actor never touched theme files across 953 compromises, so database queries are more reliable than filesystem scans. [7a7dfb0e092f89ab]

2. **Extract loader domains and check registration timing.** Pull all external script domain references from infected CMS blocks. Query WHOIS for registration dates. Look for:
   - Domains registered within 1-7 days before first appearance in store CMS blocks
   - Systematic 3-4 month rotation pattern (this campaign: July 2025, Dec 2025, March 2026, June 2026, Oct 2026)
   - Multiple domains registered simultaneously (e.g., hdfdsi84j3h.top 3 minutes after lanhd6549tdhse.top)
   [7a7dfb0e092f89ab]

3. **Analyze loader code for persistence and fingerprinting mechanisms.** Extract JavaScript content from CMS blocks. Look for:
   - **localStorage persistence:** `localStorage.getItem('fpCode')` or random hex key names that store payload code executed on every page view
   - **Execution methods:** `onclick` event handlers, `setAttribute` patterns to avoid `eval()` detection
   - **Bot detection:** checks for `navigator.webdriver`, Selenium globals, ChromeDriver `cdc_` properties, WebGL GPU/CPU/memory enumeration, screen size, timezone, languages, client hints
   - **Keitaro TDS integration:** base64-encoded URLs sending referrer, title, query string to campaign endpoints
   [7a7dfb0e092f89ab]

4. **Test loader domains with automated scanner vs. real browser.** Request the loader URL from:
   - Automated browser (e.g., urlscan.io with default user agent)
   - Manual browser with real user profile (non-automated user agent, populated localStorage, normal screen size)
   
   If automated scanner receives empty payload but manual browser receives script, fingerprinting is active. This actor returns HTTP 200 with no content to urlscan.io. [7a7dfb0e092f89ab]

5. **Capture final payload via CSP violation monitoring.** Since fingerprinting blocks automated scanners, use Content Security Policy (CSP) violation reports from real customer sessions or deploy CSP monitoring tools (e.g., Sansec Watch). CSP violations will capture actual payload domains and scripts delivered to legitimate visitors. [7a7dfb0e092f89ab]

6. **Correlate infected stores across campaign domains.** Query your historical eComscan or store-monitoring database for stores that loaded multiple sequential domains from the campaign (e.g., manulfie.click → neswnsssn.click → lanhd6529tdhse.top → additionalver.com → deepveindrilling.com). 60 of 83 stores in this campaign loaded earlier domains, indicating persistent backdoor access. [7a7dfb0e092f89ab]

7. **Hunt for persistence mechanisms beyond the loader.** Check:
   - `admin_user` table for rogue accounts with unusual creation dates or usernames
   - Filesystem for webshells in upload directories: `pub/media/custom_options/`, `pub/media/customer_address/`, `pub/media/`
   - PolyShell webshells disguised as PNG files (check magic bytes vs. extension)
   - Processes: `ps aux | grep gsocket` for GSocket backdoor
   - Unusual PHP files: search for `accesson.php` or other backdoor filenames
   [7a7dfb0e092f89ab]

8. **For PolyShell/SessionReaper exploitation, check patch status.** Query Magento version:
   ```bash
   php bin/magento --version
   ```
   Cross-reference against CVE-2026-48356 (PolyShell) and CVE-2025-54236 (SessionReaper) patched versions. In this campaign, 102 of 169 unpatched stores (60%) had webshells vs. 32% baseline, indicating strong correlation. [7a7dfb0e092f89ab]

9. **Identify mass exploitation waves by infection timestamp clustering.** Query CMS block `update_time` fields for all infected stores. Look for tight temporal clustering (e.g., 471 stores within one hour on March 30, 2026). Correlate with domain registration dates and CVE publication timelines to distinguish 0-day from n-day exploitation. [7a7dfb0e092f89ab]

10. **Check expired campaign domains for re-registration and secondary victims.** For older campaign domains no longer controlled by the original actor:
    - Query domain WHOIS for ownership changes
    - Check nameserver changes (e.g., abovedomains.com parking)
    - Identify stores still loading expired domains (in this case, 9 stores loaded manulfie.click and 6 loaded neswnsssn.click Aug-Oct 2026 after May 2026 re-registration)
    - These stores send visitor data to new domain owners, creating secondary victims
    [7a7dfb0e092f89ab]

11. **Analyze final payload targeting and monetization.** From captured payloads (via CSP monitoring or customer reports), identify:
    - Typosquatted brand domains (e.g., leqdger.click for Ledger wallet)
    - Skimming script paths (e.g., /ssl/ to appear legitimate)
    - Multi-stage delivery patterns (e.g., crypto-insider.top/ssl/ → leqdger.click/ssl/ five minutes later)
    - Credential collection targets: crypto wallets, payment forms, authentication pages
    [7a7dfb0e092f89ab]

12. **Pivot on Keitaro TDS infrastructure if present.** For campaigns using Keitaro (this actor used it until Oct 2026, then moved to inline fingerprinting):
    - Decode base64-encoded campaign URLs
    - Extract campaign alias paths (e.g., `/Mb2z8J`)
    - Check for decoy responses (`QWE=123;`) and 24-hour tracking cookies
    - Correlate Keitaro panel fingerprints (JARM, JA4, HTTP headers) to other campaigns
    [7a7dfb0e092f89ab]

## Detection ideas
- **SQL query for CMS block/page loaders:** Query `cms_block` and `cms_page` tables for `localStorage`, `fpCode`, `se_referrer`, external script tags with recently registered domains. [7a7dfb0e092f89ab]
- **Filesystem hunt for webshells in upload directories:**
  ```bash
  find pub/media/custom_options/ pub/media/customer_address/ -type f ! -name '.htaccess'
  find . -name 'accesson.php' -type f
  ```
  [7a7dfb0e092f89ab]
- **Process monitoring for GSocket backdoor:**
  ```bash
  ps aux | grep gsocket
  ```
  [7a7dfb0e092f89ab]
- **Web server log monitoring for campaign domains:** Alert on requests to known campaign domains (deepveindrilling.com, additionalver.com, lanhd6549tdhse.top, neswnsssn.click, manulfie.click, hdfdsi84j3h.top, c85grt98sd.com, leqdger.click, crypto-insider.top). [7a7dfb0e092f89ab]
- **Alert on CMS content changes with external script tags:** Monitor `cms_block` and `cms_page` table updates containing `<script src=` pointing to domains registered within past 6 months, especially .click, .top, .com TLDs. [7a7dfb0e092f89ab]
- **Alert on localStorage patterns in CMS content:** Detect JavaScript in CMS tables accessing localStorage with non-standard keys (not Magento default patterns) combined with dynamic code execution via `onclick`/`setAttribute` patterns or base64 decoding. [7a7dfb0e092f89ab]
- **CSP violation monitoring:** Deploy Content Security Policy headers and monitor violations to capture real visitor payload URLs that fingerprinting would hide from automated scanners. [7a7dfb0e092f89ab]

## Response checks
- Remove loaders from `cms_block` and `cms_page` tables, but do not stop there—hunt for persistence mechanisms.
- Audit `admin_user` table for rogue accounts; delete unauthorized accounts and rotate credentials for all legitimate admin users.
- Scan upload directories (`pub/media/custom_options/`, `pub/media/customer_address/`, `pub/media/`) for webshells, especially PNG-disguised PHP shells. Check magic bytes vs. file extensions.
- Search for GSocket backdoor processes and kill them; check cron, systemd, and startup scripts for persistence.
- Patch CVE-2026-48356 (PolyShell) and CVE-2025-54236 (SessionReaper) immediately.
- Rotate all admin credentials, database credentials, API keys, and SSH keys accessible from the compromised server.
- Deploy CSP headers to monitor for reinfection and capture future payload domains.
- Notify customers of potential payment card compromise if skimming payloads were active during their sessions.
- Check for expired campaign domains still referenced in CMS content and remove them to prevent visitor data leakage to new domain owners.

## Pitfalls
- **Loader removal without backdoor hunting leads to reinfection.** 60 of 83 stores in this campaign were reinfected across multiple domain rotations because backdoors persisted. Treat loader detection as the start of investigation, not the end. [7a7dfb0e092f89ab]
- **Automated scanners miss fingerprinted payloads.** This actor blocks `navigator.webdriver`, Selenium globals, ChromeDriver `cdc_` properties, and returns empty responses to urlscan.io. Use CSP violation monitoring or customer incident reports to capture real payloads. [7a7dfb0e092f89ab]
- **Filesystem scans alone miss CMS database injection.** This actor never modified theme files across 953 stores. Query `cms_block` and `cms_page` tables as primary detection method. [7a7dfb0e092f89ab]
- **localStorage persistence outlives domain takedowns.** Even when loader domains are blocked or seized, `fpCode` or hex-key localStorage entries execute stored payload code on every page view. Hunt browser storage for non-standard keys and correlate with `onclick`/`setAttribute` JavaScript patterns. [7a7dfb0e092f89ab]
- **Expired campaign domains create secondary victims.** When domains expire and are re-registered by domain squatters, stores still loading them send visitor data to new owners. Track domain expiration dates and monitor for nameserver changes. [7a7dfb0e092f89ab]
- **Tight temporal clustering (471 stores in 1 hour) indicates automated exploitation.** Do not assume each infection is independent; look for mass waves correlated with CVE publication and patch release timelines. [7a7dfb0e092f89ab]
- **PolyShell correlation (60% of unpatched stores) is a strong clustering pivot but not attribution proof.** Check upload directory webshells, domain infrastructure, and Keitaro TDS patterns for higher-confidence linking. [7a7dfb0e092f89ab]

## Open questions
- What is the exact payload code stored in `fpCode` localStorage after deepveindrilling.com fingerprinting passes? Sansec has not captured the final payload from the October 23+ loader yet.
- How does the actor maintain database write access after loader removal? Specific persistence mechanism (backdoor location, credential type) not disclosed.
- What is the monetization path after skimming? Do they sell credentials, use them directly, or operate a cash-out network?
- How were rogue admin accounts created on patched systems? Unpatched Magento authentication bypass, credential stuffing, or compromised third-party extension?
- What is the relationship between the expired domain re-registrations (manulfie.click, neswnsssn.click in May 2026) and the original operator?
- What determines the 5-minute delay between crypto-insider.top and leqdger.click payload delivery observed December 12, 2025?
- Are there additional loader domains not yet discovered? Only 5-7 domains are known across 15 months.
- What specific Keitaro license or instance is the actor using? Can infrastructure pivot to other campaigns via Keitaro panel fingerprints?
- How many stores remain infected with backdoors but have removed the loader?

## Sources
- 7a7dfb0e092f89ab-threat: https://sansec.io/research/magento-cms-block-loader-deepveindrilling
