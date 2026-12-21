---
agent: browser
version: 1
updated: '2026-12-15'
last_confirmed: '2026-12-15'
sources: 1
claims: 81
single_source_claims: 36
uncited_claims: 45
confidence: low
from_proposal: 20261215-083118.json
---

# Malvertising investigation: distinguishing ad-chain injection from server compromise

## When this applies
- Visitor reports unexpected redirects, pop-ups, fake update pages, or phishing screens on a site, but server files appear clean.
- You need to determine whether bad behavior originates from malicious ad creatives in the ad supply chain or from compromised site files/database.
- Reproduction attempts fail until you match the victim's device type, network, geo, or traffic source (cloaking signals).

## Triage signals
**High confidence for ad-chain (not server compromise):**
- Behavior disappears when ad slots are disabled or ad domains are blocked in staging. [3e764a3167400fe0-browser]
- Scripts present in browser DevTools DOM but absent from `view-source:` output were injected client-side by ad tags or third-party scripts. [3e764a3167400fe0-browser]
- Network tab initiator chain starts at an ad tag or tag manager on the publisher's domain, walks through ad-tech intermediaries, then lands on the scam page. [3e764a3167400fe0-browser]
- Reproduction requires matching specific visitor profile: device type, cellular vs. Wi-Fi, geolocation, traffic source, clean session. [3e764a3167400fe0-browser]

**High confidence for server compromise (not ad-chain):**
- Redirect persists on pages that do not load any ad tags. [3e764a3167400fe0-browser]
- Redirect persists when all third-party scripts (including ad tags) are blocked. [3e764a3167400fe0-browser]
- Malicious scripts present in both `view-source:` output and DevTools DOM came from server files or database. [3e764a3167400fe0-browser]
- File-system indicators: unexpected PHP files under `wp-content/uploads/`, modified `index.php` or theme headers, obfuscated code in templates, new admin users, unrecognized scheduled tasks, `.htaccess` changes. [3e764a3167400fe0-browser]

**Mixed evidence (both problems can coexist):**
- Site-wide behavior on some pages (file compromise) and ad-slot-dependent behavior on others (malvertising). [3e764a3167400fe0-browser]
- Compromised third-party scripts at their source (T1195.002): legitimate tag managers, analytics, or widgets modified on the vendor's CDN affect all downstream sites that load them, creating a supply-chain vector that bypasses per-site ad-chain analysis. [3e764a3167400fe0-browser]

## Investigation path (ordered)

### 1. Collect visitor metadata first
- **Why:** Malvertising uses cloaking to target specific visitor profiles. Reproduction requires matching these conditions. [3e764a3167400fe0-browser]
- **What to collect:** Device type (mobile/desktop/tablet), browser and version, country/region, network type (cellular vs. Wi-Fi), traffic source (organic search, direct, referral, ad campaign), time of visit.
- **Note:** Testing on desktop with DevTools device emulation is insufficient for cellular-network cloaking—use a real mobile device on cellular data. [3e764a3167400fe0-browser]

### 2. Core diagnostic: view-source vs. DevTools DOM comparison
- **Fastest first-pass separation of client-side injection from server-side compromise.** [3e764a3167400fe0-browser]
- **Method:**
  1. Open the affected URL in a browser that matches the victim profile.
  2. View page source: `view-source:https://example.com/page` (or right-click → View Page Source).
  3. Open DevTools → Elements tab (rendered DOM).
  4. Search both for suspicious script URLs, obfuscated code blocks, or redirect logic.
- **Interpretation:**
  - Scripts in DevTools DOM but **not** in `view-source:` were injected client-side by something the page loaded (ad tags, third-party scripts, compromised CDN). [3e764a3167400fe0-browser]
  - Scripts in **both** `view-source:` and DevTools came from server files or database (server compromise). [3e764a3167400fe0-browser]

### 3. Network tab initiator chain (most valuable evidence)
- **Why:** The initiator chain identifies the ad creative and demand source responsible. This is what ad partners need to block the campaign. [3e764a3167400fe0-browser]
- **Method:**
  1. Open DevTools → Network tab before loading the page.
  2. Reproduce the redirect or pop-up.
  3. In the Network tab, find the redirect request or the final landing-page request.
  4. Right-click the request → "Initiator" column should show the chain. Alternatively, click the request and inspect the "Initiator" tab in the detail pane.
  5. Walk backward through the chain: each request shows what loaded it.
- **What to expect for malvertising:**
  - Chain starts at an ad tag or tag manager on the publisher's domain (e.g., `googletag.defineSlot`, DoubleClick, Prebid).
  - Walks through multiple ad-tech intermediaries (SSPs, DSPs, tracking pixels).
  - Lands on the scam/phishing/malware page. [3e764a3167400fe0-browser]
- **What to expect for server compromise:**
  - Chain starts from a server-side script in `view-source:` (e.g., injected `<script>` in header.php, eval in a plugin file). [3e764a3167400fe0-browser]

### 4. Export HAR file immediately
- **Why:** HAR file contains the full request/response chain with headers, timing, and payloads. Essential evidence for reporting to ad partners. [3e764a3167400fe0-browser]
- **Method:** DevTools → Network tab → right-click anywhere in the request list → "Save all as HAR with content" (Chrome) or "Save All As HAR" (Firefox).
- **Note:** Malvertising campaigns rotate creatives and demand partners frequently, so the same campaign can reappear through a different path within days. Capture the HAR when you reproduce it. [3e764a3167400fe0-browser]

### 5. Differential diagnosis: disable ad slots
- **Goal:** Confirm whether the problem lives in the ad path or in site files. [3e764a3167400fe0-browser]
- **Method (staging environment):**
  1. Clone the site to staging.
  2. Disable ad tags or block ad domains (via hosts file, ad blocker, or commenting out ad tag code).
  3. Test the affected page under the same visitor profile.
- **Interpretation:**
  - Redirect **disappears** when ad slots are removed → problem is in the ad path (malvertising). [3e764a3167400fe0-browser]
  - Redirect **persists** with all third-party scripts blocked → problem is in site files (server compromise). Pivot to file-system inspection. [3e764a3167400fe0-browser]

### 6. If server compromise is suspected: file-system inspection
- **Search for compromise indicators:** [3e764a3167400fe0-browser]
  - Unexpected PHP files under `wp-content/uploads/` (WordPress) or other upload directories.
  - Modified `index.php`, theme `header.php`, `footer.php`, or plugin files (compare against clean install or repository version).
  - Obfuscated code in templates (base64, `eval()`, `gzinflate()`, variable functions).
  - New admin users or users with unexpected privileges (database: `wp_users`, `wp_usermeta`).
  - Unrecognized scheduled tasks (WordPress: `wp_cron`, server cron, Task Scheduler).
  - `.htaccess` changes: rewrite rules that redirect specific user-agents, referrers, or geos.
  - Database: search `wp_posts`, `wp_postmeta`, `wp_options` for `<script>`, `<iframe>`, `eval(`, or suspicious URLs.
- **Tools:** Malware scanner (Wordfence, Sucuri SiteCheck, AIDE, rkhunter), file integrity monitoring (compare against known-good checksums), database queries.

## Techniques observed in malvertising campaigns
- **T1189 Drive-by Compromise via Malicious Advertising:** Attackers buy ad inventory through programmatic exchanges and deliver malicious creatives that redirect visitors to scam pages, phishing forms, or malware downloads without compromising the publisher's server. [3e764a3167400fe0-browser]
- **T1204.002 User Execution: Malicious File (fake update pages):** SocGholish and similar campaigns trick visitors into downloading and executing malicious files disguised as legitimate browser or system updates. [3e764a3167400fe0-browser]
- **Browser Session Hijacking via Push Notifications:** Malicious ads redirect to pages that trick users into granting browser notification permissions (e.g., "Click Allow if you are not a robot"), then send scam/phishing notifications even after the visitor leaves. This persists beyond the initial page visit and requires visitor education, not just ad-slot pausing. [3e764a3167400fe0-browser]
- **Traffic Signaling / Cloaking:** Malicious ad creatives use device type, browser settings, geolocation, traffic source, and visit frequency to selectively serve payloads only to targeted visitors, making reproduction difficult and evading detection. [3e764a3167400fe0-browser]
- **Multi-Stage Redirection Chain:** Malicious ads route visitors through several tracking and redirect domains that change frequently before reaching the final scam or malware page, making campaigns harder to trace and block. [3e764a3167400fe0-browser]
- **T1056.002 Clickjacking via Invisible Overlays:** Invisible or disguised elements are placed over legitimate website content so visitors think they're clicking normal buttons but are actually interacting with attacker-controlled elements. [3e764a3167400fe0-browser]
- **T1555 Credentials from Password Stores (phishing screens):** Malicious ads redirect to phishing pages that imitate legitimate login screens to capture credentials when visitors attempt to sign in. [3e764a3167400fe0-browser]

## Detection ideas
- **Client-side (browser/endpoint):**
  - Monitor for rapid multi-stage redirects (more than 2 hops in under 2 seconds) originating from ad tag domains.
  - Alert on notification permission prompts from domains not matching the site's primary domain.
  - Detect fake update page patterns: DOM elements with text like "Your browser is out of date", "Click here to update", combined with download links to executable files.
- **Server-side / CDN:**
  - Log and baseline third-party script sources. Alert on new script domains loaded from ad slots or tag managers.
  - Correlate user reports of redirects with ad campaign IDs and demand sources in your ad server logs.
- **Network / proxy:**
  - Inspect outbound traffic from client browsers for POST requests to known phishing-kit panels or credential-harvesting endpoints.
  - Track domains in ad redirect chains; alert when chains include newly registered domains (< 30 days old) or domains on threat feeds.

## Pitfalls
- **Reproduction requires exact visitor profile match.** Testing on desktop with DevTools device emulation will miss cellular-network cloaking. Use a real mobile device on cellular data when that is the reported condition. [3e764a3167400fe0-browser]
- **Clean first visit does not clear the site.** Cloaking often serves the payload only on the first view matching the target profile. Use a private window and clear cookies between tests. [3e764a3167400fe0-browser]
- **Site-wide redirects on pages without ad slots indicate server compromise, not malvertising.** If the redirect happens on a page that never loads ad tags, pivot immediately to file-system inspection. [3e764a3167400fe0-browser]
- **Both problems can coexist.** A site can have file compromise (site-wide behavior) and malvertising (ad-slot-dependent behavior) simultaneously. Investigate both paths if evidence is mixed. [3e764a3167400fe0-browser]
- **Compromised third-party scripts at the source (CDN, tag manager vendor) affect all downstream sites.** If a legitimate tag manager or analytics script is modified on the vendor's CDN (T1195.002 supply-chain compromise), every site loading it is affected. This bypasses per-site ad-chain analysis. When you see the same suspicious script across multiple unrelated sites, investigate the script's origin server. [3e764a3167400fe0-browser]
- **HAR files contain sensitive data.** Redact authentication tokens, PII, and session cookies before sharing HAR files with ad partners or external investigators.

## Pivots summary
| From | To | Data source | Notes |
|------|----|--------------|-------|
| Visitor report | Device type, network, geo, traffic source | User report, server logs | Required to reproduce cloaked campaigns [3e764a3167400fe0-browser] |
| Affected URL | Server-sent HTML vs. rendered DOM | `view-source:`, DevTools Elements tab | Separates client-side injection from server compromise [3e764a3167400fe0-browser] |
| Redirect request | Initiator chain | DevTools Network tab | Identifies ad creative and demand source [3e764a3167400fe0-browser] |
| Initiator chain | HAR file | DevTools Network export | Evidence for reporting to ad partners [3e764a3167400fe0-browser] |
| Suspected malvertising | Staging test with ad slots disabled | Staging environment, ad blocker | Confirms ad-chain vs. file compromise [3e764a3167400fe0-browser] |
| Suspected server compromise | File-system indicators | File integrity monitoring, malware scanner | PHP in uploads/, modified templates, new admin users, .htaccess changes [3e764a3167400fe0-browser] |
| Suspicious third-party script | Script's origin server and other sites loading it | View-source across multiple sites, CDN logs, VirusTotal | Detects supply-chain compromise at CDN/vendor level [3e764a3167400fe0-browser] |

## Sources
- 3e764a3167400fe0-browser: https://blog.sucuri.net/2026/12/what-is-malvertising-how-malicious-ads-work-and-how-to-protect-your-site-and-visitors.html
