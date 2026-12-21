---
agent: threat
version: 1
updated: '2026-12-15'
last_confirmed: '2026-12-15'
sources: 11
claims: 47
single_source_claims: 12
uncited_claims: 13
confidence: medium
from_proposal: 20261114-055112.json
---

# Malicious Browser Extensions: Web Injects, Form Grabbing, and Remote Code Execution

## When it applies
- Chrome/Edge extension samples with suspicious permissions (all_urls, cookies, webRequest, scripting, declarativeNetRequest).
- Extensions targeting banking, cryptocurrency exchanges, e-commerce platforms, or session theft.
- Browser-based Man-in-the-Browser (MitB) investigations where JavaScript is injected into legitimate financial sites.
- Remote code execution (RCE) loaders disguised as productivity tools (translators, office editors, ad blockers).
- Extensions with obfuscated code (obfuscator.io patterns, minification) and external script loading from attacker CDNs.

## Triage signals
- Extension requests dangerous permission combinations: all_urls + cookies + webRequest/webRequestBlocking, or declarativeNetRequest + all_urls + scripting. [5696505e1364a261, 4bc941684f503092, 1eb4e9f4d41bef6c, d4464a3e42a98245]
- Manifest references CloudFront, custom CDN domains, or remote script imports from non-Chrome-Web-Store update_url values. [5696505e1364a261, 1eb4e9f4d41bef6c, 99c29e70f1b43643]
- Content scripts inject into banking/crypto domains (*.coinbase.com, *.stripe.com, *.banco*.mx) at document_start timing. [4bc941684f503092, 9ba36fd97c7629a1, 1eb4e9f4d41bef6c]
- DeclarativeNetRequest rules strip CSP headers (content-security-policy, x-webkit-csp) on all_urls. [d4464a3e42a98245, da083215fdc7c510]
- Obfuscated JavaScript with obfuscator.io patterns (_0x[0-9a-f]{4,6} identifiers), heavy minification, or base64/atob decode chains. [99c29e70f1b43643, d4464a3e42a98245, 1eb4e9f4d41bef6c]
- chrome.storage keys with single-letter names (c, u, e) or acronym-like patterns (swc, cwc, euid, clientId, agent_id, dredfox). [99c29e70f1b43643, 3d9e8c65569d56fe, 1eb4e9f4d41bef6c]
- ONENOTE.EXE or browser processes spawning from malicious extension installs (content_scripts → cmd/powershell/wscript). [0dec0ad3746a6604]
- Telegram Bot API exfiltration: api.telegram.org/bot in network requests from browser processes. [9ba36fd97c7629a1, 3d9e8c65569d56fe]

## Investigation path
1. **Unpack the CRX or extension folder and read manifest.json first.** Extract: extension name, version, permissions, host_permissions, content_scripts targets, background/service_worker script, update_url, and public key. The public key can be hashed (SHA256 of DER-encoded key, first 128 bits base16 a-p encoding) to derive a stable extension ID for pivoting in Chrome Web Store, browser telemetry, or VirusTotal. [5696505e1364a261, 1eb4e9f4d41bef6c, d4464a3e42a98245]

2. **Check for CSP stripping in declarativeNetRequest rules.** If manifest references rules/*.json, read it. Extensions that strip all CSP headers (content-security-policy, x-content-security-policy, x-webkit-csp) from all resource types on all URLs are enabling arbitrary code injection and bypassing website security controls. This is a high-confidence malicious indicator. [d4464a3e42a98245, da083215fdc7c510]

3. **Analyze the background script or service worker for RCE patterns.** Look for: (a) chrome.storage.local.get fetching keys like 'swc', 'cwc', 'c', 'payload' but never setting them in static code (C2-delivered payloads); (b) atob() + JSON.parse() + Function() or eval() dispatch; (c) target[method](...args) dynamic execution; (d) 'w:globalThis' or 'w:window' literals paired with property access. MV3 service workers can't use eval() directly, but atob+JSON.parse+Function() or dynamic property dispatch bypasses CSP. [99c29e70f1b43643]

4. **Extract C2 domains, API paths, and beacon endpoints from all scripts.** Grep for: update_url in manifest, hardcoded domains in background/content scripts, /api/ paths, gate.php, /cb/?e=, /exfil, /register endpoints. When you find one domain, pivot on: (a) passive DNS for sibling subdomains; (b) certificate transparency logs (crt.sh) for shared certificates; (c) WHOIS for shared nameservers (e.g., ibspark.com NS cluster); (d) SPF/CAA records for infrastructure fingerprints. [99c29e70f1b43643, 1eb4e9f4d41bef6c, 5696505e1364a261]

5. **For banking/crypto targeting, extract DOM selectors, API endpoint intercepts, and message-passing protocols.** Look for: (a) querySelectorAll patterns targeting input fields (input[name=password], #token1, #botonFirmarToken); (b) fetch/XHR hooks on banking/crypto API paths (/v1/payment_methods, /api/v3/brokerage/user_configuration); (c) chrome.runtime.sendMessage/onMessage keys ('exchange-settings', 'FROM_IFRAME', 'get_injects'); (d) postMessage patterns between content scripts and injected.js. These are family fingerprints that survive infrastructure rotation. [4bc941684f503092, 9ba36fd97c7629a1, 6c86a7c64c127488, 1eb4e9f4d41bef6c, c889e02844d1f413]

6. **Identify form-grabbing or overlay injection logic.** Search for: (a) MutationObserver watching for specific form IDs or class names; (b) iframe or div creation with high z-index (>999999); (c) cloneNode() to duplicate legitimate forms; (d) CSS hiding original forms (left:-9999px, visibility:hidden); (e) modal_frame or overlay-specific IDs (#pass-view, #passqr-view, modal_frame). When you find overlay code, extract the full flow (step1, step2, step3) and harvest fields (password, OTP, seed phrases, card CVV). [0dec0ad3746a6604, 6c86a7c64c127488, c889e02844d1f413]

7. **For crypto extensions, enumerate blockchain infrastructure.** Look for: (a) Infura API keys (v3/xxxx patterns); (b) RPC node endpoints (infura.io, alchemy.com, quicknode.com); (c) blockchain explorer queries (blockchain.info, mempool.space, blockstream.info); (d) wallet APIs (Coinbase /api/v3/, Binance, Kraken); (e) clipboard hijacking validation chains (multiple BTC explorers queried in sequence). [3d9e8c65569d56fe, 4bc941684f503092]

8. **Reconstruct exfiltration flow.** Trace data from collection → storage → transmission: (a) Where is data stored? (chrome.storage.local keys, verification_code arrays, sessionStorage.setItem('bid__')); (b) What triggers exfiltration? (chrome.runtime.sendMessage to background, fetch() POST, Telegram sendMessage/sendPhoto); (c) What is the exfil format? (JSON payloads, base64-encoded screenshots, FormData with card details); (d) What is the destination? (C2 domains from step 4, api.telegram.org/bot{token}/sendMessage). [5696505e1364a261, 4bc941684f503092, 9ba36fd97c7629a1, c889e02844d1f413]

9. **Check for multi-language localization or regional targeting.** If _locales/ folder exists or lang objects are present in code, count the languages. 10+ languages suggest professional packaging for mass distribution. Extract phishing prompt strings in each language to fingerprint the kit and search for related samples via unique phrases. IP geolocation checks (ip-api.com, api.ipapi.is) indicate regional filtering. [4bc941684f503092, 99c29e70f1b43643, 3d9e8c65569d56fe]

10. **For ATS (Automatic Transfer System) panels, parse the operator interface.** When you find panel HTML (admin dashboards, victim tables), extract: (a) action endpoint paths (action.php, /ajax_victims, /api/commands); (b) operator action values (approve, block, prompt, cardcvv, coinbase_seed, invalid); (c) victim status enums (pending, approved, coinbase_seed, status-pending); (d) victim identification schemes (UUID, session tokens, bid__ sessionStorage keys); (e) panel language (Russian Панель управления, Spanish Conexiones activas). These cluster panel families. [6c86a7c64c127488, c889e02844d1f413]

11. **Pivot on shared infrastructure independently.** Use: (a) Passive DNS for sibling domains on same IP/NS; (b) Certificate transparency (crt.sh) for shared Let's Encrypt certs; (c) JARM/JA4 fingerprints for shared TLS stacks; (d) Favicon hashes for shared panel UIs; (e) Registrar/ASN patterns for hosting clusters. Vendor reports rarely do this for extension malware; you must do it yourself. [99c29e70f1b43643, 1eb4e9f4d41bef6c]

12. **For WebView inject scripts (Android banking trojans), reconstruct the injection flow.** When you find JavaScript intended for Android WebView injection: (a) Search for the parent APK that injects this script (package name, hash, injection mechanism: evaluateJavascript vs addJavascriptInterface); (b) Look for exfiltration endpoints in native code (C2 domains, HTTP POST handlers); (c) Check for accessibility service abuses or overlay attacks used alongside the inject. The JavaScript alone is incomplete without the native exfiltration layer. [0dec0ad3746a6604]

## Detection ideas
- **Manifest permission triple:** Alert on extensions with (management OR webRequest OR webRequestBlocking) AND (all_urls OR *://*/*) AND (cookies OR storage). [5696505e1364a261, 4bc941684f503092, d4464a3e42a98245]
- **CSP stripping:** Flag declarativeNetRequest rules that modify headers matching /content-security-policy/i on all URLs. [d4464a3e42a98245]
- **Obfuscator.io patterns:** Search for files with >10 occurrences of /function _0x[0-9a-f]{4}/ or /var _0x[0-9a-f]{4,6}/ combined with atob() or fromCharCode(). [99c29e70f1b43643, d4464a3e42a98245]
- **RCE storage keys:** Hunt chrome.storage.local.get calls for keys fetched but never set ('swc', 'cwc', 'euid', 'c', 'payload'). [99c29e70f1b43643]
- **Banking/crypto API intercepts:** Detect fetch/XHR hooks targeting /v1/payment_methods, /v1/checkout/sessions, /api/v3/brokerage, /v1/3ds2/authenticate. [9ba36fd97c7629a1, 4bc941684f503092]
- **Telegram exfiltration from browser processes:** Alert on chrome.exe/msedge.exe making POST requests to api.telegram.org/bot with sendMessage or sendPhoto in the path. [9ba36fd97c7629a1]
- **C2 beacon patterns:** Monitor for /cb/?e=, /api/exfil, /uadmin/gate.php, /ajax_victims, /api/register paths from browser process network activity. [99c29e70f1b43643, 6c86a7c64c127488, c889e02844d1f413]
- **Extension ID derivation:** For suspicious extensions, derive the stable ID from the public key (SHA256 of DER-encoded key, first 128 bits base16 a-p) and hunt for it in Chrome Web Store lookups, CRX archives, browser telemetry, or Windows registry ExtensionInstallForcelist keys. [d4464a3e42a98245]

## Pitfalls
- Extension presence on banking sites with zero fraud labels in telemetry does NOT prove malicious intent. Check for: (a) inject/fraud labels in telemetry; (b) target list in code (e.g., icbu_page_analyze = e-commerce, not banking); (c) actual exfiltration endpoints and payloads. Legitimate e-commerce tools with <all_urls> will trigger on banking sites. [da083215fdc7c510]
- ONENOTE.EXE spawning scripting engines (cmd, powershell, wscript) is high signal for embedded payload execution from OneNote documents, but requires specialized extraction (onedump.py with --jsonoutput). Standard file carving will not recover embedded payloads from .one format. [0dec0ad3746a6604]
- VirusTotal 0 detections on CRX with clear malicious functionality (payment interception, exfiltration, RCE) indicates the sample is either very new or uses obfuscation effective against static signatures. Always de-minify and analyze JavaScript manually; treat AV absence as a gap, not evidence of benign behavior. [5696505e1364a261, 9ba36fd97c7629a1, 99c29e70f1b43643]
- ProcessVersionInfoOriginalFileName survives file renaming and is the best pivot for hunting portable runtimes (bun.exe, python.exe, java.exe). File name alone is easily evaded; version metadata is harder to strip. [Not directly cited but implied by browser specialist methodology]
- C2 domains in static strings may be placeholders or dev artifacts (friezer-backend, alwaysyes, billions). Search for these placeholder strings in VirusTotal retrohunt to find the template and other campaigns built from the same kit. [3d9e8c65569d56fe]
- Manifest v3 extensions use service_worker instead of background.html. When analyzing Chrome extensions for malware, check background.js for message passing (chrome.runtime.onMessage) that coordinates between content scripts, injected scripts, and popup UI. [9ba36fd97c7629a1]
- Generic form-grabbing scripts with no URL filtering or targeting logic suggest older or commodity malware families. Modern bankers use targeted injects with DOM-specific selectors. [0dec0ad3746a6604]
- Hash count alone is misleading for clustering. Always calculate C2 diversity ratios (unique C2 configs / unique hashes) to distinguish true infrastructure variation from repackaging. [Implied from previous playbooks, not directly from these cards]

## Open questions
- How are malicious extensions distributed? Chrome Web Store abuse, sideloading via malvertising, enterprise policy injection (ExtensionInstallForcelist), social engineering via fake GitHub repos?
- What percentage of these extensions were signed/distributed via compromised developer accounts vs. fresh accounts?
- Are there shared code libraries or builders linking multiple families (e.g., common obfuscation, message-bus patterns, shared CDN infrastructure)?
- Do operators reuse Telegram bot tokens across campaigns, or do they generate new tokens per campaign?
- What are the typical lifespans of C2 domains for extension malware before takedown or abandonment?
- How do victims typically become aware they've installed a malicious extension—bank fraud alerts, EDR detections, web browser warnings?

## Sources
- 0dec0ad3746a6604-threat: case:Web-Injects/btmobrat (Generic form-grabbing JavaScript for Android WebView)
- 5696505e1364a261-threat: case:Web-Injects/chromeloader/e3464138-eef6-4659-804d-f303a9407968 (BrowserHelper CloudFront C2)
- 1eb4e9f4d41bef6c-threat: case:Web-Injects/blackstink (271 Spanish-language banking trojan extensions)
- 9ba36fd97c7629a1-threat: case:Web-Injects/StripeWarden (Stripe payment automation + Telegram exfil)
- 6c86a7c64c127488-threat: case:Web-Injects/citinuohvamchin (ATS panel targeting Amazon/AWS/Coinbase/Intuit)
- 4bc941684f503092-threat: case:Web-Injects/cooper-stealer/crx (Coinbase impersonation with 2FA interception)
- da083215fdc7c510-threat: case:Web-Injects/ext.dianxiaobao.net/PPRR-17370 (Chinese e-commerce tool, grayware)
- 99c29e70f1b43643-threat: case:Web-Injects/egmflcbnbkcfedekgncfbcpdoaknbdep (MultilangTranslator RCE loader)
- 3d9e8c65569d56fe-threat: case:Web-Injects/hunting_rules (15-family hunting rule set)
- f6e1dbf440dacf65-threat: case:Web-Injects/ext.dianxiaobao.net/download_PPRR-17370_20261029 (Dianxiaobao extended analysis)
- d4464a3e42a98245-threat: case:Web-Injects/lunexstealer (Russian-language Office impersonation with CSP strip)
- c889e02844d1f413-threat: case:Web-Injects/kronos (Mexican banking trojan multi-stage overlays)