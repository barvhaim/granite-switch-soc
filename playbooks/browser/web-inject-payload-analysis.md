---
agent: browser
version: 1
updated: '2026-12-15'
last_confirmed: '2026-12-15'
sources: 6
claims: 63
single_source_claims: 24
uncited_claims: 37
confidence: low
from_proposal: 20261205-223101.json
---

# Web-inject payload analysis (inject JS/HTML, loaders, gates) and adware look-alikes

## When this applies
- You have inject JS or HTML from a MitB, an extension (`inject_html`, panel injections) or a loader, and need its targets, exfiltration path and fraud step. [c889e02844d1f413, fac21fbbcc8715a8, 9194475f6dd38e30]
- A suspicious domain shows up in telemetry from banking sessions and you need to decide whether it is an inject, ad or popunder infrastructure, or noise. [92662b0c314ea0a0, f2a5267111c7c6a2]

## Triage signals
- MutationObserver plus `position:fixed` overlays at z-index above 999999, with the real form cloned and moved to `left:-9999px`. This is how LATAM kits hide an SPA's login form. [c889e02844d1f413]
- Session globals such as `window.bid__` (victim ID), `window.link__` (bank code) and `window.home__` fit the Kronos/overlay.js framework. [c889e02844d1f413]
- A `gate.php?pl=token&link=<code>&bid=<id>` request with a `callback=jQuery<digits>` JSONP parameter. [c889e02844d1f413]
- `setInterval` + `querySelectorAll(<button>)` + a click listener that calls `window.location.reload()` traps the victim on the page. [fac21fbbcc8715a8]
- Embedded `cmd /c start /min powershell -NoProfile -WindowStyle Hidden` strings mean a two-stage inject that drops an EXE. [fac21fbbcc8715a8]
- These point to adware, not banking: wid/tid/mid/rid beacon parameters, LAUNCHED/OPTOUT_SHOW event codes, `/optout/set/*` endpoints. [f2a5267111c7c6a2]

## Investigation path (ordered)
1. **Sort the files by role:** loader, main inject, per-step scripts, and *simulator* HTML. A simulator shows the overlay views and field rules: Kronos has password maxlength 15, a 6-digit token and a QR view, and its comments refer to the production file. [c889e02844d1f413]
2. **Rebuild the loader sequence.** In Kronos the order is:
   1. IP lookup through a public IP API.
   2. POST of IP and origin to a `tele.php` Telegram relay. This is the victim-filter beacon.
   3. Load of overlay.js from a CDN.
   4. Victim name pulled out of **shadow DOM** by recursively searching shadow roots (a Stencil `micro-app-header` for the Banorte/Citibanamex SPAs, `.name-client`), then stored as `bid__`. If that fails, a 30 s timeout sets `bid__='user_'+Date.now()`.
   5. Full-page screenshot (`captureOverlay`).
   6. Load of `step1.js`.

   [c889e02844d1f413]
3. **Extract the gate structure and map link codes to banks.** Each `link__` code has its own `/mx/<code>/` folder on the CDN (bb = Banco del Bajío, BMXEBLU = Citibanamex Empresarial, hsbcnet = HSBC MX). Several CDN hosts can share an identical `/uadmin/gate.php` layout, so pivot on the path, not the host. [c889e02844d1f413]
4. **Document the overlay mechanics:** the cloned form ID, the view sequence (password+token, then QR, then info, then block) and the exfiltration call (`fetch` POST with a URLSearchParams body). [c889e02844d1f413]
5. **Anti-bot / anti-analysis suite ('Xanthorox' brand in Kronos):**
   - Deletes `navigator.webdriver` and 25+ selenium/`$cdc_` globals.
   - Spoofs languages (es-MX first), UA, platform, deviceMemory and hardwareConcurrency.
   - Adds noise to canvas `getImageData`, fakes the WebGL vendor and randomises the AudioContext sample rate.
   - Dispatches synthetic mouse, scroll and keyboard events.
   - Uses a MutationObserver to block competing or defensive scripts by regex.
   - Calls `console.clear` when a timing check says devtools are open.
   - Run samples in a profile that tolerates this, and treat the brand string as a kit fingerprint (one source). [c889e02844d1f413]
6. **Look for victim-page sabotage.** A 10 ms `setInterval` (`simulateHoverAndClick`) finds rows containing "Alta de cuenta" or "Security Alert", hovers the row and clicks a hidden `data-tooltip=Delete` button. The purpose is to hide new-payee registration alerts during fraud. Search for that alert text to identify the bank. [c889e02844d1f413]
7. **obfuscator.io injects (optitic):**
   - Decode the string array and base64 constants first. That gave the `click` and `#doneBt[active]` selectors.
   - Rebuild the setInterval/reload trap.
   - Pull out the dropper command. When strings are truncated (`Invoke-RestMe`), find the rest in another array or variable split.
   - The ~11k `_0x` identifiers in one file can serve as a rough clustering number.
   - With no URL masks in the JS, assume the C2 endpoint chooses targets server-side by Referer, UA or cookie.

   [fac21fbbcc8715a8]
8. **Bundled side payloads:** Kronos evidence loaded a DOGE cryptominer only when `window==window.top`. Record it, but check whether it belongs to the same operation. [c889e02844d1f413]
9. **Infrastructure pivots:**
   - Passive DNS and WHOIS across all CDN and gate hosts.
   - crt.sh history.
   - Numbered-domain patterns.
   - Search the inject's parent-domain string across your whole inject corpus.

   [c889e02844d1f413, fac21fbbcc8715a8, f2a5267111c7c6a2]
10. **Cross-check the bank flow** against the live site (selectors, add-beneficiary APIs) to name the fraud step. [3d9e8c65569d56fe]

## Adware / popunder look-alikes (rule these out quickly)
- **Monetisation inject (sourcebig.cool):**
  - Search the hard-coded unique ID across your sample corpus *before* infrastructure lookups.
  - Strings are hidden behind a single-byte XOR key (77); brute-force it.
  - Watch for string-concatenation splits ('mone'+'tiza'+...) when writing YARA.
  - Beacons: 1×1 `display:none` image beacons carrying wid/tid/mid/sid/rid/custom1-5.
  - Event codes such as LAUNCHED and OPTOUT_SHOW. A fake opt-out still beacons.
  - Rate-limit cookies hold encoded JSON (limit, start time, last action, lifetime), driven by `/optout/set/{limit,strtm,lat,lt}`.
  - Config arrives by XHR with a JSONP fallback (`__mtz_cb_<rand>`); CSS is injected; redirect anchors carry a `__norewrite` flag to dodge URL-rewriting tools; jQuery Sizzle is embedded.

  [f2a5267111c7c6a2]
- **Popunder backend (upsups.click):**
  - Scan ports with nmap and capture HTTP headers: a custom `version:` header, `wp-json` links and the theme path `popunder-theme`.
  - Enumerate `/wp-json/wp/v2/` for custom post types (`popunder`, `native`, `m18-ads` list the destination domains), webhook routes, and the site's timezone and GMT offset.
  - A "coming soon" front page with live wp-admin is a decoy.

  [92662b0c314ea0a0]
- **Telemetry correlation through the Kaspersky Protection extension:** its CSS URL `attr=` parameter carries base64 browsing context. Decoding it showed the popunder domain inside banking sessions (about 13.9k events in 7 days, South Africa and Mexico). That is exposure correlation, not an inject. When extension telemetry is missing, use referer within 5-minute session windows instead. [92662b0c314ea0a0]
- **Weigh the operator's timezone against victim geography.** A Brazil-timezone operator reaching South African and Mexican users suggests ad-network distribution, not geofenced targeting. Hunt for the delivery network or extension next. [92662b0c314ea0a0]

## Detection ideas
- Proxy: `/uadmin/gate.php?pl=token` or `tele.php` with `callback=jQuery`; IP-API fetch followed by a tele beacon within seconds. [c889e02844d1f413]
- YARA: `window.bid__`/`link__`/`home__`; overlay view IDs (`#pass-view`, `#passqr-view`, `#info-view`); `simulateHoverAndClick` + `data-tooltip="Delete"` + the alert text; 4 of webdriver/`_selenium`/`$cdc_`/`console.clear`/`performance.now()`/`Xanthorox`. [c889e02844d1f413]
- YARA (high fidelity, survives obfuscation): the parent domain string + `window.location.reload` + the button selector. Pair it with Sigma on PowerShell `-WindowStyle Hidden` + `c:\users\public\` + `Invoke-RestMethod`. Hunt the browser hook and the dropped EXE as two stages. [fac21fbbcc8715a8]
- Heuristic: a reload inside a click listener inside setInterval, targeting confirm-style button IDs. [fac21fbbcc8715a8]
- Proxy: `/metric/` + `/optout/set/` patterns; JSONP callback names `__mtz_cb_`. [f2a5267111c7c6a2]

## Pitfalls
- Do not report a screenshot step as cookie theft. It captures the authenticated page state; label it as screen capture. [c889e02844d1f413]
- The reason for the JSONP callback (CSP bypass?) is unconfirmed (one source). [c889e02844d1f413]
- The dropper's naming pattern (one letter + 4 digits) is only a weak campaign identifier. [fac21fbbcc8715a8]
- A banking-session correlation does not prove an inject. Confirm whether the domain is actually loaded into bank pages. [92662b0c314ea0a0]

## Sources
- c889e02844d1f413: case:Web-Injects/kronos
- fac21fbbcc8715a8: case:Web-Injects/optitic/life223.center
- f2a5267111c7c6a2: case:Web-Injects/sourcebig.cool
- 92662b0c314ea0a0: case:Web-Injects/upsups.click
- 9194475f6dd38e30: case:Web-Injects/Kremlin/web-inject-analysis.md (my-case)
- 3d9e8c65569d56fe: case:Web-Injects/hunting_rules
