---
agent: browser
version: 1
updated: '2026-12-15'
last_confirmed: '2026-12-15'
sources: 8
claims: 106
single_source_claims: 57
uncited_claims: 26
confidence: medium
from_proposal: 20261205-223101.json
---

# Malicious extension triage: stealers and MitB / web-inject extensions

The companion playbook `extension-supply-chain-investigation.md` covers *legitimate* extensions that were hijacked (upstream diff, ownership transfer). This playbook covers extensions that are **malicious by design**: masquerading stealers, inject-delivery extensions and exchange or webmail hijackers.

## When this applies
- You have an unpacked extension, a CRX or just a manifest. It requests broad permissions and claims to be a Google, Microsoft or "updater" component. [d4464a3e42a98245, c719485d1ee8ecd8, 0f1feda94f163e2e, a2f57e50618aaefc]
- Telemetry or EDR flags an extension ID that has no Web Store presence. [0a3ccdd90ffae60e, a4e0a14d5476160f]
- You need to cluster a sample into a known family (Rilide, Blackstink, Kremlin, UnregStealer, w88, LunexStealer, datavibe.sbs, Fakext, etc.). [3d9e8c65569d56fe]

## Triage signals (manifest, in under 2 minutes)
- **Masquerade mismatch:**
  - The real Google Translate description paired with an odd name ("pchek"). [c719485d1ee8ecd8]
  - "Google Chrome Updater", described as an essential update component. [0f1feda94f163e2e]
  - "Google Drive" or "Save to Google Drive" with author `Google inc.`. [a2f57e50618aaefc]
  - A Russian-language "Microsoft Office Word Редактор". [d4464a3e42a98245]
  - "Safe Browsing Extension". [0a3ccdd90ffae60e]
  - SAT Mexico impersonation (Fakext). [3d9e8c65569d56fe]
- **Permission combinations no legitimate tool of that kind needs:**
  - cookies + history + proxy + nativeMessaging + management (+ bookmarks). [d4464a3e42a98245, c719485d1ee8ecd8]
  - clipboardRead/Write + declarativeNetRequest + `<all_urls>` content scripts at document_start, which fits Rilide. [a2f57e50618aaefc]
  - MV2 webRequestBlocking + `<all_urls>` + management + downloads. [0a3ccdd90ffae60e]
  - One source each, so treat these combinations as strong leads rather than proof.
- **Content scripts** with `<all_urls>`, `all_frames:true` and `run_at:document_start` inject before page defences load and reach iframes, including payment and 3DS frames. [d4464a3e42a98245, c719485d1ee8ecd8, 0f1feda94f163e2e]
- **A `rule_resources` entry for declarativeNetRequest** (for example `rules/strip_csp.json`, or a rule id `disable-csp`) means CSP-stripping capability. [d4464a3e42a98245, a2f57e50618aaefc]
- **Template placeholders** in the manifest (`__eid` all `c`s, `__domain`, `__prefix`) point to a per-campaign or per-victim build template. [0a3ccdd90ffae60e]
- **`externally_connectable`** that names a single non-vendor domain is usually the C2 or panel. [0a3ccdd90ffae60e]
- **A non-Google `update_url`** (one Rilide sample pointed at a Plasmo dev-tool update host) together with a `key` field means sideloading or an attacker-controlled update channel. [a2f57e50618aaefc]

## Investigation path (ordered)

### 1. Inventory the package and record what is missing
- List every file the manifest references: the service worker, the `assets/*.ts-<hash>.js` modules and the `rule_resources` files. Record absent files as a finding, because the C2 and targeting logic usually live in those modules. pchek and LunexStealer samples both arrived without `background.ts-*` and `content.ts-*`. [c719485d1ee8ecd8, d4464a3e42a98245]
- A filename such as `csp-strip.ts-*.js` signals a dedicated security-bypass module in Vite-style modular builds. Hunt for it by name. [d4464a3e42a98245]

### 2. Derive the extension ID from the `key` field, then pivot
- Algorithm:
  1. base64-decode `key` to get the DER SubjectPublicKeyInfo.
  2. SHA-256 it.
  3. Take the first 128 bits (32 hex characters).
  4. Map each hex digit 0–f to a letter a–p.

  [d4464a3e42a98245] *(Conflict: [c719485d1ee8ecd8] says "first 128 bits in hex". Hex alone is not a valid ID; the a–p mapping step is required.)*
- Pivots after you have the ID:
  - Chrome Web Store, ChromeStats and CRXcavator, including **historical** listings and takedown status. [c719485d1ee8ecd8, 3d9e8c65569d56fe]
  - VirusTotal and urlscan, also to find the complete CRX when your sample is partial. [c719485d1ee8ecd8]
  - Browser telemetry for the extension ID. [d4464a3e42a98245, a4e0a14d5476160f]
  - `ExtensionInstallForcelist` registry keys and the `Preferences` file. [d4464a3e42a98245, 0a3ccdd90ffae60e]
- **Zero ChromeStats or Web Store results means sideloading, policy force-install or a tampered Preferences file.** Go straight to the registry and Preferences artifacts. [0a3ccdd90ffae60e, a4e0a14d5476160f]
- Use the key itself as a clustering pivot: an identical key means an identical ID across builds. [c719485d1ee8ecd8] The pchek and LunexStealer samples share the same key prefix and the same `content.ts-B6XGI__y.js` filename (see Contradictions). [d4464a3e42a98245, c719485d1ee8ecd8]

### 3. Read the DNR rule files, not just the permission
- Open every `rule_resources` path. The high-confidence MitB pattern is `action.type: modifyHeaders` with `operation: remove` on `content-security-policy`, `content-security-policy-report-only`, `x-content-security-policy` and `x-webkit-csp`, using `urlFilter: "*"` across all resource types. It lets injected scripts run inside CSP-protected bank pages. [d4464a3e42a98245]
- Check the `enabled` flag. Rilide ships `disable-csp` with `enabled:false`, but the background script can switch it on at runtime. Treat it as a capability and grep for `updateEnabledRulesets`. [a2f57e50618aaefc]

### 4. Background / service worker
- **obfuscator.io** (`_0x` identifiers, base64 string array, `push`/`shift` rotation): read the import statements first (`service-worker-loader.js` → `./assets/background.ts-*.js`). The real payload sits in the imported modules. [d4464a3e42a98245, c719485d1ee8ecd8]
- For Rilide, also trace the `chrome.storage.local.get` callbacks (written in bracket notation `chrome['storage']['local']`) to find the injection fetch. [a2f57e50618aaefc]
- **Custom obfuscators**, for example charCodeAt decoding with unicode escapes and MurmurHash3 constants `0xcc9e2d51`/`0x1b873593` in w88: dump `*.strings.txt` and search the literals for domains and endpoints before attempting full deobfuscation. [0a3ccdd90ffae60e]
- Iterating the console object or regex checks on `Function.toString()` are anti-debugging. Test in a clean profile before you attach devtools. [0a3ccdd90ffae60e]
- Rilide packer variants pad files with junk code (reversed strings, Fibonacci or GCD functions, emoji regex). Use these to fingerprint the packer. [a2f57e50618aaefc]

### 5. Config, panel and C2 protocol
- **config.js** (Rilide): pull out `panelUrl`, `referralCode` (the campaign ID) and `useTelegramPanel` with its bot token and chat ID, which give a second exfiltration path. Correlate across samples by referralCode. [a2f57e50618aaefc]
- **Rilide panel API:**
  - `GET {panel}/machine/injections?uuid=` returns an array of `{url mask, value=JS, is_enabled, is_new_tab}`, stored in `chrome.storage.local`.
  - `/machine/clipper` handles clipboard data.
  - There is a generic `/api` prefix.
  - Message types: `checker-set-info`, `exchange-*`, `facebook-get-balance`, `pay-google-get-page`, `youtube-get-headers`, `new-grabber-info`, `set-screenshot-result`, `add_is_tab`.

  [a2f57e50618aaefc, 3d9e8c65569d56fe]
- **Weaponised analytics** (UnregStealer): a PostHog SDK loaded from attacker infrastructure, with `posthog.init` pointing `api_host` at C2. Exfiltration goes to `/e/` and `/i/v0/e/`. If session recording, surveys and heatmaps are disabled, that is a fingerprint. The `phc_*` token is a long-lived pivot (one source). [0f1feda94f163e2e]
- **Runtime-overridable globals** such as `window.__EXTENSION_REMOTE_ORIGIN__` and `window.__EXTENSION_USER_ID__`, with a hard-coded fallback origin and a pool of fallback domains, mean the C2 can be swapped without an update. Enumerate the full pool and look for `REGISTER_REMOTE_ORIGINS`-style actions. [0f1feda94f163e2e]
- **WebSocket C2** on a CloudFront distribution, with `onmessage`/`onclose` handlers, alongside `/api/l`, `/api/o`, `/ext/js/` and config JSON endpoints (w88). If the bundle mentions loggly, check whose domain is in the loggly URL to tell real Loggly from actor C2. [0a3ccdd90ffae60e]
- **CSS-masqueraded polling** (KREMLIN, my-case): fixed-name `.css` requests return command JSON (targeting and keylog config in one file, redirect rules in another), and WebSocket pushes an `inject_html` command. Stolen profile databases are ZIP-archived, RC4-encrypted with a SHA-256-derived key and POSTed to API paths. [9194475f6dd38e30]
- Kremlin is also reported to use Cloudflare Workers as a C2 relay, so add `*.workers.dev` to the pivot list. [3d9e8c65569d56fe]

### 6. Content-script modules (targeting and capture)
- **Targeting logic:**
  - URL masks such as `*|domain` in panel injections. [a2f57e50618aaefc]
  - MD5 of the hostname plus a URL substring for POST interception (KREMLIN). [9194475f6dd38e30]
  - `domains.json` with a wildcard plus explicit social sites. [0f1feda94f163e2e]
  - Lists delivered from the server (w88 has no bank masks in its strings, so expect a config list). [0a3ccdd90ffae60e]
  - IP geo-gating through IP-geolocation APIs (Fakext, Mexico only). [3d9e8c65569d56fe]
- **Inject delivery:** `setAttribute` + `dispatchEvent` (Rilide); `inject_html` with variable substitution (KREMLIN). A second content script matched to `<c2>/gse/*` frames is the panel-delivery path (w88). [a2f57e50618aaefc, 9194475f6dd38e30, 0a3ccdd90ffae60e]
- **Input capture:**
  - Rilide hooks every `input` change event and sends name/id/class/value as `new-grabber-info`. [a2f57e50618aaefc]
  - KREMLIN adds input/textarea listeners plus a MutationObserver for fields added later by SPAs when the config flag `b=1` is set. [9194475f6dd38e30]
  - UnregStealer polls for CPF+password field pairs on Banco do Brasil. [0f1feda94f163e2e]
- **postMessage bridge** between page JS, content script and background:
  - `EXTENSION_ACTION` / `PAGE_REQUEST_TYPE` and `INJECT_REMOTE_PAGE_SCRIPT` (UnregStealer). [0f1feda94f163e2e]
  - `FROM_IFRAME`/`FROM_PARENT` with `REQUEST_DATA`/`RESPONSE_DATA` (Blackstink). [3d9e8c65569d56fe]
  - Exchange, Coinbase-extension, Facebook Ads, Google Pay and YouTube getters (Rilide). [a2f57e50618aaefc]
- **Hidden 1×1 popup windows** that open authenticated pages (payments.google, adsmanager.facebook.com) and close themselves when a login or consent page appears. [a2f57e50618aaefc]
- **Screenshot rules:** URL-matched screenshots taken on a timer. [a2f57e50618aaefc]
- **Webmail hijack** (Rilide):
  - A MutationObserver on Gmail, Outlook and Yahoo applies EMAIL_CONFIG templates selected by DICTIONARIES (PRIMARY && SECONDARY && !EXCEPTION).
  - It rewrites subject and preview, extracts the code by digit-length regex or the link by selector, and swaps the body innerHTML for a new template.
  - It hides messages that match DELETE.
  - It uses provider-specific body selectors.

  [a2f57e50618aaefc]
- **Clipboard hijack:** clipboardData listeners plus queries to a chain of up to 7 BTC explorer APIs that validate the address before swapping it, with exfiltration through the Telegram Bot API (Rilide). [3d9e8c65569d56fe]
- **Exchange takeover verbs:** `exchange-settings`, `exchange-create-acc`, `exchange-set-withdr`, `exchange-get-addr`. [3d9e8c65569d56fe]

### 7. Map injects to the real bank flow
- Open the legitimate bank site next to the inject. Check whether the selectors (`#token1`, `#botonFirmarToken`) and API paths (an `altaCuenta.do` add-beneficiary call, a `/web-bff` balance query) are an overlay on token entry or interception of a beneficiary-add API call. That tells you which fraud step is targeted. [3d9e8c65569d56fe]

### 8. Find siblings early (before deep reversing)
- **chrome.storage keys** (`dredfox`, `agent_id`, `__config`, `isNewTab`, `pcgid`/`pcgmid` in storage.sync) are more stable than C2 domains. Grep the whole extension corpus for them. [3d9e8c65569d56fe, 0a3ccdd90ffae60e]
- **Shared beacon domains:** pseudo-analytics names and .sbs/.top TLDs. Use passive DNS and VirusTotal Relations; Blackstink reuses beacon domains across aliases. [3d9e8c65569d56fe]
- **Placeholder panel hostnames** in Rilide development builds: corpus-wide YARA finds pre-deployment variants, then hunt for the live replacement. [3d9e8c65569d56fe]
- **Other campaign pivots:** referralCode, Telegram bot and chat, analytics token, install-UID hashes, and WHOIS registrant or NS patterns across .top fallback pools. [a2f57e50618aaefc, 0f1feda94f163e2e]
- **Name variants and identical descriptions** of the same lure (pchek/pcheck/pchecker; the copied Google Translate description). [c719485d1ee8ecd8]
- **Permission timeline:** compare the manifest across a version series (Rilide 1.8.x → 4.x) to date when capabilities were added. [a2f57e50618aaefc]

### 9. Reaching a "suspicious, not malicious" verdict (my-case)
- Volume Controller: `<all_urls>` with no content scripts, used by tabCapture/offscreen audio, no network calls, 0/76 on VirusTotal and zero telemetry hits.
  - Verdict: suspicious, because the unused host permission allows weaponisation through a silent update.
  - Action: watch the ID for new versions, check `update_url`, and focus on the distribution vector.
  - Notes: tab enumeration alone is not malicious. Unobfuscated code with multi-language i18n leans towards legitimate open source.

  [a4e0a14d5476160f]

## Family fingerprints (durable strings, not IOCs)
| Family | Fingerprint | Card |
|---|---|---|
| Rilide | `config.js` panelUrl + referralCode; `/machine/injections?uuid=`; `exchange-*` messages; `disable-csp` rule; EMAIL_CONFIG/DICTIONARIES | [a2f57e50618aaefc, 3d9e8c65569d56fe] |
| Blackstink | `dredfox`/`userid` storage; `FROM_IFRAME`; BBVA/Santander/Citibanamex MX selectors | [3d9e8c65569d56fe] |
| datavibe.sbs | Facebook `/api/graphql/?caller=ext`, Instagram sessions, `latestPing` UUID storage; ETH drainer | [3d9e8c65569d56fe] |
| Fakext | SAT Mexico impersonation + IP-geo API gating | [3d9e8c65569d56fe] |
| Chromeloader | search hijack, `/api/LogDynamicLoggly`, bid/redirect monetisation | [3d9e8c65569d56fe] |
| Cooper-stealer | Coinbase brokerage `user_configuration` interception | [3d9e8c65569d56fe] |
| KREMLIN | fixed `.css` polling, `inject_html`, `b=1` keylog flag, ZIP+RC4 exfil | [9194475f6dd38e30] |
| UnregStealer | "Google Chrome Updater", `window.exto` helpers, `EXTENSION_ACTION` bridge, PostHog C2 | [0f1feda94f163e2e] |
| w88 | `__prefix`/`__eid` template, MurmurHash3-constant obfuscator, WebSocket CloudFront C2, `cpmrockzoo`/`pcgid` | [0a3ccdd90ffae60e] |
| LunexStealer / pchek | Vite `service-worker-loader.js` → `assets/*.ts-*.js`, maximal permissions, CSP-strip ruleset | [d4464a3e42a98245, c719485d1ee8ecd8] |

## Detection ideas
- YARA, manifest plus rules: all four CSP header names + `"operation": "remove"` + `declarativeNetRequest` + `<all_urls>`. [d4464a3e42a98245]
- YARA, obfuscator.io density: `_0x[0-9a-f]{4,6}` count > 30 plus `['push'](`/`['shift'](`. [a2f57e50618aaefc]
- YARA, masquerade: the Google Translate description string + 3 of cookies/history/proxy/management + `<all_urls>`. Match the claimed purpose plus the permissions, not the name. [c719485d1ee8ecd8]
- Sigma (registry): writes under `Policies\Google\Chrome\ExtensionInstallForcelist` / `Policies\Microsoft\Edge\ExtensionInstallForcelist` / `ExtensionSettings` where the update URL is not `clients2.google.com`. [d4464a3e42a98245, a2f57e50618aaefc, 0a3ccdd90ffae60e, 0f1feda94f163e2e]
- File events: an `Extensions\*\manifest.json` write whose name is "Google Drive" with author `Google inc.`, or containing `disable-csp`. [a2f57e50618aaefc]
- EDR: a browser process reading Login Data, Cookies and Web Data within a short window. [9194475f6dd38e30]
- Proxy: repeated requests for the same fixed `.css` name to fewer than 3 non-CDN domains (for example more than 10 in 5 minutes). [9194475f6dd38e30]
- Proxy: PostHog-style `/e/` and `/i/v0/e/` paths on non-PostHog domains. [0f1feda94f163e2e]
- Low-prevalence hunt: extensions whose install source is not the Web Store, and tabCapture + `<all_urls>` with no content scripts (baseline first). [a4e0a14d5476160f]

## Pitfalls
- A manifest-only sample cannot give you C2 or targets. Say so explicitly and hunt for the missing modules instead of guessing. [c719485d1ee8ecd8, d4464a3e42a98245]
- Bundler hash filenames: one card calls them build artefacts that are useless for clustering, but two samples share one (see Contradictions). [c719485d1ee8ecd8, d4464a3e42a98245]
- A disabled DNR rule is still a capability; do not score it as absent. [a2f57e50618aaefc]
- Analytics or telemetry SDK traffic (PostHog, loggly) can be the exfiltration channel. Check `api_host` and URL ownership before whitelisting. [0f1feda94f163e2e, 0a3ccdd90ffae60e]
- A version string that looks like an IP (LunexStealer) may be a quirk. Check it before treating it as an IOC (one source). [d4464a3e42a98245]
- The claim that "Russian Office masquerades are common in LATAM" comes from one card, without evidence. Do not use it for regional attribution. [d4464a3e42a98245]

## Contradictions
- ID derivation: hex [c719485d1ee8ecd8] vs a–p encoding [d4464a3e42a98245]. Use a–p.
- Bundler hashes: "not useful for clustering" [c719485d1ee8ecd8], yet the same `content.ts-B6XGI__y.js` and the same key prefix appear in both pchek and LunexStealer [d4464a3e42a98245].
- Rilide placeholder hosts: development placeholders [3d9e8c65569d56fe], or possibly internal hostnames resolved via the hosts file or DNS (open question in [a2f57e50618aaefc]).
- Kremlin C2: Cloudflare Workers relay [3d9e8c65569d56fe] vs WebSocket + CSS polling to dedicated domains (my-case) [9194475f6dd38e30]. These may be different variants; weight the my-case card.

## Sources
- d4464a3e42a98245: case:Web-Injects/lunexstealer
- c719485d1ee8ecd8: case:Web-Injects/pcheck
- 3d9e8c65569d56fe: case:Web-Injects/hunting_rules
- 0f1feda94f163e2e: case:Web-Injects/unregstealer
- a2f57e50618aaefc: case:Web-Injects/rilide
- 9194475f6dd38e30: case:Web-Injects/Kremlin/web-inject-analysis.md (my-case)
- 0a3ccdd90ffae60e: case:Web-Injects/w88p9x.com/20261020
- a4e0a14d5476160f: case:Web-Injects/Needlestealer/investigation_report.md (my-case)
