---
agent: browser
version: 1
updated: '2026-12-15'
last_confirmed: '2026-12-15'
sources: 9
claims: 48
single_source_claims: 26
uncited_claims: 3
confidence: medium
from_proposal: 20261205-222749.json
---

# Reversing malicious browser extensions: from package to C2, targets and siblings

Companion to `extension-supply-chain-investigation.md`. That playbook covers a legitimate extension that may have been tampered with. This one covers an extension that was malicious from the start, or a folder of such samples. All cards here are internal research-sample analyses, not first-hand cases. Most family-specific claims come from one sample each, so treat them as leads.

## When this applies
- You have an extension folder or CRX (manifest.json, background/bg.js, content.js, rules.json, meta.json) flagged as a web-inject, stealer, loader or PUP. [f31bbcb15d7c2403, 5696505e1364a261, 99c29e70f1b43643, 4bc941684f503092, 2d66f5d79136739a]
- You have a folder named after a family that actually holds hundreds of extensions. [1eb4e9f4d41bef6c]
- Telemetry shows a heavily obfuscated extension present on banking sessions, and you have to decide between malware and grayware. [da083215fdc7c510, f6e1dbf440dacf65]

## Step 0: one sample or a corpus?
- Before anything else, count the manifest.json files. In the "blackstink" folder, a plan that assumed one family missed that it held 271 extensions across several campaigns. [1eb4e9f4d41bef6c]
- **Corpus workflow:** parse every manifest. Group samples by the `key` (public key) field, which fixes the extension ID. A shared key across versions means one extension evolving; different keys pointing at the same update domain mean a multi-extension campaign. Then pull update_url domains, names and descriptions, content_scripts `world`, version and MV2→MV3 transitions, and the extension IDs from directory names. [1eb4e9f4d41bef6c]
- Key reuse survived the MV2→MV3 migration, so it is a stronger pivot than version numbers. Folder dates combined with fast version churn (several 7.1.x builds in one month) mean active evasion work, so static signatures will age quickly. [1eb4e9f4d41bef6c]
- Manifests alone do not give you targets. Go on to deobfuscate the JS payloads (background.js, content.js, mainBridge.js and others) for inject targets and exfiltration endpoints. [1eb4e9f4d41bef6c]

## Ordered triage for a single sample
1. **Store metadata (meta.json).** Check `extensionDeleted` and `obsolete`, the publish date, the developer email, review count and quality. A listing published and deleted on the same day, with one 5-star review, is a strong red flag (burner account, or a fast takedown). Search store-scrape archives for the developer email to find earlier or parallel listings. [f31bbcb15d7c2403]
2. **Manifest.**
   - Permission combos that should alert on their own: `<all_urls>` + `scripting` + `declarativeNetRequest` + `management` (allows self-uninstall and listing other extensions) [5696505e1364a261]; `cookies` + `webRequest`/`webRequestBlocking` + `proxy` + `browsingData` + `history` [4bc941684f503092]; a "note-taking" tool asking for `<all_urls>` + `tabs` + `webNavigation` + `scripting` [f31bbcb15d7c2403]. Treat webRequest + webRequestBlocking as the active-interception signal, separate from passive data theft. [4bc941684f503092]
   - Non-standard manifest fields such as `__domain`, `__logglydomain`, `__eid`, `__wciid` or `__prefix` are builder config. They hold the C2 and logging hosts plus a campaign prefix that is reused in API paths. [5696505e1364a261]
   - In content_scripts, check `run_at: document_start`, `all_frames: true` and `world: MAIN`. MAIN-world scripts run in the page context, which points to web-inject capability. [1eb4e9f4d41bef6c] Content scripts limited to one financial domain (e.g. `*.coinbase.com`) at document_start suggest an overlay or 2FA phishing step. [4bc941684f503092]
   - Check the `key` field: a fake key can imitate a legitimate brand's extension, so compare the derived ID with the vendor's real ID. [4bc941684f503092] Check `default_title` and popup titles, which can leak a kit name (e.g. "DOMGear Framework"). [1eb4e9f4d41bef6c]
   - For update_url, see the conflict section below: a non-Google value is a strong signal [1eb4e9f4d41bef6c], but a legitimate store value proves nothing. [99c29e70f1b43643, f31bbcb15d7c2403]
3. **rules.json (declarativeNetRequest).** Rules that remove `X-Frame-Options`, `Frame-Options` or `Content-Security-Policy` from main_frame, sub_frame and xmlhttprequest let the extension frame any site. In the Notely sample this was what made the overlay possible. [f31bbcb15d7c2403] CSP stripping alone does not prove malware, because seller-tool grayware does it too. [da083215fdc7c510]
4. **Background / service worker: get the C2 and the command model.**
   - Grep for `fetch(`, `new Request(`, API_URL-style constants and `chrome.storage` keys. [99c29e70f1b43643, f31bbcb15d7c2403]
   - **Remote-code engine pattern:** C2 response → chrome.storage write → read → `JSON.parse(atob(...))` → generic dispatcher (`target[prop] = source[method](...args)`) running in globalThis (background) or window (content). Storage keys hold the stage: a victim ID, separate background and content payloads, a beacon interval and an uninstall URL. Beacon events fire on install, update and done. [99c29e70f1b43643]
   - **Registration gate and self-uninstall:** the extension registers with an install UUID and version. If the server rejects it (the message seen was "User remove new tab"), it sends log events and calls `chrome.management.uninstallSelf()`. Capture traffic from the very first run, because the server reply shows the campaign gating. [5696505e1364a261]
   - **C2 resilience:** watch for a backup-domain manager that polls a `/backup-domains/active`-style endpoint and cycles through backups when the primary fails. Extract the list and monitor it, because the primary may be short-lived. [f31bbcb15d7c2403]
   - **Victim ID:** besides UUIDs, look for public-IP-as-ID. The extension fetches its IP from an IP-echo service (ipify) and puts it in C2 paths (`/extension/{IP}/...`), re-registering when the IP changes. [f31bbcb15d7c2403]
   - **Target delivery:** C2 JSON may return `bookmarks`/`redirects` arrays (target URLs), a `url` (the phishing page) and a `forceNotification` flag. It then raises a Chrome notification and confirms delivery back to the server. [f31bbcb15d7c2403]
   - Check for `chrome.runtime.setUninstallURL` and uninstall-URL storage keys. The destination is an actor analytics endpoint that may survive C2 rotation. [99c29e70f1b43643]
5. **Content scripts: get the targeting and the inject mechanics.**
   - **Stub content scripts** (empty or instrumentation only) mean the logic arrives later from the server. Hunt for onMessage handlers that eval or dispatch payloads. [5696505e1364a261] Other sources noted String/RegExp prototype monkey-patches and hooks on createElement and postMessage in those stubs, which give a behavioural fingerprint. [5696505e1364a261]
   - **Page hollowing:** on a message type such as `PREVIEW_PAGE`, the script sets every original element to display:none, injects a full-viewport sandboxed iframe with the C2-supplied URL, and blocks navigation with beforeunload/unload. Search function and element names for "substitute", "preview" and "overlay". [f31bbcb15d7c2403]
   - **Login-state gate + 2FA modal:** the script sends an XHR to the platform API (Cooper used a Coinbase brokerage user_configuration path) and, depending on the reply, injects a modal with 6-digit SMS/TOTP inputs. A `retryApi` message produces "invalid code, try again". Pull out the `lang` object first: it gives you the prompts and target languages (12 here) without full deobfuscation. [4bc941684f503092]
   - **Command vocabulary:** list every `message.type`/`method` value on both sides, e.g. PREVIEW_PAGE [f31bbcb15d7c2403]; homeStart/okApi/errorApi/retryApi [4bc941684f503092]; its/abp/kts/abr/uvl and bp/fb/userguid [2d66f5d79136739a]. Find the matching listener in background, which is where the C2 logic sits. [4bc941684f503092]
   - **Hard-coded postMessage channel IDs:** search the whole package and any injected payloads for the ID string, and map both directions (page→extension as well as content→background). [2d66f5d79136739a]
   - **Hard-coded site lists and gating:** list the hosts in the injection logic. The search hijacker targeted 14 high-traffic sites. Record bucketing thresholds (percent-of-users per payload, 100 for most and 0 for one payload), the install-time delay (15 minutes) and the localStorage rate limit (1 minute) before forced redirects. These gates explain why a sandbox sees nothing. [2d66f5d79136739a]
   - **Encoded script paths:** URL-decode and then base64-decode path segments of injected `<script src>` URLs (`P3lkcg%3D%3D` → `;ydv`). They are routing keys, not filenames, so the server decides which payload you get. [2d66f5d79136739a]
6. **Decoy and legitimacy layer.** A polished but non-functional UI (a floating button plus a notes panel with tabs marked "SOON") is cover. Check whether it works and where any data goes. [f31bbcb15d7c2403] Fifty-plus `_locales` with clean translations boost store reach and are not a sign of innocence. [99c29e70f1b43643]

## Family patterns seen (match a new sample against these)
| Pattern | Telltales | Card |
|---|---|---|
| Overlay injector disguised as a notes tool | DNR header stripping, IP-as-ID, backup-domain rotation, notification lure, iframe page hollowing; targets come from C2, nothing hard-coded | [f31bbcb15d7c2403] |
| ChromeLoader "BrowserHelper" | `__`-prefixed manifest fields, CloudFront C2 plus a separate logging host, `/api/<prefix>/register`, self-uninstall, random properties written onto Object.prototype as obfuscator anchors, stub content scripts | [5696505e1364a261] |
| MultilangTranslator remote-code loader | store-legit update_url, storage-key staging, atob+JSON.parse dispatcher, install/update/done beacons, actor domains on a shared NS cluster | [99c29e70f1b43643] |
| Cooper Stealer (fake Coinbase Wallet) | obfuscator.io, Coinbase API login check, 12-language 2FA modal, background relays codes to C2 | [4bc941684f503092] |
| Blackstink / DOMGear (Spanish, LATAM-leaning) | fake Google Docs/Notes names, non-Google update_url using a `{verb}.{fake-security-or-CDN-brand}` naming template and a misspelled `manifiest.xml` path, MAIN-world mainBridge.js in 7.x | [1eb4e9f4d41bef6c] |
| Search hijacker / PUP | hard-coded high-traffic site list, % bucketing, install-time delay, Bing→Yahoo redirect, obfuscated remote payloads | [2d66f5d79136739a] |
| Grayware baseline (Chinese e-commerce seller tool) | obfuscator.io + Vite hashed modules, Vue/element-plus/OSS/COS SDKs, CSP stripping limited to marketplace sites, no exfiltration or form hooks | [da083215fdc7c510, f6e1dbf440dacf65] |

## Deobfuscation quick path
- obfuscator.io: `_0x[hex]` identifiers, a string array rotated with push/shift, self-defending wrappers. Pull out config, lang and string arrays before control flow. [4bc941684f503092, 00825e8c9ffc4fe2]
- A `.sort(function(){return 0.5 - Math.random()})` shuffle, XOR key derivation, switch-in-for control flow, `debugger`, and regex tests on stringified functions mean string-array shuffling with anti-debugging. Use de4js or step through manually. [2d66f5d79136739a]
- When code loads remote modules, list and fetch the whole import graph first, then run AST tools (babel deobfuscators, webcrack). [da083215fdc7c510] Short function names such as fpt/dcode/ei survive webcrack and prettier and serve as structural tells. [99c29e70f1b43643]

## Pivots
| From | To | Source | Card |
|---|---|---|---|
| Developer email | other listings, short-lived listings | store-scrape archives | [f31bbcb15d7c2403] |
| Manifest `key` | sibling and repackaged builds, the ID it impersonates | corpus grouping, store | [1eb4e9f4d41bef6c, 4bc941684f503092] |
| update_url naming template | newly registered look-alike domains | pDNS, NRD feeds | [1eb4e9f4d41bef6c] |
| C2 NS + SPF `-all` + CAA (Let's Encrypt only) | sibling C2 domains | pDNS, CT logs | [99c29e70f1b43643] |
| Register API path / campaign prefix | infrastructure turnover across CloudFront distributions | proxy logs, pDNS, crt.sh | [5696505e1364a261] |
| Storage-key set, dispatcher literals | families reusing the same loader | YARA over CRX corpus | [99c29e70f1b43643] |
| IP-echo call followed by C2 registration | other IP-as-ID extensions and their victims | proxy/netflow, VT behaviour | [f31bbcb15d7c2403] |
| Kit name in popup title | forums, code repositories | OSINT | [1eb4e9f4d41bef6c] |
| Platform API path used as login check | variants aimed at the same platform | telemetry | [4bc941684f503092] |

## Detection ideas
- Install-time EDR/osquery: alert on permission sets containing management + declarativeNetRequest + `<all_urls>`. [5696505e1364a261]
- Package YARA: DNR rules removing XFO/CSP combined with a full-viewport iframe function [f31bbcb15d7c2403]; a structural remote-code-engine rule (dispatcher literal + storage keys + `JSON.parse(atob(`) that survives domain rotation [99c29e70f1b43643]; the multi-language 2FA prompt strings [4bc941684f503092]; `world: MAIN` combined with `<all_urls>` and a kit title [1eb4e9f4d41bef6c].
- Proxy: register-style beacons carrying an install ID and extVersion [5696505e1364a261]; polling every 10 seconds to `/extension/<ip>/...` paths [f31bbcb15d7c2403]; `/cb/?e=` beacons [99c29e70f1b43643]; outbound requests for remote payload URLs (KQL DeviceNetworkEvents). [2d66f5d79136739a]
- Registry force-install (ExtensionInstallForcelist for Chrome and Edge) as a possible delivery path. The rule is reconstructed and delivery was not observed. [99c29e70f1b43643]
- Storage-level hook: watch writes to the extension's Local Storage LevelDB to catch payload staging. Suggested by another specialist; not validated. [99c29e70f1b43643]

## Pitfalls
- **Self-destructing samples:** without a capture from the first run you lose the registration reply and the sample itself. [5696505e1364a261]
- **Server-side gating** (bucketing, install-time delays, rejection at registration) makes a quiet sandbox run meaningless. Run sessions of 15+ minutes, or several hours for the low-frequency payload. [2d66f5d79136739a, 5696505e1364a261]
- **Grayware false positives:** obfuscator.io, `<all_urls>`, remote modules and CSP stripping all appear in legitimate seller tools. Clear the checklist (form hooks, credential theft, ATS overlays, exfiltration endpoints, buyer-side vs seller-side pages) before you flag. A few "clean" hits on banking apps (26 over two months) is noise from overlapping users, not targeting. [da083215fdc7c510, f6e1dbf440dacf65]
- Wording such as "Spanish = LATAM banks" is an inference until the inject targets are deobfuscated. [1eb4e9f4d41bef6c]

## Conflict with extension-supply-chain-investigation.md
- That playbook treats a non-standard `update_url` as a top signal and a standard one as lower risk. Both Notely and MultilangTranslator had legitimate store update URLs while fully malicious, with the real C2 fetched at runtime [99c29e70f1b43643, f31bbcb15d7c2403]. Blackstink, by contrast, did use attacker update servers [1eb4e9f4d41bef6c]. Rule: non-standard update_url → escalate; standard update_url → still grep the service worker for C2.

## Open questions
- What happens server-side when registration succeeds (the ChromeLoader config push)? [5696505e1364a261]
- What do the remote-code payloads and Blackstink inject configs contain, and which banks do they target? [99c29e70f1b43643, 1eb4e9f4d41bef6c]
- How were the store-deleted or sideloaded samples distributed? [f31bbcb15d7c2403, 1eb4e9f4d41bef6c, 4bc941684f503092]

## Sources
- 2d66f5d79136739a: case:Web-Injects/availablemac.com
- f31bbcb15d7c2403: case:Web-Injects/akeliekmeaifanbdfknjoelhmmeblggh
- 5696505e1364a261: case:Web-Injects/chromeloader/e3464138-eef6-4659-804d-f303a9407968
- 1eb4e9f4d41bef6c: case:Web-Injects/blackstink
- 4bc941684f503092: case:Web-Injects/cooper-stealer/crx
- 99c29e70f1b43643: case:Web-Injects/egmflcbnbkcfedekgncfbcpdoaknbdep
- da083215fdc7c510: case:Web-Injects/ext.dianxiaobao.net/PPRR-17370
- f6e1dbf440dacf65: case:Web-Injects/ext.dianxiaobao.net/download_PPRR-17370_20261029
- 00825e8c9ffc4fe2: case:Web-Injects/optitic/committee543.design
