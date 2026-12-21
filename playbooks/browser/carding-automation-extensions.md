---
agent: browser
version: 1
updated: '2026-12-15'
last_confirmed: '2026-12-15'
sources: 2
claims: 18
single_source_claims: 12
uncited_claims: 0
confidence: medium
from_proposal: 20261205-171355.json
---

# Carding / card-testing automation extensions (Stripe auto-hitters)

## When this applies
- An extension used BY fraudsters against merchants: it auto-fills checkout forms with generated or stolen cards, loops through declines and reports hits. Victims are merchants and issuers, not the browser user. [9ba36fd97c7629a1, 200011948419473b]

## Triage signals
- Host permissions on `*.stripe.com`, `api.telegram.org` and `<all_urls>`, plus content scripts on `*checkout*` and in hCaptcha frames. [9ba36fd97c7629a1, 200011948419473b]
- A `declarativeNetRequest` `modifyHeaders` rule on `api.stripe.com` (e.g. forcing Content-Type for XHR). [200011948419473b]
- `proxy` + `webRequestAuthProvider`: authenticated proxy rotation to beat IP and geo checks. [200011948419473b]
- web_accessible_resources named `injected.js`, `interceptor.js`, `autofill.js`, `binlibrary.js` or `proxyhandler.js`. These module names recur across tools and make good YARA strings. [9ba36fd97c7629a1, 200011948419473b]
- Zero AV detections are normal (one sample was 0/64 on VT). [9ba36fd97c7629a1]

## Investigation path (read every module; the manifest alone misses the logic)
1. **Page-world hook (injected.js):** find the `window.fetch` / `XMLHttpRequest.prototype.send` wrappers on Stripe endpoints (`/v1/payment_methods`, `/v1/sources`, `/v1/setup_intents`, `/v1/checkout/sessions`). Note how card number, CVV and expiry are swapped inside the POST body using values sent via `postMessage`, and how the response is parsed (`succeeded` / `paid` / `decline_code`). [9ba36fd97c7629a1]
2. **Automation loop (content.js):** Luhn card generation from BIN prefixes (with optional rotation between two BINs), identity randomisation from fixed wordlists, form filling and submit, retry on decline, 3DS cancellation by clicking the modal close (`.LightboxModalClose`), and a hardcoded low-friction country (Macao, MO, with fixed street addresses). The 3DS modal is caught by both a setInterval poll and a MutationObserver. [9ba36fd97c7629a1]
3. **CAPTCHA module:** hCaptcha frame script that polls `#checkbox` (`aria-checked` / `data-checked`) and auto-clicks it. In both tools it is a simple clicker, not a solver API. [9ba36fd97c7629a1, 200011948419473b]
4. **Proxy module:** parses `host:port:user:pass` and `user:pass@host:port` formats, checks liveness through a public proxy-check service (sometimes through the operator's PHP relay, which is an infrastructure pivot), and falls back to the real IP on failure. [200011948419473b]
5. **Exfiltration and operator UI:** the popup holds the bot token, chat ID, BINs and the last hit. Hits go to the Telegram `sendMessage` / `sendPhoto` endpoints. Screenshots can be saved locally via the `downloads` API before upload, which leaves filesystem artifacts. A `lastHit` key sits in `chrome.storage.local`. [9ba36fd97c7629a1]
6. **Fraud-as-a-service layer:** shared "BIN library" GET plus like/dislike feedback POST, Telegram-bot account management, namespaced localStorage keys (USER_ID etc.) and license keys. Pivot on the bot username, API host and license-validation endpoint. [200011948419473b]
7. **Large obfuscated inject.js (>200 KB):** use integrity-check strings ("missing modules" / "corrupted") as deobfuscation anchors, then go after eval/Function calls to recover the config. [200011948419473b]

## Detection ideas
- Merchant or PSP side: bursts of declines from one fingerprint or IP that share a BIN prefix, with billing country MO and the same handful of addresses. Card fields that change between page render and API POST also point to a hook. [9ba36fd97c7629a1]
- YARA: Stripe endpoint paths together with `postMessage` card swap, `luhn` helpers, `.LightboxModalClose`, hCaptcha `#checkbox` polling, Telegram bot API paths and module filenames. [9ba36fd97c7629a1, 200011948419473b]
- Endpoint: localStorage or extension storage keys such as `PROXY_STRING`, `BIN_LIBRARY`, `lastHit`. [200011948419473b, 9ba36fd97c7629a1]

## Pitfalls
- A Telegram POST alone is a medium-fidelity signal. Pair it with Stripe checkout activity from the same browser. [9ba36fd97c7629a1]
- Cards may describe the MatrixAutoX `offscreen`/clipboard combination as an App-Bound Encryption bypass. That is speculation from one source; do not record it as observed. [200011948419473b]

## Sources
- 200011948419473b: case:Web-Injects/MatrixAutoX
- 9ba36fd97c7629a1: case:Web-Injects/StripeWarden
