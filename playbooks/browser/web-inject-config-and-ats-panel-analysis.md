---
agent: browser
version: 1
updated: '2026-12-15'
last_confirmed: '2026-12-15'
sources: 5
claims: 32
single_source_claims: 29
uncited_claims: 0
confidence: medium
from_proposal: 20261205-222749.json
---

# Web-inject artifacts: configs, operator (ATS) panels and WebView injects

Sources are internal research-sample analyses. Each family below rests on one card, so treat family specifics as leads.

## When this applies
- You hold raw inject files (config.json, init.js, a large iframe/inject JS, CSS) without the delivery malware. [3dc0aca779aa5ea7]
- You hold operator panel HTML or JSON snapshots (a dashboard, a victim table, action endpoints). [6c86a7c64c127488]
- You hold a JS snippet injected into a mobile WebView by an Android banker. [0dec0ad3746a6604]
- You hold a large obfuscated inject whose purpose is unclear. [00825e8c9ffc4fe2]

## Step 0: classify the inject before you analyse it
Applying a generic "banking overlay / form-grab" template missed the main finding in several cases. Decide the type first:
| Type | Telltales | Card |
|---|---|---|
| Crypto address-swap MitB | config has `rules` find/replace pairs, a `coins` list with `unitPrice`, `quantityKeys`, a value threshold, a wildcard exchange `sites` list | [3dc0aca779aa5ea7] |
| Operator-driven ATS panel | victim table with URL, status and data columns; action buttons POSTing clientId + action; short auto-refresh | [6c86a7c64c127488] |
| Universal WebView form-grabber | no URL masks, no fetch/XHR, a single exposed function returning JSON, `_webview` in the filename | [0dec0ad3746a6604] |
| Search hijack / adware inject | hard-coded high-traffic site list, % bucketing, forced redirects | [2d66f5d79136739a] |
| Obfuscated inject hiding a dropper | 10k+ `_0x` identifiers, PowerShell strings, DOM-poll reload loops | [00825e8c9ffc4fe2] |

## Crypto address-swap configs (SwapJack pattern)
1. **Read the config before the JS.** Pull out `rules` (9 obfuscated find/replace pairs), `coins` (100 symbols with unit prices), `minQuantityThreshold` (3, probably USD), `quantityKeys` (amount, value, qty, quantity, total, sendamount/send_amount, requestedamount, payamount and similar) and `sites` (200+ wildcard exchange domains). [3dc0aca779aa5ea7]
2. **Swap logic:** form value × hard-coded coin price, compared with the threshold, decides whether the destination address is replaced. The threshold skips small test transfers. When hunting look-alikes, look for code that multiplies form values by price tables, not only for string replacement. [3dc0aca779aa5ea7]
3. **Decode the replacement strings:** the 40–60 character `replace` values are likely attacker wallets. Another specialist suggests trying Base58 decoding; this is unconfirmed. [3dc0aca779aa5ea7]
4. **Social-engineering layer in the CSS:** obfuscated fruit-themed class names (appleContainer, pearHeader, cherryBadge…) style a red "GOVERNMENT SEIZURE ALERT" bar and a multi-step "Account Protection System" modal that walks the victim into the poisoned withdrawal. Pull every language string out of the banner, because the languages (here 8: en, zh, es, pt, ru, ko, ja, tr) show the target regions. [3dc0aca779aa5ea7]
5. **Targeting is global and crosses regions:** US, EU, Korea/Japan, LATAM (Mexico/Brazil), Thailand, Africa, MENA and Australia exchanges, plus brokers (Robinhood, eToro, Revolut). [3dc0aca779aa5ea7]
6. **Firebase as C2:** take projectId, apiKey, authDomain, storageBucket and messagingSenderId from init.json or initializeApp. Check whether the project is live, search GitHub/GitLab for the projectId, and watch hosted config paths for updates. [3dc0aca779aa5ea7]

## Operator ATS panels
1. **List every action value. Each one is an inject type:** approve, block (maintenance stub), prompt (SMS), cardcvv and its debit/credit variants, invalid ("wrong code"), coinbase_seed (24-word phrase), coinbase_passkey (stays disabled until a QR is uploaded). [6c86a7c64c127488]
2. **The target URL column gives you targeted brands.** Amazon, Coinbase, AWS console (eu-west-1) and Intuit TSheets show the panel reaching beyond banks to cloud-admin and payroll sessions. [6c86a7c64c127488]
3. **Victim states and badges** (pending/block/approved/invalid/prompt/cardcvv…, SMS/Card data badges) show the workflow. Record the panel's authentication timestamp and UI language (Russian). [6c86a7c64c127488]
4. **Polling:** parse both the panel meta-refresh (3 seconds) and the victim-side action polling, which can differ. Both shape the C2 traffic pattern. [6c86a7c64c127488]
5. **Permission and config endpoints:** a card-permissions reply of `global_disabled` means the operator can switch collection types on and off. Look for per-action or per-target permission endpoints next to action.php and report.php. [6c86a7c64c127488]
6. **Exfiltration URL:** Session UUID plus a long `HostAccessToken` JWT in query parameters. Decode the JWT header (alg, kid) to look for key reuse across campaigns. Panel domains sat on cheap TLDs (.cfd, .band), so hunt nearby registrations on those TLDs. [6c86a7c64c127488]

## WebView form-grabbers (Android bankers, BtMobRat)
- No fetch/XHR in the JS means the native app calls the exposed function (here `gd332()`) through evaluateJavascript or a JS interface and sends the data itself. Pivot by searching the function name in the APK's smali/dex and in VT. [0dec0ad3746a6604]
- No URL or DOM gating means a universal scraper. Targeting lives in the native overlay or accessibility code, so hunt there for the package-name list. [0dec0ad3746a6604]
- Collection logic: skip hidden, checkbox and empty inputs; record type, value and timestamp plus hostname as JSON. [0dec0ad3746a6604]
- Fingerprint: the hidden-iframe console swap (`console = frame.contentWindow.console`) evades main-window console hooks. It is rarer than plain form grabs and may group samples from one builder. [0dec0ad3746a6604]

## Large obfuscated injects
- Batch-extract the obfuscator.io string array and base64-decode every atob argument first. Strings that decode to DOM events or element IDs (`click`, `#doneBtn`) show the interaction being hijacked. [00825e8c9ffc4fe2]
- One inject polled for an element and forced `location.reload()` while also carrying a hidden PowerShell download to C:\Users\Public. Check every inject for native-dropper strings before assuming it is browser-only. [00825e8c9ffc4fe2]
- An unfamiliar campaign folder name is a grouping label. Search tickets and shared drives for it. [00825e8c9ffc4fe2]

## Detection ideas
- Config YARA: `minQuantityThreshold` + `quantityKeys` + find/replace + `unitPrice` + exchange wildcards. CSS YARA: 4+ obfuscated class names or the seizure-alert text. [3dc0aca779aa5ea7]
- DOM monitoring on exchange pages: new top bars containing SEIZURE/GOVERNMENT/withdraw text, multi-step modals, amount fields changed after user input. Reconstructed heuristic. [3dc0aca779aa5ea7]
- Proxy: exfiltration requests carrying both `Session=` and `HostAccessToken=`; browsers contacting Firebase projects outside an allowlist. [6c86a7c64c127488, 3dc0aca779aa5ea7]
- Process: browser-adjacent `powershell -WindowStyle Hidden` writing to C:\Users\Public. [00825e8c9ffc4fe2]

## Pitfalls
- Do not force a banking-trojan template onto a crypto swap or adware inject. Classify first (Step 0). [3dc0aca779aa5ea7, 2d66f5d79136739a]
- Panel snapshots show only what the operator saw. The victim-side JS and how it was delivered (extension, proxy, malware) remain unknown. [6c86a7c64c127488]
- Hard-coded coin prices go stale. Check whether the config refreshes from Firebase before dating the sample by its prices. [3dc0aca779aa5ea7]

## Open questions
- How SwapJack and the ATS panel are delivered (extension, infostealer, proxy). [3dc0aca779aa5ea7, 6c86a7c64c127488]
- Which banks BtMobRat overlays. [0dec0ad3746a6604]

## Sources
- 3dc0aca779aa5ea7: case:Web-Injects/SwapJack
- 6c86a7c64c127488: case:Web-Injects/citinuohvamchin
- 0dec0ad3746a6604: case:Web-Injects/btmobrat
- 00825e8c9ffc4fe2: case:Web-Injects/optitic/committee543.design
- 2d66f5d79136739a: case:Web-Injects/availablemac.com
