---
agent: browser
version: 1
updated: '2026-12-15'
last_confirmed: '2026-12-15'
sources: 8
claims: 31
single_source_claims: 19
uncited_claims: 0
confidence: medium
from_proposal: 20261205-171355.json
---

# Triage of malicious Chrome/Edge extension packages (stealer / MitB)

Companion playbooks: crypto-wallet-hijack-and-clipper-extensions.md, carding-automation-extensions.md, web-inject-ats-analysis.md. For supply-chain diffs against an upstream project, see extension-supply-chain-investigation.md.

## When this applies
- You have an unpacked extension folder or a CRX/ZIP and need to decide what it steals, how it is commanded and how to cluster it. [0364aaeca04ccfd0, 5511c958374da74b, c6cdb488962d3a20]
- You have a batch of several extension hashes that may be one family or several. [5511c958374da74b]

## Triage signals (permission combinations, not single permissions)
- `management` + `nativeMessaging` + `proxy` + `<all_urls>`: the extension profiles your defences, enumerates other extensions and may reach native code. Found in PEEP, which presented itself as "Smart Bookmarks" with an "authorized lab use" cover story. [0364aaeca04ccfd0]
- `tabCapture` + `offscreen` (reason USER_MEDIA) + `<all_urls>` behind a utility lure (e.g. a volume controller): audio-tap capability. The same architecture also appears in a sample labelled benign, so read the offscreen document before you conclude anything (see Conflict below). [c6cdb488962d3a20, 0ffffd7230b927eb]
- `debugger` + `offscreen` + `nativeMessaging`, plus `externally_connectable` open to all extensions, behind an "AdBlock" lure: points to a wallet-password hook. Go to the wallet playbook. [13a2f704a4fa15e0]
- `clipboardRead/Write` + a content script at `document_start` in all frames + a web-accessible `interceptor.js`: points to an address swapper. [6998e9789c3f3f6d]
- `<all_urls>` + cookies + storage + tabs + webNavigation + scripting + webRequest behind a codec/driver name ("MPEG ... Cloud", "... Driver System", "... DataEngine"): Kremlin-style MitB. [5511c958374da74b]
- Host permissions on a payment processor plus `api.telegram.org`, or `declarativeNetRequest` rules on a payment API: carding tool. Go to the carding playbook. [9ba36fd97c7629a1, 200011948419473b]
- `web_accessible_resources` that expose `injected.js` / `interceptor.js`: a page-world fetch/XHR or DOM hook is coming. [9ba36fd97c7629a1, 6998e9789c3f3f6d]

## Investigation path (ordered)
1. **Provenance before code.** Read `_metadata/verified_contents.json`: `item_id` gives the extension ID. If it has both `publisher` and `webstore` signatures, the package was Chrome Web Store (CWS) signed, so CWS history and abuse reports are open to you even if the item has been delisted. [c6cdb488962d3a20]
2. **Cluster the batch first.** Group samples by manifest `name` and lure theme, then by the manifest `key` (RSA public key). Samples that share a key were signed by the same actor and get a stable ID. In Kremlin, 12 hashes reduced to 5 variants and 2 shared keys. Next, build a timeline from the hash list: it showed one actor's progression across campaigns. Then hunt the corpus and telemetry for the same key. [5511c958374da74b, 0364aaeca04ccfd0]
3. **Manifest pass.** Note permissions, host_permissions, content_scripts (matches, `run_at`, `all_frames`), web_accessible_resources, `commands` (e.g. a command named after password hooking), `externally_connectable` and `_locales`. Check for BOTH `background.js` and a service worker: hybrid MV2/MV3 packages split capabilities between them (history upload and backup-domain rotation lived in background.js). [13a2f704a4fa15e0, 6998e9789c3f3f6d]
4. **Recover the message protocol before reading function bodies.** In obfuscator.io code (`_0x` names, string array), go straight to `chrome.runtime.onMessage.addListener` and list the command constants and outbound action names. Kremlin used 32-hex command constants for inject-HTML, keylogger and redirect, and outbound actions ScriptLoaded / ButtonClicked / KeyLogger / RedirectAction / InsideContentError. This gives you the C2 protocol even when the bodies stay obfuscated. Extract the constants into YARA. [5511c958374da74b]
5. **Inbound inject payloads.** Look for `decompressFromBase64` (lz-string, sometimes under a renamed object) and numbered template placeholders (regex like `/#prefix_dinvar(\d+)#/g`). Numbered placeholders mean the HTML is built server-side per victim or session, and the targeting rules sit in the background worker or C2, not in the content script. [5511c958374da74b]
6. **Namespaced DOM artifacts.** Injected elements carry a family prefix (Kremlin: `extrx_` for IDs and classes; `extinput_`, `exttextarea_`, `extselect_` fields; `extbtn_` buttons). The harvester collects every element with the prefix when a button is clicked, then cleans up. Grep for the prefix to link campaigns and to write YARA. [5511c958374da74b]
7. **Content-script event hooks, not just commands.** Check for `submit`, `copy`, `paste`, `keydown` and `beforeunload` listeners. PEEP grabbed passwords on submit and clipboard on copy. Kremlin's keylogger used a MutationObserver with a 500 ms debounce. [0364aaeca04ccfd0, 5511c958374da74b]
8. **Background worker.** Find the CONFIG block (master URL, beacon interval, custom headers such as `X-<FAMILY>-Agent-Id/Key`) and the command switch. Treat these as RCE in the browser: `TAKE_SCREENSHOT` via `tabs.captureVisibleTab`, `OPEN_URL`, and `INJECT_JS` via `scripting.executeScript` with an `AsyncFunction` built from C2 text. Also check automatic collection of cookies, history, bookmarks and tabs. [0364aaeca04ccfd0]
9. **Fingerprinting helpers.** Look for public-IP lookups with several fallbacks (ipify, api64.ipify, ifconfig.me, icanhazip) and caching. The resulting IP is often reused as the bot ID. Also look for `chrome.management.getAll()` scanning for ad-blockers and password managers, which is defence profiling and victim prioritisation. [0364aaeca04ccfd0, 6998e9789c3f3f6d, 13a2f704a4fa15e0]
10. **Offscreen documents.** Trace the chain popup → background (`tabCapture.getMediaStreamId`) → offscreen (`getUserMedia` with `chromeMediaSource:'tab'` → AudioContext → GainNode → destination). Then check whether any node feeds a MediaRecorder, AnalyserNode, fetch, WebSocket or WebRTC data channel, and whether state such as `audioStates[tabId]` keeps streams alive. Review the popup to see how the working UI hides the capture. [c6cdb488962d3a20, 0ffffd7230b927eb]
11. **If no C2 is visible**, check in this order: (1) `executeScript` loading remote or stored code, (2) an `update_url` swap, (3) local storage collected later by a separate stealer, (4) WebRTC, (5) an incomplete sample. Missing background workers are common in sample sets, so ask for them or hunt their network calls in telemetry. [c6cdb488962d3a20, 5511c958374da74b]
12. **Automated sink reports** (sinks/summary JSONs) are useful for triage. If credential_theft, network_exfil and cookie_theft are all zero, lower the priority unless context (e.g. force-install) says otherwise. [0ffffd7230b927eb]

## Detection ideas
- YARA on the protocol: command constants plus action names plus namespace prefixes plus `decompressFromBase64`. Use a message-source identifier string if the family has one. [5511c958374da74b]
- YARA or heuristic on PEEP-style collectors: harvest command names (`passwordHarvest`, `formsHarvest`, `domSnapshot`, `clipboardCapture`) together with custom agent headers. [0364aaeca04ccfd0]
- EDR file events filtered to `\Extensions\` and `\Local Extension Settings\` folders for new `.js` / `manifest.json` files. [0ffffd7230b927eb]
- Live systems: query `chrome.runtime.getContexts` for OFFSCREEN_DOCUMENT contexts with USER_MEDIA. This is rare and worth flagging (one source, threat-specialist suggestion). [c6cdb488962d3a20]
- Proxy: JSON POSTs from browser processes to `/api/exfil`-style paths carrying `X-*-Agent-*` headers, and ipify/icanhazip DNS lookups from browser process ancestry. [0364aaeca04ccfd0]
- Force-install Sigma (reconstructed): `ExtensionInstallForcelist` registry writes for Chrome and Edge, and Preferences file writes that contain the manifest key. [0364aaeca04ccfd0, 5511c958374da74b]

## Pitfalls
- **Conflict: is tabCapture + offscreen in a volume tool suspicious in itself?** One card says legitimate volume tools do not need tabCapture, so the combination is a red flag [c6cdb488962d3a20]. Another card treats a near-identical volume controller as a benign baseline and calls tabCapture + offscreen USER_MEDIA a common, legitimate MV3 pattern [0ffffd7230b927eb]. Both come from the same "Needlestealer" research folder and neither found a C2. Decide from the data sinks, not the permissions.
- Localisation into many languages (10, including pt/es/ja/ko) was read as a campaign-scale signal. This is one source and only a weak indicator. [c6cdb488962d3a20]
- CTF or "authorized lab" framing (flag scanners) may be repurposed red-team tooling or a cover story. Neither should lower your priority. [0364aaeca04ccfd0]
- Content scripts alone carry no targeting when the inject HTML is server-templated. Don't report "targets all sites" as the final scope. [5511c958374da74b]

## Sources
- 0364aaeca04ccfd0: case:Web-Injects/GlassWorm/sample
- 5511c958374da74b: case:Web-Injects/Kremlin
- c6cdb488962d3a20: case:Web-Injects/Needlestealer/unpacked
- 0ffffd7230b927eb: case:Web-Injects/Needlestealer/art
- 6998e9789c3f3f6d: case:Web-Injects/Needlestealer/new_variant
- 13a2f704a4fa15e0: case:Web-Injects/Needlestealer/embersandbites
- 9ba36fd97c7629a1: case:Web-Injects/StripeWarden
- 200011948419473b: case:Web-Injects/MatrixAutoX
