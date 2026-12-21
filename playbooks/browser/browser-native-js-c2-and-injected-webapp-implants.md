---
agent: browser
version: 1
updated: '2026-12-15'
last_confirmed: '2026-12-15'
sources: 1
claims: 40
single_source_claims: 20
uncited_claims: 20
confidence: low
from_proposal: 20261206-090648.json
---

# Browser-native JavaScript C2 injected into compromised web apps (Falcon / XG / PeckBirdy pattern)

Confidence: medium. Almost everything here comes from one detailed Unit 42 report [9ad4b08f72627f28]. Treat the specific artifact names as leads to confirm.

## When this applies
- A legitimate portal (webmail such as Roundcube, a government or police intranet app) loads an unexpected external `<script>` in its header or template, and users report credential theft or session hijack with no endpoint malware [9ad4b08f72627f28].
- You find a browser extension that was sideloaded in developer mode, posing as a utility ("PDF Viewer") with very broad permissions, on a host that browsed a compromised portal [9ad4b08f72627f28].
- You recover a web panel that shows a game (Tetris/Snake) on 443 and has no visible login [9ad4b08f72627f28].

## Triage signals
- Browser storage keys `Hm_lvt_$`, and cookies `Hm_lvt__<32-char id>`, on sites with no business reason to use Baidu Analytics. The keys hold a 32-character lowercase alphanumeric session ID, which is also written to cookies (path=/, long expiry) and to extension storage [9ad4b08f72627f28].
- The injected script fetches a `config_<random>` resource or uses paths like `/config/{ATTACK_ID}/hta`, `/html` or `/wscript`. These structures are near-identical to PeckBirdy, which suggests the same framework lineage [9ad4b08f72627f28].
- The implant JavaScript is a large integer array plus a short decoder that XORs each value with a one-byte key. The config near the top holds placeholders such as `$CLIENT_IP` and WebSocket URLs [9ad4b08f72627f28].
- A TLS WebSocket to an unknown host with an RSA (2048-bit server key) to AES-256-CBC key exchange through the Web Crypto API [9ad4b08f72627f28].
- Per-user gating inside the victim app: a module reads the logged-in username from the DOM, compares it to a hardcoded target list, and only then shows a lure (a fake Adobe Flash update, capped at 10 displays through a `popup_count` value in localStorage) [9ad4b08f72627f28].

## Investigation path (ordered)
1. **Pull the raw portal HTML and server templates first,** before any dynamic analysis. The injection sits in portal headers or skins, not in a webshell. Grep templates for external `<script>` tags pointing at `/config/*` and for numeric-array JavaScript. Then scope by country: 39 Roundcube instances in one country were hit and none outside it, so enumerate the same product within the target country [9ad4b08f72627f28].
2. **Decode the implant:** find the integer array, brute-force the single-byte XOR key, and pull the config (C2 WebSocket, attack ID, client IP placeholder). The attack ID is the campaign key, so pivot on it across panels [9ad4b08f72627f28].
3. **List the modules served per victim.** Falcon serves custom JavaScript modules that tag sessions (an `xg_note`-style tag) and gate on username. The target list shows who is being targeted [9ad4b08f72627f28].
4. **Analyse the extension if one is present.** In the Falcon extension:
   - an offscreen page loads a sandbox page that runs `eval`;
   - the background script monitors credentials, clipboard and downloads;
   - content scripts plus a web-accessible "analytics" script hook `fetch`/XHR in the page context, keeping a 500-entry FIFO cache.

   See the extension playbook for the full red-flag list [9ad4b08f72627f28].
5. **Map what the extension can do:**
   - it acts as a web proxy using the victim's cookies, which enabled theft of Gmail mail;
   - it replaces downloads by domain and extension rule, cancelling the original and deleting it from history while keeping the original filename;
   - it swaps clipboard contents by pattern (rules stored under the `clipboard_replacer_rules` key), aimed at account numbers and crypto wallet addresses;
   - it scrapes Twitter DMs by DOM coordinates and passively hooks Zalo and Discord.

   The clipboard swap and the download replacement are the fraud-relevant capabilities [9ad4b08f72627f28].
6. **Fingerprint the panel:**
   - management listener on TCP 8080, victim listener on TCP 443;
   - a Tetris/Snake cover page on the victim listener;
   - login revealed by pressing F9 three times, with the context menu disabled;
   - attack-ID campaign tracking;
   - an extension generator, and a tools section holding password-protected silent installers for Firefox and Chrome extensions.

   Scan for the game cover page plus a NodeJS service on 8080 to find sibling panels [9ad4b08f72627f28].
7. **Follow-on implant.** Antino is a Rust binary:
   - its config sits in a `.cfg` PE section, XOR-encoded, and holds OneDrive tenant/client/user credentials;
   - it uses OneDrive as C2 (`antino/heartbeat/<BotID>.json`, `command_req_<BotID>_<ts>.json`);
   - it runs Rhai scripts;
   - it persists by having `sdiagnhost.exe` parse a diagnostic answer file that sets a Run key.

   Pivot on the OneDrive tenant in the config [9ad4b08f72627f28].
8. **Attribution.** Note the overlap with PeckBirdy and the actor links (UAT-11587, Jewelbug). Keep them unconfirmed, because the relationship (same group, shared tooling or a developer selling the framework) is open [9ad4b08f72627f28].

## Detection ideas
- Server: compare portal header and template script sources against a baseline, and alert on new external origins or integer-array blobs [9ad4b08f72627f28].
- Endpoint: `chrome.exe` launched with `--load-extension=`. Osquery for developer-mode extensions with `<all_urls>`, `debugger`, `webRequest` or `nativeMessaging` installed in the last 30 days [9ad4b08f72627f28].
- Browser forensics: `Hm_lvt_*` storage keys holding 32-character values on corporate or government origins [9ad4b08f72627f28].
- Proxy: OneDrive API paths containing `/antino/` or `command_req_`. Process: `sdiagnhost.exe` spawning PowerShell that writes a Run key [9ad4b08f72627f28].
- WebSocket beacon timing (heartbeats of about 60 seconds and 3–4 minutes for different components) was suggested by a peer specialist; treat it as unverified [9ad4b08f72627f28].

## Pitfalls
- Victim-side download replacement removes history entries, so `chrome://downloads` alone will look clean. Compare the displayed origin with the actual URL [9ad4b08f72627f28].
- The panel cover page looks like a harmless game site. Don't dismiss it on a quick visual check [9ad4b08f72627f28].
- The silent installer samples (firefox.zip, browser.exe) were seen in the panel but not recovered, and how they are deployed is unknown [9ad4b08f72627f28].

## Sources
- 9ad4b08f72627f28-browser: https://unit42.paloaltonetworks.com/falcon-c2-browser-compromise/
