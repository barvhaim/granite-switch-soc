---
agent: hunter
version: 1
updated: '2026-12-15'
last_confirmed: '2026-12-15'
sources: 1
claims: 22
single_source_claims: 22
uncited_claims: 0
confidence: low
from_proposal: 20261205-220428.json
---

# Malicious browser extensions with remote code, affiliate hijack and click fraud (dropper-installed, cross-browser)

## When it applies
- An extension posing as a Google product (here "Google Slides Offline" 2.0.0.4004) that isn't on the Web Store and was dropped by a Win32 installer into `Firefox\browser\features\{guid}.xpi`. It builds for Chrome, Edge and Firefox, and its content script runs on all frames at document_start with blocking webRequest, cookies, management, downloads and all_urls [41474933609436d9]. This is the analyst's own case; weight it above third-party posts.

## Triage signals
- A huge obfuscated content script (main.js around 1.5 MB) containing an encoded payload blob [41474933609436d9].
- Permissions combining blocking webRequest, management (for enumerating other extensions) and downloads [41474933609436d9].
- Code fetched from remote servers on a timer (every 24h) and run with eval() inside blob: scripts [41474933609436d9].

## Investigation path (as run in PPRR-17402)
1. Unpack the extension and read manifest.json: run_at, all_frames, permissions, gecko ID and browser branches. Record the delivery path [41474933609436d9].
2. Find and decode the payload blob. This sample used a custom base64 variant XORed with 33200 and yielded a 289 KB payload. C2 strings used two more XOR keys (32755, 0x6EBC). Expect several ciphers in one sample [41474933609436d9].
3. Map execution per context: background (14 modules, including the remote-code, advertising and DLL-updater modules); HTTP top frames, where the payload is injected as a blob: script into the page at document_start; child frames, which eval whatever the background returns. Find the bridge, here custom DOM events named with a GUID plus `_myfromcontextmessage/_myfrompagemessage`. Extract the hardcoded campaign ID [41474933609436d9].
4. Separate the C2 channels by function: remote-code tasks, advertising config, binary updater. Note domain generations, because older C2s were abandoned [41474933609436d9].
5. Check WHOIS creation date and VT for each domain. The newest was about a week old with 0 detections, so judge on domain age, not detection count [41474933609436d9].
6. Fetch the live C2s from an isolated host, using the extension ID and campaign ID. Download the second-stage JS without running it and analyse it statically [41474933609436d9].
7. Analyse the second stages. Here they were an affiliate-redirect engine (blocking webRequest on ad-network clicks, referer rewrite, cookie planting, search-hijack cookies, and the installed-extension list exfiltrated as JSON `{uid, exts:[{name,id}]}`) and a click-fraud bot (hidden sandboxed iframes, X-Frame-Options stripped, captchas solved via the anti-captcha.com ImageToTextTask API, dwell-time tasks) [41474933609436d9].
8. Decode any "image" the extension stores. upd2.jpg was nibble-pair encoded: `byte = ((0x72-a)<<4)|(0x72-b)`. It turned out to be a PE32 mixed C++/CLI DLL that the extension stores but never runs, presumably for the native dropper to pick up [41474933609436d9].
9. Sweep fleet telemetry for every domain, IP, campaign ID and GUID. Zero hits plus sandbox-only events point to a pre-deployment or narrowly targeted sample. Write that down as the case outcome [41474933609436d9].

## Detection ideas
- YARA, verified in the case: GUID `C9423817_5DA7_494E_87E4_111F1B49A1FD` plus `_246376009_`, or 3 of {GUID, event suffix, `HJREF_ID`, `_patch_from_content_`, campaign ID}. The campaign ID only appears in decoded memory [41474933609436d9].
- EDR file creation: `.xpi` written into `\Mozilla Firefox\browser\features\` by anything other than the Firefox installer or updater. This is cheap, one data source, and gives a clear yes or no [41474933609436d9].
- Page-observable artifacts: a persistent `<script src="blob:">` in the DOM, never removed, plus custom DOM event listeners. Globals such as window.fliquor are not exposed to the page, so don't write rules for them [41474933609436d9].
- Proxy: POST of JSON arrays of {name,id} to raw IPs (extension enumeration exfil), and calls from browsers to the anti-captcha.com API [41474933609436d9].
- Extension inventory policy: flag extensions with management + blocking webRequest + all_urls that weren't installed from a store [41474933609436d9].
- What breaks these: renaming the GUID or event constants; switching the bridge to postMessage. The policy and inventory rules survive both [41474933609436d9].

## Pitfalls
- The extension never runs the native payload, so browser telemetry alone won't show the next stage. Pair it with file and process telemetry for the dropper [41474933609436d9].
- The reconstructed KQL in the case uses hypothetical DeviceEvents action types; check which browser-extension telemetry your EDR actually has [41474933609436d9].
- Domains created in 2015/2016 that serve code were probably reused or compromised. Don't age-filter them out [41474933609436d9].

## Sources
- 41474933609436d9-hunter: case:Web-Injects/PPRR-17402/REPORT.md (my-case)
