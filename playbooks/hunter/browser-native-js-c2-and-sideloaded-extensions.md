---
agent: hunter
version: 1
updated: '2026-12-15'
last_confirmed: '2026-12-15'
sources: 1
claims: 31
single_source_claims: 31
uncited_claims: 0
confidence: low
from_proposal: 20261206-084824.json
---

# Browser-native JavaScript C2 via compromised web portals and sideloaded extensions (Falcon / PeckBirdy, Antino)

## When it applies
- A trusted portal (government Roundcube webmail, internal web app) carries an injected `<script>` that loads a JS implant into every visitor's browser [9ad4b08f72627f28].
- Persistence through sideloaded Chrome/Firefox extensions posing as "PDF Viewer" with very broad permissions [9ad4b08f72627f28].
- Follow-on native implant delivered via fake update prompts (Antino: Rust, OneDrive C2) [9ad4b08f72627f28].
- Seen against government ministries in one Middle Eastern and four Southeast Asian countries, Mar-May 2026; Falcon and PeckBirdy assessed as variants of one framework [9ad4b08f72627f28].

## Triage signals
- External script tags on critical portals pointing to typosquat domains (chrorne vs chrome) [9ad4b08f72627f28].
- Obfuscated JS stored as integer arrays decoded with one-byte XOR; two stages: a config block (victim_common.js) and C2 functions (victim.js) [9ad4b08f72627f28].
- `Hm_lvt_*` cookies/local-storage keys (mimicking Baidu Analytics) on non-Baidu sites; `_domain_google_mark` key [9ad4b08f72627f28].
- Long-lived WebSocket (wss) from the browser with ~60 s heartbeat; RSA-2048 exchange of AES-256-CBC session keys; eval-based `run` command [9ad4b08f72627f28].
- Panel URL patterns /config/{ATTACK_ID}, /hta, /html, /wscript; victim port 443 serving Tetris/Snake cover pages, panel on 8080, login revealed by pressing F9 three times [9ad4b08f72627f28].
- Extensions not from the store with ~40 permissions incl. debugger, webRequest, cookies, credentials, `<all_urls>`; hooks on fetch/XHR, download interception, clipboard capture/replacement, a 500-item FIFO cache, proxying through the victim session [9ad4b08f72627f28].
- Antino: `%TEMP%\SDIAG_<GUID>\result\result.ps1` executed via sdiagnhost.exe to add an HKCU Run key; copy under `%LOCALAPPDATA%\Windows GatherOSStateKit\tmp<8>.exe`; OneDrive files `antino/heartbeat/<BotID>.json`, `command_req_<BotID>_<ts>.json` [9ad4b08f72627f28].

## Investigation path (ordered)
1. Fetch the HTML source of the suspected portal (as served to users, not the repo copy) and list external scripts; compare against deployed templates [9ad4b08f72627f28].
2. Retrieve the loader and deobfuscate (XOR routine) to get the config block (C2, attack ID) and the C2 function stage [9ad4b08f72627f28].
3. Check proxy/TLS logs for WebSocket sessions from browsers to the C2; note heartbeat interval and which users visited the portal [9ad4b08f72627f28].
4. On visitor endpoints, collect browser artefacts (cookies, local storage, extension list, extension storage) for Hm_lvt_ keys and unknown extensions [9ad4b08f72627f28].
5. Reverse any suspect extension: manifest permissions, background.js, content-script.js, sandbox.js, analytics-core.js; list hooks (fetch/XHR, downloads, clipboard, credentials) to scope what was stolen [9ad4b08f72627f28].
6. Trace downloads the implant triggered (fake Flash update) to secondary payloads; decode Antino's `.cfg` PE section (XOR 0xABCD) for OneDrive tenant/client IDs [9ad4b08f72627f28].
7. Hunt OneDrive/CloudAppEvents for antino/ paths and unknown tenants; sweep for SDIAG result.ps1 and GatherOSStateKit Run keys [9ad4b08f72627f28].
8. Rotate credentials and kill sessions for every user who loaded the injected page (Gmail/webmail session hijack observed) [9ad4b08f72627f28].

## Detection ideas
- Hm_lvt_ cookie on non-Baidu host (osquery/browser forensics, reconstructed) [9ad4b08f72627f28].
```sql
SELECT name, host_key FROM cookies WHERE name LIKE 'Hm_lvt_%' AND host_key NOT LIKE '%baidu%';
```
- Extension inventory: non-store/developer-mode extensions with ≥15 permissions including `<all_urls>`, debugger, webRequest or nativeMessaging; generic names ("PDF Viewer") first. Maintain an allow-list [9ad4b08f72627f28].
- Process creation: chrome/msedge/firefox with `--load-extension=` outside developer machines [9ad4b08f72627f28].
- sdiagnhost.exe writing result.ps1 under `\Temp\SDIAG_` or adding Run keys (rare legitimately) [9ad4b08f72627f28].
```kql
DeviceFileEvents
| where FolderPath has @"\AppData\Local\Temp\SDIAG_" and FileName == "result.ps1"
```
- Run key values containing `Windows GatherOSStateKit` [9ad4b08f72627f28].
- OneDrive: uploads with object names containing `antino/heartbeat/` or `command_req_` (rename-fragile; broader: OneDrive API traffic from non-Office processes to tenants other than yours) [9ad4b08f72627f28].
- Web integrity: scheduled diff of served HTML on critical portals for new external script tags; enforce SRI [9ad4b08f72627f28].
- WebSocket beacons: browser sessions >10 min to non-CDN hosts with regular 60 s frames; broad and noisy (Slack, Teams), so use only for correlation [9ad4b08f72627f28].

## Pitfalls
- Network logs alone won't show the implant; the evidence lives in browser storage and the portal HTML [9ad4b08f72627f28].
- Injected first-party scripts pass a CSP that allows self; CSP isn't a control here once the server is compromised [9ad4b08f72627f28].
- How the portals were compromised and how extensions were silently installed are unknown (one source) [9ad4b08f72627f28].
- Clipboard hijacking and credential harvesting inside the browser are invisible to most EDR [9ad4b08f72627f28].

## Sources
- 9ad4b08f72627f28-hunter: https://unit42.paloaltonetworks.com/falcon-c2-browser-compromise/
