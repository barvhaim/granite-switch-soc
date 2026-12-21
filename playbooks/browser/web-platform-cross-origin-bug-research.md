---
agent: browser
version: 1
updated: '2026-12-15'
last_confirmed: '2026-12-15'
sources: 6
claims: 30
single_source_claims: 26
uncited_claims: 2
confidence: medium
from_proposal: 20261206-090348.json
---

# Web-platform cross-origin bugs: postMessage, authenticated embeds, framing, service workers, deeplinks, Electron

## When this applies
- The case is a vulnerability write-up or bug hunt, not a malware sample. You need to know how an attacker page reads or acts on a victim's logged-in session, so you can assess session or account theft against financial web apps.
- **Recognise this mode early.** If the starting point is a site, an embed or an API rather than a malware sample, skip the CWS/IOC/malware steps. Start by testing in the browser (DevTools, a proof-of-concept HTML page) [990b8592406c529c, 6f95567dc90d9571, 615a850ce1a36438].

## Investigation paths by situation
### 1. Apps built from many iframes (postMessage sinks)
1. Install a postMessage logger extension. DevTools does not show messages between frames. Filter the log for `frame`, `src`, `url`, `redirect` [990b8592406c529c].
2. In the Network tab, filter by type `doc` and match message URLs to iframe loads. Click the Initiator, pretty-print, set a breakpoint, reload and walk the call stack back from `appendChild` to the message listener [990b8592406c529c].
3. From the console, send a crafted message (`javascript:alert(1)` as the URL). A CSP block in Chrome only means the payload reached the sink. Retest in browsers that enforce CSP differently (legacy IE11/Edge worked) [990b8592406c529c].
4. Check the origin checks and any channel token. Math.random channel names can sometimes be stolen by placing an attacker iframe in the frame hierarchy with targetOrigin `*` [990b8592406c529c].
5. Delivery: the attacker page gets a window reference with `window.open`/`opener`, then sends the message [990b8592406c529c].

### 2. Embedded widgets that run in the victim's logged-in session
1. List the privileged or special IDs the platform has. YouTube examples: HL (history), WL (watch later), and playlists derived from the channel ID (`UC…` → `UU…` uploads, `LL…` liked). Test by hand whether different users see different content for the same ID [6f95567dc90d9571].
2. Build a standalone proof-of-concept HTML page that embeds the widget with the special ID and calls its documented API (`getPlaylist()`, `getVideoData()`). The embed runs in the victim's logged-in session, so the API returns private data to the page [6f95567dc90d9571].
3. Once one method leaks, try every sibling method in the same proof of concept, including undocumented or deprecated postMessage commands [6f95567dc90d9571].
- Fraud relevance: payment, banking or social widgets that run in the user's session and expose a JS API deserve the same test (inference).

### 3. Framing (clickjacking) on pages that carry a session
1. Check the response headers for `X-Frame-Options` / CSP `frame-ancestors`, then actually try to frame the page [615a850ce1a36438].
2. If it can be framed, look up published SOP bypasses for older or mobile browsers. Android Browser <4.4 (Rafay Baloch) turned framing into cookie theft with no clicks needed. Record the exact version limits, because they set severity [615a850ce1a36438].
3. Expect the attack page to redirect to the real site afterwards to hide what happened [615a850ce1a36438].

### 4. Cloud IDE / dev environments: debug proxy → service worker → session
1. Trace remote-debug features to the open-source project underneath (Chii) and read its commit history for proxy issues [d924092b492b6a51].
2. An open `/proxy?url=` endpoint on the workstation origin can serve attacker JS (a reflector that sets content-type). Use it to register a same-origin service worker [d924092b492b6a51].
3. Make the user re-authenticate and catch the login redirect URL in the service worker. The URL itself acted as the session credential even though the cookie was httponly [d924092b492b6a51].
4. Test whether a cookie scoped to one port's subdomain is accepted on other ports of the same workstation. It was, which gave full IDE access [d924092b492b6a51].

### 5. Android: deeplink + Web API chaining
- A `market://launch?id=` BROWSABLE intent opened the Assistant with the microphone already on, skipping the earlier fix that required a manual press. Web Speech `SpeechSynthesisUtterance` then spoke commands into it after one click [264db5986230fe29].
- When a fix is referenced, enumerate every launch method (market://, intent://, android-app://, activity aliases), because each may follow a different code path [264db5986230fe29].

### 6. Electron apps: embed → renderer exploit → main-process RCE
- In the Asana chain, an allowlisted Wistia embed with an attacker plugin parameter led to window retargeting. A V8 bug (CVE-2026-15776) then reached IPC via `linkedBinding`. Prototype pollution of `__proto__` with COR_* profiler variables leaked into `child_process` env when the Squirrel updater ran. The CLR profiler DLL was staged in an IndexedDB Blob [e6482c4ded6f5de9].
- Start from embed/preview allowlists and their scriptable parameters. Map IPC handlers that `Object.assign` into objects that later reach `spawn` [e6482c4ded6f5de9].

## Detection ideas
- Service worker registration on dev-environment origins whose script comes through `/proxy?url=`; cookies for cloud IDE sessions edited to another port's subdomain [d924092b492b6a51].
- Pages that open `market://` Assistant intents close in time to `speechSynthesis.speak` [264db5986230fe29].
- A page with several logged-in embeds loading special IDs, followed by `getPlaylist`/`getVideoData` postMessage commands [6f95567dc90d9571].
- `child_process` spawns with COR_ENABLE_PROFILING/COR_PROFILER_PATH pointing into IndexedDB or temp paths; PE headers written to IndexedDB in Electron [e6482c4ded6f5de9].
- Code review: `message` listeners without an origin check that feed `message.data` into iframe src, innerHTML or script [990b8592406c529c].

## Pitfalls
- A CSP block in a modern browser does not mean the bug is fixed; the sink may still be reachable [990b8592406c529c].
- Mobile and legacy browser bugs live longer than desktop ones because of fragmentation; always record version limits [615a850ce1a36438].
- These write-ups are researcher findings that have been fixed, with no in-the-wild abuse reported. Treat them as technique sources, not threat intel [615a850ce1a36438, 6f95567dc90d9571, 990b8592406c529c].

## Sources
- 990b8592406c529c: https://opnsec.com/2020/05/dom-xss-in-gmail-with-a-little-help-from-chrome/
- 6f95567dc90d9571: https://bugs.xdavidhu.me/google/2021/01/18/the-embedded-youtube-player-told-me-what-you-were-watching-and-more/
- 615a850ce1a36438: https://jasminderpalsingh.info/exploiting-google-clickjacking-vulnerability-to-steal-user-cookies/
- d924092b492b6a51: https://ndevtk.github.io/writeups/2024/08/01/projectidx/
- 264db5986230fe29: https://ndevtk.github.io/writeups/2025/08/30/assistant/
- e6482c4ded6f5de9: https://bugcrowd.com/crowdstream#disclosures-2026-11-07-f870f9f3
