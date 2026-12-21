---
agent: vuln
version: 1
updated: '2026-12-15'
last_confirmed: '2026-12-15'
sources: 1
claims: 33
single_source_claims: 24
uncited_claims: 9
confidence: low
from_proposal: 20261111-081049.json
---

# YouTube Lounge API CSRF and Private Video Enumeration

## When it applies
- Auditing device pairing and remote control APIs (smart TV apps, casting protocols, remote control features)
- Investigating CSRF vulnerabilities where attacker-controlled devices receive victim's authenticated data
- Reviewing APIs that expose different data based on authentication context (owner vs non-owner views)
- Hunting for token harvesting opportunities via forced playback or state synchronization

## Root cause in one sentence
YouTube's Lounge API /bind endpoint lacked CSRF protection and accepted only a predictable lounge_token (from attacker-controlled TV), allowing attackers to force victims to play playlists (including the special Uploads playlist that reveals all private/unlisted video IDs to the owner) and harvest content tokens (ctt) from the resulting /bind events that grant access to watch private videos. [c0ddc935d6760561-vuln]

## How it was found
Researcher reverse-engineered YouTube for Android TV APK, discovered it was just a WebView loading youtube.com/tv with Cobalt browser, then spoofed User-Agent to access the TV interface in desktop browser. Observing the pairing flow in HTTP proxy revealed the lounge_token mechanism. Testing /bind endpoint requests showed no CSRF token was required. Discovering that the Uploads playlist (channelID with 'C' changed to 'U') returns private videos when accessed by owner led to chaining CSRF with playlist enumeration and token harvesting. [c0ddc935d6760561-vuln]

## Trust boundaries
- **Device pairing → data bridge**: Victim's authenticated actions (playing videos) should not send private data to attacker-controlled devices. The lounge_token here was attacker-controlled but accepted victim-authenticated requests. [c0ddc935d6760561-vuln]
- **Owner context → privileged playlist view**: APIs that return different data based on authentication context (Uploads playlist showing private videos to owner) must prevent CSRF from forcing authenticated requests that leak the privileged view to attacker infrastructure. [c0ddc935d6760561-vuln]
- **Single-item vs collection parameters**: Testing individual video playback (videoId) may miss enumeration primitives available through collection parameters (listID). Collections can reveal sets of private resources. [c0ddc935d6760561-vuln]

## Investigation path
1. **Identify device pairing or remote control features**: Look for TV apps, casting protocols, remote control APIs, or any feature where one device controls playback/state on another device. [c0ddc935d6760561-vuln]
2. **Reverse engineer mobile/TV apps to find API endpoints**: Decompile APKs or inspect network traffic to discover base URLs and authentication flows. Mobile/TV apps increasingly use WebView + HTTP APIs, exposing full attack surface in browser debugging tools. [c0ddc935d6760561-vuln]
3. **Test device pairing flow with HTTP proxy**: Pair a test device while intercepting all requests (Burp Suite, mitmproxy). Document the token exchange: screen_id → lounge_token → pairing PIN → linked session. Identify which tokens are attacker-controllable vs victim-authenticated. [c0ddc935d6760561-vuln]
4. **Check CSRF protection on control endpoints**: For endpoints that accept commands from paired devices (/bind, /play, /pause, /queue), systematically remove parameters to find the minimal required set. If only predictable/attacker-controlled values remain (lounge_token), CSRF is likely. [c0ddc935d6760561-vuln]
5. **Test single-item and collection parameters**: If videoId plays one video, test listID for playlists. Check if special collections exist (Uploads, Watch History, Liked Videos) that return private data when accessed by owner. [c0ddc935d6760561-vuln]
6. **Identify token-based access controls**: When playing private content, check if access tokens (ctt, vtt, access_token) appear in responses. Test if forcing playback via CSRF leaks these tokens to attacker-controlled endpoints. [c0ddc935d6760561-vuln]
7. **Build full exploit chain**: Create HTML form that POSTs to vulnerable endpoint, triggering playlist playback on attacker's paired device. Set up backend polling the device's event stream (/bind) to capture tokens. Use tokens to access private content. [c0ddc935d6760561-vuln]

## Variant hypotheses
- Other video platforms with casting/remote control (Netflix, Twitch, Vimeo, Plex) may have similar CSRF issues in device pairing APIs. [c0ddc935d6760561-vuln]
- When Lounge API has CSRF on /bind, check other endpoints in the same API: /play, /pause, /queue, /seek, /setVolume. Each may accept lounge_token without additional CSRF protection. [c0ddc935d6760561-vuln]
- Special owner-only collections exist on many platforms: Watch History, Private Playlists, Saved Items, Drafts. Test if CSRF can enumerate these when victim is authenticated. [c0ddc935d6760561-vuln]
- HTTP long-polling endpoints (like /bind) are functionally equivalent to WebSocket for real-time updates—treat them as persistent channels and check if attacker-controlled endpoints can receive victim's events. [c0ddc935d6760561-vuln]

## Exploitability
Attacker registers their own TV device with the platform, obtaining a lounge_token. Victim visits attacker's page containing hidden form that POSTs to /bind with attacker's lounge_token and victim's Uploads playlist ID (derived from victim's channel ID by changing 'C' to 'U'). Victim's browser sends authenticated request, causing their Uploads playlist (including all private videos) to play on attacker's TV. For each private video, the /bind event stream to attacker's TV includes a ctt token. Attacker uses ctt tokens with /get_video_info to fetch and watch all victim's private videos. [c0ddc935d6760561-vuln]

No direct user interaction needed beyond visiting attacker's page (auto-submit form). Social engineering: convincing victim to click link to attacker-controlled page.

## Detection ideas
- Monitor /bind endpoint POSTs where lounge_token belongs to recently-paired device but request comes from different IP/user-agent than the pairing session
- Alert on Uploads playlist access (listID with 'U' prefix matching user's channel) triggered via CSRF-like patterns (POST from external origin)
- Track lounge_token usage: flag tokens that receive playlist events for channels they've never explicitly paired with
- Detect rapid sequential private video plays on a single device (enumeration pattern)
- Monitor /get_video_info requests with ctt tokens for private videos that weren't played through normal UI flows

## Pitfalls
- Minimal CSRF testing (just checking for CSRF token presence) misses the exploitation chain. Always identify what privileged actions the endpoint enables and what data it returns to attacker infrastructure. [c0ddc935d6760561-vuln]
- Testing only explicit API parameters misses derived identifiers. The Uploads playlist trick (channelID 'C'→'U' transformation) wasn't documented but was exploitable. Fuzz identifier transformations. [c0ddc935d6760561-vuln]
- User-Agent spoofing unlocks entire attack surfaces. When mobile/TV apps use WebView, changing User-Agent in desktop browser can expose the full interface with debugging tools. [c0ddc935d6760561-vuln]

## Takeaways
- When analyzing cross-origin request capabilities, systematically remove parameters to find the minimal required set—what's left reveals the security boundary. If only predictable/attacker-controlled values remain, CSRF is likely. [c0ddc935d6760561-vuln]
- Trust boundaries in device pairing flows often assume the device is benign. Check if an attacker can register their own device and use victim actions to bridge data to it. The lounge_token here was attacker-controlled but accepted victim-authenticated actions. [c0ddc935d6760561-vuln]
- When API endpoints return different data based on authentication context (Uploads playlist showing private videos to owner), check if CSRF can force authenticated requests that leak the privileged view to attacker infrastructure. [c0ddc935d6760561-vuln]
- Mobile/TV apps increasingly use WebView + HTTP APIs instead of native code. APK decompilation to find base URLs and User-Agent tricks can expose entire attack surface in a browser with full debugging tools. [c0ddc935d6760561-vuln]
- Chain enumeration primitives with access primitives: here, playlist enumeration gave video IDs, then force-play gave ctt tokens. Each step alone is lower severity; together they're critical. [c0ddc935d6760561-vuln]
- HTTP long-polling (/bind endpoint) is functionally equivalent to WebSocket for real-time updates—treat it as a persistent channel and check if attacker-controlled endpoints can receive victim's events via CSRF. [c0ddc935d6760561-vuln]
- Check both single-item and collection parameters on the same endpoint (videoId vs listID)—collections can reveal enumeration primitives that single-item tests miss. [c0ddc935d6760561-vuln]

## Sources
- c0ddc935d6760561-vuln: https://bugs.xdavidhu.me/google/2021/04/05/i-built-a-tv-that-plays-all-of-your-private-youtube-videos/ (YouTube Lounge API CSRF on /bind endpoint, Uploads playlist enumeration, ctt token harvesting for private video access)