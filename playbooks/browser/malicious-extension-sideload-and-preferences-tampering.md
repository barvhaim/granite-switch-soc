---
agent: browser
version: 1
updated: '2026-12-15'
last_confirmed: '2026-12-15'
sources: 4
claims: 25
single_source_claims: 18
uncited_claims: 0
confidence: medium
from_proposal: 20261206-091001.json
---

# Malicious extensions installed outside the Web Store (sideload, Preferences/Secure Preferences tampering, signed installers)

## When this applies
- An endpoint has an extension that did not come from the Chrome Web Store. Typical clues: Developer Mode is on, the extension is unpacked and loaded from an odd folder, or it carries a Google-brand name ("Google Chrome", "Google Sheets", "Google Gemini") that does not match the real Google extension ID. [b7f0e2a6724fed8a, 57d73d788295d6a0, 4f5ca8613b6408a0]
- An infostealer or loader claims a capability (e.g. email theft) that the binary itself lacks. Suspect an add-on extension carried inside it. [57d73d788295d6a0]
- A post-exploitation stage or installer (an EXE, or a signed MSI) drops browser components. [4f5ca8613b6408a0, 6830fb0eeb81e1df]
- A vishing or helpdesk-impersonation case where the victim was talked into enabling Developer Mode and loading an extension. [b7f0e2a6724fed8a]

## Installation methods seen (know which one you're looking at)
| Method | Artifacts | Seen in |
|---|---|---|
| **Secure Preferences HMAC forgery**: the installer writes the extension entry, then recomputes `protection.macs` and `super_mac` from the browser seed and the Windows SID, so the browser shows no warning | Extension folder staged under `C:\Users\Public\`, rewritten Secure Preferences. Worked across Chrome, Edge, Brave and Vivaldi | TA412 GemStone after the BlueMoon exploit [4f5ca8613b6408a0] |
| **Profile Preferences edit + Developer Mode enabled**: registers an unpacked extension | A non-browser process writing to `User Data\*\Preferences` (`extensions.settings`), Developer Mode turned on | Remus, which adapted after Chrome 137 removed command-line loading [57d73d788295d6a0] |
| **Social-engineered manual sideload**: a victim on a call is told to enable Developer Mode and load a CRX or folder downloaded from an actor domain | `.crx` or folder in Downloads/Temp, Developer Mode on, extension named like a Google product | Com cluster CL-CRI-1192/UNC6671 [b7f0e2a6724fed8a] |
| **Signed MSI dropper**: a fake-document lure leads to a signed MSI that drops hidden browser components | Code-signing certificate subject, extension files inside the MSI | Brazil-targeted campaign (one low-confidence source) [6830fb0eeb81e1df] |

CONFLICT: Remus's adaptation implies command-line `--load-extension` no longer works on Chrome 137+ [57d73d788295d6a0]. A specialist note on another card still suggests hunting browsers started with `--load-extension` or `--disable-extensions-except` by a non-explorer parent [6830fb0eeb81e1df]. Keep that hunt for older or non-Chrome Chromium builds, and do not rely on it for current Chrome.

## Triage signals
- **The `debugger` permission / `chrome.debugger` use.** It gives full DevTools-Protocol remote control: screenshots, dispatched input, clipboard and navigation. Treat it as a RAT until proven otherwise. [b7f0e2a6724fed8a]
- Collection set seen in the Com extension: keyloggers in all tabs, theft of local/session storage and IndexedDB, Microsoft/Google auth cookies, QR-code scanning of pages to capture login and MFA, and webcam streaming. [b7f0e2a6724fed8a]
- GemStone set: permissions `cookies, storage, tabs, scripting, activeTab, downloads, webNavigation, alarms`. `chrome.alarms` polls C2 (every 30s or 60min, cadence set by a flag endpoint). Keylogger in all frames on keydown/input/change/paste in capture mode, last 500 records kept. Screenshots fire on keywords. Commands include CAPTURE_COOKIES, INJECT and HTTP_REQUEST. [4f5ca8613b6408a0]
- Gmail-targeting extension with `<all_urls>` that polls unread mail every minute across up to 10 account slots, sends full raw messages plus a campaign ID, and queues and retries failed uploads. [57d73d788295d6a0]
- REST-style C2 under `/api/extension/{id}/` (register, commands, heartbeat, ingest, screenshots) on Cloudflare Workers. [4f5ca8613b6408a0]

## Investigation path (ordered)
1. **Find the installer first, not just the extension.** Look for the process that wrote the Preferences or Secure Preferences file or the extension folder, and check its parent chain. For BlueMoon the chain was chrome.exe → cmd.exe → curl.exe → installer. [4f5ca8613b6408a0]
2. **If the parent binary "can't" do what's alleged, carve its resources.** Remus kept the extension as an **unencrypted ZIP in the DLL's `.rdata`**, and that DLL existed only to install it. Search PE sections for `PK\x03\x04` plus `manifest.json`. [57d73d788295d6a0]
3. **Work out the install method** using the table above. For Secure Preferences, compare `protection.macs` against a recomputation. A valid MAC on an extension that came from no store means the attacker knew the seed and SID (forgery), and is not evidence of a benign install. The vuln specialist linked this technique to public Rubrik/Synacktiv research. [4f5ca8613b6408a0]
4. **Manifest and code.** Check name and description spoofing (Remus copied the Google Docs Offline description), permissions, especially `debugger`, `<all_urls>` and `alarms`, and the hard-coded C2 and API keys. [57d73d788295d6a0, b7f0e2a6724fed8a, 4f5ca8613b6408a0]
5. **Pivot on the hard-coded API key together with the C2 host or IP.** Unit 42 found a second build (next version number) with the same key talking to the same C2. Using both pivots together surfaced it. [b7f0e2a6724fed8a]
6. **Pivot on the distribution domain.** WHOIS for the sideload domain matched infrastructure Google and ReliaQuest had already published for the cluster. Look for Cloudflare Pages staging (`connect-pages-{company}.pages.dev`-style) that redirects to the sideload host. [b7f0e2a6724fed8a]
7. **For Com/vishing cases, widen to the AiTM kit and the cloud.** Look for registrars NiceNIC/Cnobin (also Tucows), Cloudflare nameservers, apex domains on SSO/MFA/passkey themes with short-lived per-organization subdomains, and a renamed kit backend (`api_<random>.php`, a Doko's Panel fingerprint; the exact name is in the IOC store) that linked domains across clusters. In Entra, look for MFA device registration minutes after sign-in, one device name reused across victims, and python-httpx, python-requests or kiota-dotnet user agents doing bulk Graph/EXO/SPO pulls. [b7f0e2a6724fed8a]
8. **For signed installers, pivot on the signer certificate** (subject and serial) to find sibling payloads before revocation, then unpack the MSI and look for extension folders, policy JSON or Preferences edits. [6830fb0eeb81e1df]

## Detection ideas
- File or registry: any process other than the browser writing `\User Data\*\Preferences` or `Secure Preferences`, especially `extensions.settings` or `protection.macs`. Developer Mode switched on without user action. [57d73d788295d6a0, 4f5ca8613b6408a0]
- File: extension manifests written under `C:\Users\Public\`, and `.crx` files in Downloads/Temp written by the browser after a helpdesk call (low fidelity on its own). [4f5ca8613b6408a0, b7f0e2a6724fed8a]
- YARA (extension JS): `chrome.debugger` together with keydown listeners, `navigator.clipboard` and `getUserMedia`. YARA (PE): MZ file containing an embedded ZIP with `manifest.json` plus a Google-brand name string. [b7f0e2a6724fed8a, 57d73d788295d6a0]
- Inventory: extensions whose name is a Google product but whose ID is not Google's. Unpacked extensions on non-developer hosts. [57d73d788295d6a0, b7f0e2a6724fed8a]
- Proxy: browser traffic to `*/api/extension/*/commands|ingest|heartbeat` on workers.dev-style hosts. [4f5ca8613b6408a0]

## Pitfalls
- Changing the password does not evict an extension. The Gmail stealer keeps riding the re-authenticated session, so remediation means removing the extension and resetting sessions. [57d73d788295d6a0]
- Don't stop at the browser. Com intrusions continue into M365 MFA enrollment, OAuth app grants and SaaS-to-SaaS exfiltration. [b7f0e2a6724fed8a]
- The Brazil MSI report is a brief social post with no extension IDs, so it is a lead only. [6830fb0eeb81e1df]

## Sources
- 4f5ca8613b6408a0: https://www.proofpoint.com/us/blog/threat-insight/once-bluemoon-multiple-state-aligned-threat-actors-rapidly-adopt-novel-exploit
- 57d73d788295d6a0: https://www.bleepingcomputer.com/news/security/remus-malware-steals-gmail-messages-via-fake-google-sheets-extension/
- b7f0e2a6724fed8a: https://unit42.paloaltonetworks.com/com-affiliate-vishing-attacks/
- 6830fb0eeb81e1df: https://bsky.app/profile/squiblydoo.bsky.social/rss#ed4ab3ab0c37
