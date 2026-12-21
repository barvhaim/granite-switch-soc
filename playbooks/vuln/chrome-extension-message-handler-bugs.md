---
agent: vuln
version: 1
updated: '2026-11-05'
last_confirmed: '2026-11-05'
sources: 2
claims: 94
single_source_claims: 31
uncited_claims: 63
confidence: low
from_proposal: 20261105-105749.json
---

# Chrome Extension Message Handler and Trust Boundary Vulnerabilities

## When it applies
- Auditing Chrome extensions (especially Google-developed or high-privilege extensions) for privilege escalation and same-origin policy bypasses
- Investigating ChromeOS security boundaries where extensions interact with WebUI pages
- Reviewing extensions with content_scripts, externally_connectable, or web_accessible_resources
- Hunting for XSS on chrome:// origins or extension pages that can reach privileged APIs

## Root cause pattern
Chrome extensions create multiple trust boundaries where messages cross privilege contexts:
1. **Missing origin validation in message handlers**: Extensions register `chrome.runtime.onMessage`, `chrome.runtime.onConnect`, or `window.addEventListener('message')` listeners that perform privileged operations without validating `MessageSender.origin` (for chrome.runtime) or `event.origin` (for postMessage). A compromised renderer or malicious website can send messages to trigger privileged actions. [b052073b6b23a7f8-vuln]
2. **Overly permissive externally_connectable**: manifest.json allows connections from insecure origins (http://*), attacker-controllable domains (storage.googleapis.com), or overly broad wildcards. Combined with missing message validation, this allows remote exploitation. [b052073b6b23a7f8-vuln]
3. **chrome.storage as untrusted channel**: Content scripts share `chrome.storage.local` with the renderer process. Storing sensitive data (tokens, passwords, URLs) in chrome.storage makes it accessible to compromised renderers via `chrome.storage.local.get(null)` from content script context. [b052073b6b23a7f8-vuln]
4. **Protocol handler privilege inheritance**: Special URL schemes (filesystem:, blob:, data:) may inherit origin privileges when loaded on chrome:// or chrome-extension:// origins. The filesystem: protocol on WebUI origins was exploitable because WebUIConfig changes failed to strip privileges. [8152a95697a45ee3-vuln]
5. **Web accessible resources without frame-ancestors CSP**: Extensions expose pages as web_accessible_resources without `frame-ancestors 'self'` or `'none'` CSP, allowing any site to embed them for UI redressing attacks. [b052073b6b23a7f8-vuln]

## Investigation path

### Extension message handler audit
1. **Enumerate message handlers**: Grep for `chrome.runtime.onMessage`, `chrome.runtime.onConnect`, `chrome.runtime.onMessageExternal`, `chrome.runtime.onConnectExternal`, and `window.addEventListener('message')` in extension source code. [b052073b6b23a7f8-vuln]
2. **Check origin validation**: For each handler, verify whether it validates origin before privileged actions:
   - `chrome.runtime` handlers: Check for `if (!sender || !sender.origin || sender.origin !== EXPECTED_ORIGIN) return;`
   - `postMessage` handlers: Check for `if (event.origin !== EXPECTED_ORIGIN) return;`
   - Absence of validation = likely exploitable. [b052073b6b23a7f8-vuln]
3. **Identify privileged operations**: Trace what each handler does after receiving a message. Look for:
   - `chrome.tabs`, `chrome.scripting`, `chrome.downloads` API calls
   - File system operations, native messaging, cookie access
   - DOM manipulation in privileged contexts (extension pages, WebUI)
   - Passing unsanitized message data to `eval`, `innerHTML`, DOM selectors [b052073b6b23a7f8-vuln]
4. **Review externally_connectable**: Check manifest.json for `externally_connectable` entries. Flag:
   - HTTP origins (MITM-able): `http://*`, `http://*.google.com`
   - Attacker-controllable origins: `storage.googleapis.com`, user-controlled subdomains
   - Overly broad wildcards: `*://*/*` or `<all_urls>`
   - Combine with message handler audit to map attack surface. [b052073b6b23a7f8-vuln]
5. **Test from compromised renderer**: Simulate attacker in renderer context (e.g., XSS on a site where extension has content_scripts). Attempt:
   - `chrome.runtime.sendMessage(EXTENSION_ID, {malicious: 'payload'})`
   - If externally_connectable allows, connect from attacker site: `chrome.runtime.connect(EXTENSION_ID)`
   - Read chrome.storage: `chrome.storage.local.get(null, callback)` from content script context
   - Confirm whether privileged operations execute. [b052073b6b23a7f8-vuln]
6. **Check for selector injection**: If handlers build DOM selectors from message data, test for quote breakout:
   - Input: `'"], <malicious-selector>, *[x="'`
   - Screen Reader clickNodeRef was vulnerable to this pattern. [b052073b6b23a7f8-vuln]

### chrome.storage abuse audit
1. **Grep for sensitive data in chrome.storage**: Search for `chrome.storage.local.set`, `chrome.storage.sync.set` and check what is being stored. Flag:
   - Authentication tokens, passwords, API keys
   - User URLs or browsing history
   - Any data that should be kept from compromised renderer [b052073b6b23a7f8-vuln]
2. **Confirm content_scripts exist**: If extension has content_scripts in manifest, chrome.storage is visible to compromised renderers. This makes chrome.storage unsafe for secrets.
3. **Test from compromised renderer**: From content script context, call `chrome.storage.local.get(null)` and verify whether secrets are returned. Tag Assistant Legacy, Web Vitals, Google Optimize, Proton Pass all leaked data this way. [b052073b6b23a7f8-vuln]

### Protocol handler privilege inheritance (ChromeOS/WebUI)
1. **Identify filesystem: or blob: URL generation**: Search WebUI or extension code for `webkitResolveLocalFileSystemURL`, `window.URL.createObjectURL`, or filesystem API usage. Check if these URLs are:
   - Generated on chrome:// or chrome-extension:// origins
   - Constructed from user-controllable paths or filenames
   - Navigable by users or openable via APIs [8152a95697a45ee3-vuln]
2. **Test origin inheritance**: Create a filesystem: or blob: URL pointing to attacker-controlled HTML content. Open it on the privileged origin (chrome://, chrome-extension://) and check:
   - Does JavaScript execute?
   - What origin does `document.domain` report?
   - Can it access privileged APIs (chrome.send, Mojo, chrome.fileManagerPrivate)? [8152a95697a45ee3-vuln]
3. **Look for /external or /Downloads paths**: ChromeOS File Manager used filesystem:chrome://file-manager/external/Downloads-{userhash}/ paths. Check if similar patterns exist in other WebUI components or component extensions. [8152a95697a45ee3-vuln]
4. **Hunt for window reference chains**: Test if attacker page can obtain window references to privileged pages using:
   - `window.open('javascript:0')` to create uninitialized renderer, then redirect via extension API
   - `view-source:chrome://[page]` pseudo-protocol
   - Embedding via iframe (if frame-ancestors CSP is missing)
   - Check if reference grants same-origin access to privileged APIs. [8152a95697a45ee3-vuln]

### Web accessible resources audit
1. **Enumerate web_accessible_resources**: Search manifest.json for `web_accessible_resources`. List all exposed paths.
2. **Check CSP on exposed pages**: For each exposed page, verify whether CSP includes `frame-ancestors 'self'` or `'none'`. If missing, the page can be embedded by any site. [b052073b6b23a7f8-vuln]
3. **Test UI redressing**: Embed the web accessible resource in an invisible iframe, attempt to trigger user interaction (clicks, paste events) that execute privileged operations. Secure Shell nassh.html was exploitable for ChromeOS crosh RCE via clipboard poisoning. [b052073b6b23a7f8-vuln]

## Variant hypotheses
- **Other Google-developed extensions**: Application Launcher For Drive, Perfecto UI, Screen Reader, Tag Assistant, Secure Shell, Web Vitals, Google Optimize all had these patterns. Check other extensions from the same vendors. [b052073b6b23a7f8-vuln]
- **ChromeOS-specific WebUI pages**: chrome://file-manager, chrome://os-settings, chrome-untrusted://crosh, chrome-untrusted://terminal have broader system access than normal chrome:// pages. Prioritize XSS hunting there. [8152a95697a45ee3-vuln]
- **Component extensions**: Built-in ChromeOS extensions (Image Loader: pmfjbimdmchhbnneeidfognadeopoehp) may have similar filesystem: URL exposure. List all component extensions, check for /external paths. [8152a95697a45ee3-vuln]
- **Other Chromium-based browsers**: Edge, Brave, Vivaldi, Opera may inherit the same extension architecture and vulnerability patterns. Test whether externally_connectable and message handler bugs transfer.
- **After major refactors**: WebUIConfig centralization in Chromium introduced the filesystem: privilege inheritance bug. When security-critical code is refactored, audit edge cases (special protocols, legacy APIs) to ensure they're still handled correctly. [8152a95697a45ee3-vuln]

## Exploitability

### Application Launcher For Drive RCE chain
- externally_connectable allowed http://*.google.com (MITM-able on insecure WiFi)
- Attacker connected from compromised HTTP Google subdomain
- Sent `native_opener/v2` message with base64-encoded VBS file type
- Extension opened VBS file from attacker's shared Drive without Mark of the Web
- Result: RCE as user [b052073b6b23a7f8-vuln]

### ChromeOS File Manager filesystem: XSS to RCE
- Extension with downloads permission downloaded malicious HTML file
- Extracted user hash from chrome.downloads API filename property
- Opened filesystem:chrome://file-manager/external/Downloads-{userhash}/malicious.html
- JavaScript executed on chrome://file-manager origin with CSP bypass
- Used window.open('javascript:0') + chrome.tabs.update to obtain window reference to real file-manager page
- Gained access to chrome.fileManagerPrivate API (85 functions)
- Modified Crostini .bashrc for persistent code execution in Linux terminal [8152a95697a45ee3-vuln]

### Screen Reader SOP bypass
- Compromised renderer sent postMessage to Screen Reader extension (no origin check)
- Injected selector via clickNodeRef cvoxid parameter: `'"], <selector>, *[x="'`
- Extension clicked arbitrary elements in cross-origin iframes
- Achieved automated OAuth permission grant [b052073b6b23a7f8-vuln]

## Detection ideas
- **Alert on externally_connectable with insecure origins**: Flag manifest.json files with `http://` or attacker-controllable domains (storage.googleapis.com, public CDNs) in externally_connectable.
- **Monitor chrome.storage access from content scripts**: Log `chrome.storage.local.get(null)` calls from content script contexts, especially for extensions handling sensitive data.
- **Detect filesystem: or blob: URLs on chrome:// origins**: Alert when chrome:// pages navigate to or load content from filesystem: or blob: URLs, especially if path includes /external or user-controllable components.
- **Flag web_accessible_resources without frame-ancestors CSP**: Check manifest.json for web_accessible_resources, then verify exposed pages have `frame-ancestors 'self'` or `'none'` CSP header.
- **Monitor for uninitialized renderer patterns**: Detect window.open('javascript:0') followed by chrome.tabs.update or other navigation from extension context—this was the CVE-2023-4369 window reference technique.

## Pitfalls
- **MessageSender cannot be spoofed in chrome.runtime.sendMessage UNLESS the renderer previously ran a content script for that extension**. If you see origin validation in message handlers, verify it actually prevents the attack—content script context may bypass it. [b052073b6b23a7f8-vuln]
- **COOP (Cross-Origin-Opener-Policy) may prevent some window reference attacks**. The Screen Reader clickNodeRef bug claimed COOP-protected sites were immune, but this wasn't fully demonstrated. [b052073b6b23a7f8-vuln]
- **Component extensions have hardcoded trust in Chrome**. Perfetto UI was marked `ExtensionIsTrusted`, granting special privileges to record browser traces with network logs and Authorization headers. Check for other hardcoded extension IDs in Chromium source. [b052073b6b23a7f8-vuln]
- **View-source: and other pseudo-protocols may share origin with target while loading in different contexts**. Test whether they bypass restrictions or isolation mechanisms. [8152a95697a45ee3-vuln]
- **The window.open() reference technique for CVE-2023-4369 only worked on ChromeOS 115.0.5790.98 to 115.0.5790.170 (25 days)**. Earlier versions had the filesystem: XSS but not the window reference path. Test exploits on multiple versions to confirm window lifetime. [8152a95697a45ee3-vuln]

## Code review checklist
When auditing Chrome extensions:
1. **List all message handlers**: Grep for onMessage, onConnect, addEventListener('message')
2. **For each handler**: Does it validate sender.origin or event.origin before privileged actions?
3. **Check externally_connectable**: Are any origins HTTP, attacker-controllable, or overly broad?
4. **Audit chrome.storage usage**: Does the extension store secrets in chrome.storage? Does it have content_scripts?
5. **Enumerate web_accessible_resources**: Do exposed pages have frame-ancestors CSP?
6. **Check for selector injection**: Does the extension build DOM selectors from message data without escaping quotes?
7. **Search for filesystem: or blob: URL generation on privileged origins**: Can attacker control content loaded via these protocols?
8. **Review API permissions**: Match dangerous APIs (tabs, scripting, downloads, nativeMessaging, fileSystem) against message handlers and check authorization.

## Sources
- 8152a95697a45ee3-vuln: https://0x44.xyz/blog/cve-2023-4369/ (CVE-2023-4369: ChromeOS File Manager filesystem:chrome:// XSS, window.open reference technique, fileManagerPrivate API access, Crostini persistence)
- b052073b6b23a7f8-vuln: https://ndevtk.github.io/writeups/2023/08/18/extensions/ (Google Chrome extension audit: Application Launcher For Drive RCE, Perfetto UI trace leak, Screen Reader SOP bypass, Tag Assistant script injection, chrome.storage secrets exposure, Secure Shell web accessible resource UI redressing)