---
agent: browser
version: 1
updated: '2026-12-15'
last_confirmed: '2026-12-15'
sources: 6
claims: 46
single_source_claims: 36
uncited_claims: 3
confidence: medium
from_proposal: 20261206-035820.json
---

# postMessage, iframe and web-IDE cross-origin attack chains

Confidence: MEDIUM on method, because several independent write-ups converge on it. Most individual bypass primitives come from one source each.

## When this applies
- A page, extension or embedded widget passes data between frames or windows with `postMessage` (payment iframes, bank widgets, vendor tags, SSO helpers, web IDEs). You suspect data leakage or XSS through that channel. [21df7d86e53ca5f2]
- A vendor script with a message handler loads on many sites. One vulnerable Adobe `target.js` handler sat on several high-profile sites, banks among them. **Fraud angle:** one vendor asset can expose many banks at once. [21df7d86e53ca5f2]
- A browser-based IDE or cloud shell is in scope (Theia, Code OSS/VS Code web, Cloud Shell, IDX, GitLab Web IDE). These are iframe-heavy and bridge into terminals and cloud APIs. [7098dc3dbb02f957, 413585c028551e2b, 218fb00e008c5db9]
- A trusted extension page that renders user content can be framed by third parties. [4948695c2b06f799]

## Triage signals
- `addEventListener('message', ...)` handlers that never read `event.origin`, or that check it with regex/indexOf/endsWith instead of an exact match on a `URL()`-parsed origin. [21df7d86e53ca5f2, 4e141b5c015c0282]
- The expected origin comes from a URL parameter. Code OSS `webWorkerExtensionHostIframe.html` reads `parentOrigin` from the query string and then checks `event.origin !== parentOrigin`. [413585c028551e2b]
- A sender posts sensitive data with a `'*'` targetOrigin. [21df7d86e53ca5f2, 4948695c2b06f799]
- Iframe sandbox includes `allow-same-origin` on webviews that render untrusted HTML (Theia). [7098dc3dbb02f957]
- URL parameters that open a webview or panel automatically (Cloud Shell `opencloudcodewelcome=true`). [7098dc3dbb02f957]
- Auth tokens passed as GET parameters, which can be abused for login CSRF or leak through error reporting (`_workstationAccessToken`, OAuth tokens in Cloud Shell startup URLs). [413585c028551e2b, 218fb00e008c5db9]

## Investigation path (ordered)
1. **Enumerate handlers at runtime, not only statically.** Inject a document-start userscript (PMHook-style, via TamperMonkey) that wraps `EventTarget.prototype.addEventListener`. Log each `message` handler's source, every message received and every outgoing `postMessage(payload, target)`, and persist them to localStorage. Then walk the auth flows and feature interactions, because some handlers only appear on specific actions or in dynamically loaded scripts. [21df7d86e53ca5f2]
2. **Run two checks in parallel on each handler.** (a) Is the origin validated, and how? (b) Does `event.data` reach a sink? Exploitation needs both, so don't spend time on handlers that fail one. Sinks include innerHTML, document.write, eval/Function, setTimeout(string), location assignment, window.open, src attributes, and RPC/fetch-then-execute paths. Follow globals and helper calls: in YouTube the payload went into a global and later into `window.open('javascript:...')`. [21df7d86e53ca5f2]
3. **Work through the origin-check bypasses:**
   - unescaped dots (`/mail.google.com/` matches `mailXgoogle.com`), a missing `$` anchor, or unanchored `indexOf` (`trusted.com.evil.com`) [21df7d86e53ca5f2];
   - framework event wrappers that drop `.origin`. SproutCore's SC.Event did this; the check then got `undefined`, which defaulted to the page's own origin. Look for `.originalEvent` handling [21df7d86e53ca5f2];
   - a regex that extracts the authority but doesn't treat `\` as a terminator. Browsers parse `evil.me\x.corp.google.com` as host `evil.me` (Chromium `IsURLSlash`). Find these by looping printable ASCII through `new URL()` and comparing against the app's validator. This bug sat in Google Closure `goog.uri.utils.splitRe_` [4e141b5c015c0282];
   - an origin supplied by a URL parameter (`parentOrigin`) [413585c028551e2b];
   - no origin check at all on IDE webviews (Theia accepted `channel:'content', allowScripts:true` from any origin) [7098dc3dbb02f957].
4. **Check the sender side for interception.** If sensitive data goes out with `'*'`, frame the page and capture it. In nested setups, navigate a child frame to `about:blank` *after* it loads. CSP frame-src is enforced at navigation time, so you can then script that frame and install `onmessage` in it. This leaked Google Drive documents through the Office Editing extension; timing and retries matter. [4948695c2b06f799]
5. **Work out how an attacker reaches the target when framing is blocked:**
   - frame-ancestors does not stop opener-based attacks. Open the victim URL with an auto-open parameter and post to `w[n][m]` through the window reference [7098dc3dbb02f957];
   - if the frame-ancestors allowlist includes user-content wildcards (`*.cloudworkstations.googleusercontent.com`, `*.googleusercontent.com`), look for XSS there, e.g. Jupyter `.ipynb` HTML cells. Turn self-XSS into victim XSS with login CSRF through a token-in-URL parameter [413585c028551e2b];
   - markdown/webview viewers that allow meta-refresh to attacker frames, and inline-script builders that interpolate parameters (break out with `</script><script>` before the CSP meta tag is parsed) [218fb00e008c5db9].
6. **Map the impact bridges, i.e. what browser-side code can do next:**
   - IDE message types that reach a shell (`RUN_IN_TERMINAL`, executeCommand) or cloud APIs [7098dc3dbb02f957];
   - Code OSS extension-worker RPC: inject a reply that resolves a pending `$asBrowserUri` and returns an attacker URI, which the worker passes to `fetch()` and then `new Function()`. From a worker you can still steal CSRF tokens and mint API tokens [413585c028551e2b];
   - CSRF file upload to `~/.bash_profile` for persistence, or into editor lib directories for XSS. Also upload responses that reflect parameters unescaped as text/html [218fb00e008c5db9];
   - **NEL persistence:** XSS sets a Network-Error-Logging policy with an attacker report-uri, and later failed (503) requests carrying OAuth tokens in the URL get reported to the attacker across sessions [218fb00e008c5db9];
   - `SameSite=None` auth cookies on file-serving paths allow cross-site embedding for leak attacks [7098dc3dbb02f957].
7. **Pivot on shared code.** Grep for the same regex or handler across the vendor's other products and across sites that load the same versioned CDN asset (urlscan, your crawl data). Shared-library bugs multiply impact. [4e141b5c015c0282, 21df7d86e53ca5f2]
8. **Compare forks with upstream.** VS Code moved webviews to MessageChannel. Downstream forks (Theia, others) may not have taken that fix. [7098dc3dbb02f957]

## Recipes for porting PoCs across Code OSS builds
- RPC messages are MessageBuffer-serialised (messageType uint8, req uint32, payload). Build them with the rpcProtocol.ts helpers and hex-encode them for transport. [413585c028551e2b]
- rpcIds (method indices) differ per build: `initializeConfiguration` was 72 in GitLab and 73 in IDX. Hook the decoder and log the live traffic to a local server before adapting. The reply `req` must equal `++_lastMessageId` of the pending call. [413585c028551e2b]
- Minimise payloads by deleting messages backwards from the end; 798 lines came down to 10 messages. To log in minified code without pausing, use a DevTools conditional breakpoint `console.log(x),false`. [413585c028551e2b]

## Detection ideas
- Static and YARA: JS with `addEventListener("message"` plus a sink (`.innerHTML`, `window.location =`, `window.open(`, `document.write(`). Flag `postMessage(..., '*')` near token or session data. Flag origin regexes with unescaped dots or no anchors. (Card-reconstructed, untested.) [21df7d86e53ca5f2]
- Flag targetOrigin or embed URLs that contain `\` before a trusted suffix. [4e141b5c015c0282]
- Proxy: `webWorkerExtensionHostIframe.html?parentOrigin=` with unexpected values. `_workstationAccessToken` from a non-Google referer. [413585c028551e2b]
- Proxy: cross-origin multipart uploads to cloud-shell paths targeting shell profiles. Responses that set a `NEL`/`Report-To` header pointing to an external domain. [218fb00e008c5db9]
- Browser telemetry: third-party pages framing `chrome-extension://` URLs, combined with `about:blank` navigation of nested frames. [4948695c2b06f799]
- Cloud audit (from the cloud specialist's view): Cloud Shell opened with an auto-open parameter from an external referrer, followed by token issuance and unusual API calls. [7098dc3dbb02f957]

## Pitfalls
- Static scanning misses handlers that are loaded dynamically or only during specific flows. Instrument at runtime. [21df7d86e53ca5f2]
- A CSP frame-ancestors header is not proof of safety. Opener references and allowlisted user-content domains bypass it. [7098dc3dbb02f957, 413585c028551e2b]
- A PoC that works against one Code OSS deployment can fail silently against another because rpcIds differ. [413585c028551e2b]
- Clearing NEL policies may need a profile reset; this is still open. [218fb00e008c5db9]

## Open questions
- Do modern frameworks (React/Angular/Vue wrappers) strip `.origin` the way SproutCore did? [21df7d86e53ca5f2]
- How widespread are these patterns in other cloud IDEs (Cloud9, Gitpod, Azure Cloud Shell)? [7098dc3dbb02f957, 218fb00e008c5db9]

## Sources
- 21df7d86e53ca5f2-browser: https://web.archive.org/web/20211016075506/https://insight.claranet.co.uk/technical-blogs/hunting-postmessage-vulnerabilities
- 4e141b5c015c0282-browser: https://bugs.xdavidhu.me/google/2020/03/08/the-unexpected-google-wide-domain-check-bypass/
- 7098dc3dbb02f957-browser: https://ndevtk.github.io/writeups/2021/12/30/cloud-shell-xss/
- 413585c028551e2b-browser: https://sudistark.github.io/2025/07/02/idx.html
- 218fb00e008c5db9-browser: https://obmiblog.blogspot.com/2022/12/gcp-2022-few-bugs-in-google-cloud-shell.html
- 4948695c2b06f799-browser: https://ndevtk.github.io/writeups/2024/09/19/drive/
