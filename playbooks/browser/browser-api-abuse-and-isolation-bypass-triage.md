---
agent: browser
version: 1
updated: '2026-12-15'
last_confirmed: '2026-12-15'
sources: 4
claims: 22
single_source_claims: 18
uncited_claims: 0
confidence: medium
from_proposal: 20261206-035820.json
---

# Browser platform-API abuse and isolation-bypass triage

Confidence: LOW–MEDIUM. Every technique below is a patched, researcher-disclosed CVE, and none is confirmed in the wild by these cards. Use this playbook to (a) triage drive-by or phishing pages that call these APIs and (b) assess a new bug in the same class quickly.

## When this applies
- A phishing kit or drive-by page calls `showSaveFilePicker`/`getFileHandle`, or delivers `.lnk`/script files through a browser save dialog. [ca1264fa62fe1a49, 7a63244851009309]
- Users of an Android app built on a WebView (third-party browsers, crypto-wallet dApp browsers such as Trust Wallet, Cordova/React Native/Flutter/Capacitor/Xamarin apps) might be served hostile iframes. [c56ea9674ebb39df]
- A report claims cross-site leakage of a user's searches or state (XS-Leak), or a bypass of COOP, iframe sandbox or extension Web Accessible Resources (WAR). [0f6f5f93d17ab87b]

## File System Access API
- **Spoofed extension in the save dialog (CVE-2021-21123 family, Chrome 86–88).** The dialog showed the `description` text ('JPEG (.jpg)') without checking it against the real extension. RTL characters, long whitespace runs, trailing periods and very long descriptions all worked. The result was `virus.jpg.lnk` running PowerShell, and the API skipped Chrome's normal `.lnk` download blocking. In Chrome 88 the sibling method `getFileHandle()` was still exploitable one version after the first fix. [ca1264fa62fe1a49]
- **Environment-variable leak (CVE-2022-0337, Chromium 92–96 on Windows).** `%VAR%` in `suggestedName` was expanded and came back through the handle's `.name`, which exposes cloud keys, tokens and exchange secrets (`AWS_SECRET_ACCESS_KEY`, `GITHUB_TOKEN`, `binance_secret`). Focus defaults to the Save button, so 'hold ENTER for 2 seconds' social engineering accepts the dialog. Fixed in Chromium 97. [7a63244851009309]
- **Triage order:** (1) Get the page JS and look for these APIs together with a mismatch between description and extension, Unicode control characters (U+202E/U+200F) or `%...%` tokens. (2) Look for feature or version detection that only serves the exploit to vulnerable builds; that gating is itself a strong signal. (3) On the endpoint, find what chrome.exe actually wrote. [ca1264fa62fe1a49, 7a63244851009309]
- When one method of a new API is fixed, test its siblings, and check whether the new API inherits the protections of the legacy download path. [ca1264fa62fe1a49]
- Test every expansion syntax (`%VAR%`, `${VAR}`, `$VAR`, `$:VAR`), and treat the Chromium bug tracker entry as the authoritative record of the fix. [7a63244851009309]

## Android WebView UXSS (CVE-2020-6506, WebView 76–83)
- With `setSupportMultipleWindows(false)` (the default), a cross-origin iframe calling `window.open('javascript:...')` navigated the *top* document and ran script in the victim's origin. This worked at any nesting depth. Normally it needs one tap or keypress, but a hidden iframe can get the keypress by stealing keyboard focus (crbug 622714) while the user types in the top page. [c56ea9674ebb39df]
- **No interaction needed** with the Cordova-style combination: `file://` top document + `setJavaScriptCanOpenWindowsAutomatically(true)` + `setAllowUniversalAccessFromFileURLs(true)`. [c56ea9674ebb39df]
- **Assessment path:** (1) Read the app's WebSettings: javaScriptEnabled, supportMultipleWindows, any `WebChromeClient.onCreateWindow` override, file-scheme use. (2) Find the framework (Cordova, React Native WebView, Flutter webview_flutter, Capacitor, Xamarin.Forms), because framework defaults reach every downstream app. (3) Check the WebView version on the device, since it updates through Play Store and is the patch gate. (4) Use visible DOM injection as the PoC, because many WebViews suppress `alert()`. [c56ea9674ebb39df]
- Fraud relevance: wallet and dApp in-app browsers render untrusted pages in a context next to signing or privileged bridges. Prioritise them. [c56ea9674ebb39df]

## XS-Leaks and COOP/WAR bypass
- **Connection-pool reuse oracle.** Wait about 30 s so Chromium's idle timeout closes the pool, open the target search URL, then fetch a CDN that sends `timing-allow-origin: *` (lh3.googleusercontent.com). If `connectStart === startTime` in `performance.getEntries()`, the connection was reused, which means the results page loaded an image. No statistical timing is needed. Check xsleaks.dev first to separate known primitives from new ones. [0f6f5f93d17ab87b]
- **COOP bypass through auto-reload.** Serve an invalid response so Chromium auto-reloads, then answer the retry with a 307 to the target. The opener reference survives (redirect-limit exhaustion worked too). The same trick bypassed iframe sandbox allow-downloads and extension WAR restrictions. Whenever you find an isolation bypass, test it against extension boundaries. [0f6f5f93d17ab87b]

## Detection ideas (card-reconstructed, validate first)
- YARA on HTML/JS: `showSaveFilePicker` or `getFileHandle` plus `.lnk` plus an image or document description, RTL bytes, or `powershell`. Also `showSaveFilePicker` + `suggestedName` + `%[A-Z_]+%`. [ca1264fa62fe1a49, 7a63244851009309]
- EDR: chrome.exe creating double-extension `.lnk` files (`*.jpg.lnk`, `*.pdf.lnk`), especially outside Downloads. [ca1264fa62fe1a49]
- Mobile static analysis: javaScriptEnabled with supportMultipleWindows false/unset and no `onCreateWindow` override, loading untrusted content. Flag the Cordova triple as zero-click. [c56ea9674ebb39df]
- Client JS hunting: long `setTimeout` delays (~30 s) + `window.open` to search URLs + `performance.getEntries` polling. On the server side, a malformed response followed by a 3xx on retry within one session. [0f6f5f93d17ab87b]

## Pitfalls
- What the dialog displays is not what gets written to disk. Always check the saved filename on disk. [ca1264fa62fe1a49]
- The env-var leak is Windows-specific. Test platform behaviour separately. [7a63244851009309]
- Patched Chrome does not mean a patched WebView. Users often don't update the WebView component. [c56ea9674ebb39df]
- None of these cards confirms exploitation in the wild. Record any ITW claim as a lead until a primary source backs it. [7a63244851009309, ca1264fa62fe1a49, c56ea9674ebb39df, 0f6f5f93d17ab87b]

## Sources
- 7a63244851009309-browser: https://github.com/Puliczek/CVE-2022-0337-PoC-Google-Chrome-Microsoft-Edge-Opera
- ca1264fa62fe1a49-browser: https://github.com/Puliczek/CVE-2021-21123-PoC-Google-Chrome
- c56ea9674ebb39df-browser: https://alesandroortiz.com/articles/uxss-android-webview-cve-2020-6506/
- 0f6f5f93d17ab87b-browser: https://ndevtk.github.io/writeups/2024/09/25/photos/
