---
agent: browser
version: 1
updated: '2026-12-15'
last_confirmed: '2026-12-15'
sources: 6
claims: 29
single_source_claims: 13
uncited_claims: 11
confidence: medium
from_proposal: 20261206-090648.json
---

# Cross-origin frame, postMessage and cookie attacks (assessment method)

These are research write-ups (Google bug-bounty reports), not in-the-wild campaigns. Use them as a checklist when you assess whether a bank or SaaS front end leaks data to a hostile framing page or a sibling subdomain.

## When this applies
- A sensitive flow (feedback or screenshot, file picker, sandboxed output, settings) crosses origins through iframes and postMessage [3e8d12d68934fe62, 7a4cf327335ebdc3, 555e530fa76254e2].
- The service isolates users on random subdomains of a shared parent domain (e.g. `*.googleusercontent.com`) [7a4cf327335ebdc3, 3f8b44e686ef10d1].
- User input ends up in `Set-Cookie` headers or in UI components such as toast messages [1bc49139775218a3, 7475e444f1356017].

## Investigation path (ordered)
1. **Check framing headers on every endpoint, not just the main page.**
   - Look for `X-Frame-Options` and CSP `frame-ancestors`.
   - Products that allow embedding (Docs) leave main views frameable by design, so open child dialogs (pickers, feedback, OAuth or payment flows) from the embedded view and check their headers separately [555e530fa76254e2, 3e8d12d68934fe62].
   - Treat `ALLOW-FROM` as no protection, because modern browsers ignore it [555e530fa76254e2].
   - Framed products may disable most UI, but some features (feedback) still work [3e8d12d68934fe62].
2. **Map the full postMessage chain** in DevTools: every hop's sender, receiver and target origin. The Docs feedback flow went docs → www.google.com iframe → sandbox iframe → back to www.google.com for submission [3e8d12d68934fe62].
3. **Test each hop's target origin.** A hop that sends to a fixed origin can't be hijacked. A hop that sends with `'*'` can be: a cross-origin parent can rewrite a nested frame's `location` (e.g. `frames[0][0][2].location`) to an attacker origin. Poll on a timer (100ms interval after a ~6s load delay) to catch short-lived frames. The weakest hop decides the outcome; here it was the final submission hop, not the sandbox [3e8d12d68934fe62].
4. **Don't get stuck on one vector.** Five days of hunting XSS in the sandbox domain went nowhere, and the bug was at the frame boundary [3e8d12d68934fe62].
5. **Random-subdomain sandboxes:**
   - Check whether the ID leaks through plaintext DNS. A peer specialist adds CDN logs, history sync, telemetry and third-party requests as other leak channels.
   - Check whether the sandbox frame can be embedded (no `frame-ancestors`).
   - Fuzz postMessage handlers for code-evaluation parameters (Colab accepted `sandboxed_iframe_evaluation`).
   - Walk `parent.opener[N]` by index to reach the real app origin's objects and DOM.

   DoH/DoT blunts the DNS leak [7a4cf327335ebdc3].
6. **Cookie tossing on shared parent domains.**
   - Set security cookies (e.g. `_xsrf`) from a sibling subdomain with the parent domain as the cookie Domain.
   - If the CSRF check needs a custom header that CORS preflight blocks, look for framework fallbacks. Tornado's `xsrf_form_html()` path accepts `_xsrf` as a POST or query parameter, which turns a tossed cookie into a full CSRF bypass.
   - Extension or plugin install endpoints are the top targets: here a malicious JupyterLab extension opened a terminal WebSocket, giving remote code execution, and the notebook VM's default Editor role turned that into cloud access.

   [3f8b44e686ef10d1]
7. **Header injection into Set-Cookie.** Fuzz preference and settings parameters for `;` and `,`. Folding (RFC 2109, supported by Safari and some others, not Chrome) let one request create arbitrary cookies with chosen path, domain and Max-Age across the whole parent domain. A missing anti-forgery token made it zero-click through an auto-submitting form. Next, profile which high-value cookies can be overwritten [1bc49139775218a3].
8. **Reflected XSS checks.** Include URL path segments (e.g. `/for/`) and toast or notification components. Test in browsers without CSP support, because CSP only protected modern browsers. To show impact, chain DOM edits with synthetic events (`dispatchEvent`) to get past client-side validation [7475e444f1356017].

## Detection ideas (reconstructed)
- Pages that embed your app and repeatedly reach into nested frames or rewrite frame locations on fast timers [3e8d12d68934fe62].
- Embedding of sandbox frames from foreign origins, and postMessage payloads carrying evaluation parameters [7a4cf327335ebdc3].
- Security cookies set with the parent domain as Domain when they should be host-only; extension installs whose Origin or Referer doesn't match the instance [3f8b44e686ef10d1].
- Proxy: `;` or `,` in parameters that are reflected into Set-Cookie [1bc49139775218a3].

## Pitfalls
- One card says parent-domain cookies "take precedence" over subdomain cookies. In practice browsers send both, ordered by path length and then creation time, and which one wins depends on how the server parses them. Verify per target before relying on it [3f8b44e686ef10d1].
- Folding and no-CSP issues depend on the browser. Always test across browsers [1bc49139775218a3, 7475e444f1356017].
- New exploit techniques often appear first in researcher videos and social posts (the frame-location trick came from an Intigriti/filedescriptor video) [3e8d12d68934fe62].

## Sources
- 3e8d12d68934fe62-browser: https://blog.geekycat.in/google-vrp-hijacking-your-screenshots/
- 7a4cf327335ebdc3-browser: https://ndevtk.github.io/writeups/2023/06/23/outputframes/
- 1bc49139775218a3-browser: https://blog.miki.it/2013/9/15/xsrf-cookie-setting-google/
- 3f8b44e686ef10d1-browser: https://blog.s1r1us.ninja/research/cookie-tossing-to-rce-on-google-cloud-jupyter-notebooks
- 555e530fa76254e2-browser: https://santuysec.id/2021/01/27/hijacking-google-drive-files-documents-photo-video-through-google-docs-sharing/
- 7475e444f1356017-browser: https://websecblog.com/vulns/reflected-xss-in-google-code-jam/
