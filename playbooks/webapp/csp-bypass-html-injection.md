---
agent: webapp
version: 1
updated: '2026-12-15'
last_confirmed: '2026-12-15'
sources: 2
claims: 10
single_source_claims: 9
uncited_claims: 0
confidence: medium
from_proposal: 20261129-131327.json
---

# CSP Bypass After HTML Injection

You have HTML injection but CSP blocks inline script. There are two paths. (1) Allow-list gadgets: JSONP endpoints or old libraries on allowed domains. (2) Credential theft with no JavaScript through a self-posting form, because `form-action` does not inherit from `default-src` [6e666e39d0c2d4fc].

## When this applies

- A reflected or stored HTML injection sink on a page with an enforced CSP, especially pages with credential or secret inputs [6e666e39d0c2d4fc]

## Investigation path

1. **Resolve which directive governs scripts.** Follow script-src-elem → script-src → default-src; the first one present wins [6e666e39d0c2d4fc].
2. **Apply caveats.** `strict-dynamic` turns off host allow-lists. Nonces/hashes gate execution. `unsafe-inline` without nonce/hash/strict-dynamic means you need no gadget. With several enforced CSP headers, a gadget must pass all of them. `Content-Security-Policy-Report-Only` blocks nothing (informational only) [6e666e39d0c2d4fc].
3. **Match allowed hosts against gadget lists.** Check the cspbypass.com dataset (350+ gadgets: JSONP callbacks, old AngularJS/jQuery). `*.example.com` covers every subdomain [6e666e39d0c2d4fc]. A related real case: ChatGPT's CSP allowed YouTube, which hosted the final payload [09f142bd2640f272].
4. **Check form-action separately.** If it is missing or `'self'`, even `default-src 'none'` allows the form attack [6e666e39d0c2d4fc].
5. **Two-stage form payload.** Stage 1 injects a `<form>` with no action (GET to the same page) containing a `<textarea>` named after the vulnerable parameter, which holds stage 2. Stage 2 reflects `<meta name=referrer content=unsafe-url>` and `<meta http-equiv=refresh content="0;url=https://COLLAB/">`, so the full URL, including the typed credentials, leaves in the Referer header [6e666e39d0c2d4fc].
6. **Prove it.** Show the Collaborator HTTP log with your test credentials in the Referer [6e666e39d0c2d4fc].

## Detection ideas

- Flag CSPs with restrictive script policy AND missing/`'self'` form-action on pages that reflect user HTML [6e666e39d0c2d4fc]
- Flag script-src/default-src hosts that appear in known gadget lists (unless strict-dynamic is set) [6e666e39d0c2d4fc]

## Pitfalls

- The form attack needs the victim to type into the injected form. Frame it as credential phishing on the trusted origin, and use only your own test credentials [6e666e39d0c2d4fc]

## Sources

- [6e666e39d0c2d4fc](https://portswigger.net/research/blind-trust-stealing-credentials-through-csp)
- [09f142bd2640f272](https://thehackernews.com/2026/10/a-shared-chatgpt-link-could-run.html)
