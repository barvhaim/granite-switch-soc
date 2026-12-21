---
agent: hunter
version: 1
updated: '2026-12-15'
last_confirmed: '2026-12-15'
sources: 1
claims: 19
single_source_claims: 19
uncited_claims: 0
confidence: low
from_proposal: 20261129-124322.json
---

# Server-side secrets exposed in public front-end code (AI app-builder sites, clone-and-leak)

## When it applies
- You want to find live secrets (Stripe sk_live, OpenAI sk-, Supabase service_role JWT, AWS AKIA, Slack webhooks, GitHub/OAuth tokens) shipped in HTML or JS bundles. This covers your own org's sites and third-party or newly registered sites. Common on AI or no-code builders (Bubble, Next.js) [229ca1cd91c40cc8].
- This is not an intrusion. It's a careless-operator exposure, so the hunt is crawl-and-regex, not endpoint forensics [229ca1cd91c40cc8].

## Triage signals
- Builder fingerprints: response header `x-bubble-perf`, Bubble `dynamic.js`, Next.js build artifacts (`_next/static`, `_app` and page bundles inline env values) [229ca1cd91c40cc8].
- Server-only key formats in client code. Browser-safe ones (reCAPTCHA site keys, Stripe `pk_`, Supabase anon) are noise [229ca1cd91c40cc8].
- The same bundle hash or the same secret across several domains, usually short-word plus brand names on the same builder. One source found one Slack webhook on 13 domains and one Stripe secret on 4 [229ca1cd91c40cc8].

## Investigation path (ordered)
1. **Scope the surface**: your own domains (cheap, do it first), or a newly registered domain feed (<90 days) for research. Cyble went from 1.3M domains to 22,306 AI-built ones using builder-fingerprint classifiers [229ca1cd91c40cc8].
2. **Fetch HTML plus referenced JS** (one GET per page plus bundles) and run the regexes below [229ca1cd91c40cc8].
3. **Drop browser-safe keys** using an allowlist of prefixes and token types [229ca1cd91c40cc8].
4. **Validate safely**: decode the JWT payload (look for `"role":"service_role"`). Don't use keys you don't own; report or rotate instead [229ca1cd91c40cc8].
5. **Cluster**: bundle hash, shared secret, WHOIS and response headers. When a template leaks, scope every domain in the cluster [229ca1cd91c40cc8].
6. **Post-exposure abuse check (for your own keys)**: CloudTrail/AI provider usage from new IPs or regions after the exposure date; Supabase table changes; Slack workspace messages sent through the webhook (internal phishing) [229ca1cd91c40cc8].
7. **Reverse hunt**: search external feeds and public code for your org's own key strings. Treat any hit as compromised and rotate it [229ca1cd91c40cc8].

## Detection ideas
- **Regex set (reconstructed)** [229ca1cd91c40cc8]:
```text
sk_live_[A-Za-z0-9]{24,}                     # Stripe secret
sk-(proj-)?[A-Za-z0-9_-]{20,}                # OpenAI
eyJ[\w-]+\.[\w-]+\.[\w-]+  -> b64-decode payload, require service_role   # Supabase
hooks\.slack\.com/services/T[A-Z0-9]+/B[A-Z0-9]+/[A-Za-z0-9]{24}
AKIA[0-9A-Z]{16}                              # AWS access key id
```
  Also match trivially encoded prefixes (base64 `c2tfbGl2ZV8`, hex `736b5f6c697665`) [229ca1cd91c40cc8].
- **Fleet reuse heuristic**: same secret on 3+ domains → one incident across the whole fleet [229ca1cd91c40cc8].
- **CI gate for your own sites**: fail builds whose output bundle matches the regex set. Cheaper than crawling afterwards (reconstructed) [229ca1cd91c40cc8].

## Pitfalls
- Expect thousands of key-shaped strings. Only 35 of 22,306 sites had real server-side secrets, so allowlist before alerting [229ca1cd91c40cc8].
- The `sk-` prefix collides with other vendors' formats. Confirm by context or by the provider's documented format [229ca1cd91c40cc8].
- Secrets injected at build time persist until someone manually rotates them. Removing the bundle doesn't revoke the key [229ca1cd91c40cc8].
- Related: live-adversarial-testing-exposure-classification.md covers secret scanning in repos, backups and logs [229ca1cd91c40cc8].

## Sources
- 229ca1cd91c40cc8-hunter: https://cyble.com/blog/secret-exposure-across-ai-built-websites/
