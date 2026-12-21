---
agent: threat
version: 1
updated: '2026-12-15'
last_confirmed: '2026-12-15'
sources: 2
claims: 28
single_source_claims: 25
uncited_claims: 3
confidence: medium
from_proposal: 20261205-214928.json
---

# Credential phishing hosted on trusted platforms (AI site builders, free static hosting, app upload features)

## When it applies
- A credential-phishing page sits on a trusted shared domain (`*.hf.space`, `*.github.io`, `*.vercel.app`) rather than a newly registered lookalike domain. [3e358a8a8c84ea06]
- A malware scan flags a notebook or repository on an AI/ML platform, but the 'payload' is HTML/JS in a markdown cell (a hidden script tag that renders a fake login), not code. [3e358a8a8c84ea06]
- A login page is served from a legitimate company's own app domain because an upload feature hands out public retrieval URLs. Example: Chainlit 2.10.0/2.12.0 with `spontaneous_file_upload` disabled only in the frontend (CVE-2026-110699). [6db06c76b9648027]
- Relevance to fraud: these pages collect bank, payment, crypto and webmail credentials, OTPs and card data. Targets included PayPal, Chase, BoA, Coinbase, Scotiabank, CIBC, SumUp and Orange Money. [3e358a8a8c84ea06]

## Triage signals
- A static page whose client-side JS contains a password field plus a fetch/POST to the Telegram bot API, a Discord webhook or a form service, and the repo name or content uses a brand name. With static hosting the exfiltration code has to be in the published JS, so you can read it without detonating anything. [3e358a8a8c84ea06]
- AI-builder fingerprints: a `deepsite`/`deepsite-v3` repo tag, a builder attribution badge in the HTML, default README text ('Welcome to your new DeepSite project'), and commit messages that are really user prompts. [3e358a8a8c84ea06]
- Anti-scanner logic in the JS: `navigator.userAgent` checks against lists naming Googlebot, Bingbot, headless browsers, curl and wget. [3e358a8a8c84ea06]
- A 'double password' flow: the first attempt always shows 'incorrect credentials' so the victim types it again. After capture the victim is redirected to the real brand login. [3e358a8a8c84ea06]
- On self-hosted apps: HTML uploads with `<form>` elements posting to external domains, served inline from the app's own domain. [6db06c76b9648027]

## Investigation path
1. **Read the markdown and HTML, not just the code.** In the HF case, the first finding was a notebook (labelled a 'security test') whose markdown cell held a hidden script tag that built a fake HF login. [3e358a8a8c84ea06]
2. **Turn one sample into a platform-wide search.** Search the platform (Aikido used an AI agent) for the intersection of: login form, chat-API/webhook/form-service exfiltration, and brand-like repo names. That search found 42 pages covering 28 brands in one afternoon. Then remove legitimate sites, demos, security-training examples and empty templates before counting. [3e358a8a8c84ea06]
3. **Check tags and metadata for builder fingerprints.** This splits AI-generated pages (29/42 had deepsite tags) from kit-based ones. [3e358a8a8c84ea06]
4. **Read the git commit history.** DeepSite commit messages kept the operators' plain-language prompts, in French, English, Hindi, Portuguese, Indonesian and Russian. The prompts asked to hide from crawlers, log IP and user-agent, and send credentials to Telegram, so they state the operator's intent outright. One page was built from 15 prompts in 90 minutes. [3e358a8a8c84ea06]
5. **Date the campaign from the first commit.** The oldest page dated from April 2025, more than half had been live for over a year, and 39/42 had not been updated in 6+ months. Search historical data, not just recent activity. [3e358a8a8c84ea06]
6. **Cluster by account.** Pages without builder tags (13) all came from three repeat accounts using their own kits. Repeat operators bring kits, while one-off operators use AI builders. Cluster kit operators by account and shared code, and cluster all pages by shared Telegram bot tokens or webhook URLs (an open pivot). [3e358a8a8c84ea06]
7. **Record each page's service state.** 34 of 42 were actively serving and 8 were paused, which matters for takedown and exposure estimates. [3e358a8a8c84ea06]
8. **For upload features in self-hosted apps, test the backend, not the UI.** With an authenticated session, call the upload endpoints directly through an intercepting proxy even when the config disables the feature. Then check whether the returned retrieval URL can be fetched without auth, and check Content-Type and Content-Disposition (inline vs. download) to see if uploaded HTML renders. For proof of concept, upload a fake login page. [6db06c76b9648027]

## Detection ideas
- Proxy/DNS/email-gateway hunt: `*.hf.space` (and other shared hosting) requests from email links, or pages on those domains with login/signin/auth context. [3e358a8a8c84ea06]
- Content scan (YARA over scraped or cloned Spaces): builder fingerprint AND password input AND `api.telegram.org/bot`/`discord.com/api/webhooks/`/form-service endpoint. [3e358a8a8c84ea06]
- Web logs: authenticated requests to upload endpoints that should be disabled, especially from clients other than the frontend. HTML uploads containing credential field names. [6db06c76b9648027]
- Code review: feature toggles read only in UI code with no matching backend route check. [6db06c76b9648027]

## Pitfalls
- Trusted shared domains defeat new-domain and lookalike-domain heuristics. Pivot on the hosting platform, the account and the exfiltration endpoint instead of on registrant/NS data. [3e358a8a8c84ea06]
- There is no visitor data on platform-hosted pages. A count of pages is not a count of victims. [3e358a8a8c84ea06]
- The Chainlit bypass needs a valid session. If you find phishing on a Chainlit domain, work out how the attacker got a session (stuffing, XSS, fixation). The affected version range beyond 2.10.0/2.12.0 is unknown (one source). [6db06c76b9648027]
- The search method only finds Telegram/Discord/form-service exfiltration. Pages posting to attacker servers would be missed. [3e358a8a8c84ea06]

## Open questions
- Are other AI site builders (beyond DeepSite) being abused the same way?
- How much do bot tokens and webhooks overlap across pages and platforms?
- Has the Chainlit upload bypass been used in the wild?

## Sources
- 3e358a8a8c84ea06-threat: https://www.aikido.dev/blog/hugging-face-phishing-pages
- 6db06c76b9648027-threat: https://cert.pl/en/posts/2026/11/CVE-2026-110699/
