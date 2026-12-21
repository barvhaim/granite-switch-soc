---
agent: browser
version: 1
updated: '2026-12-15'
last_confirmed: '2026-12-15'
sources: 2
claims: 33
single_source_claims: 24
uncited_claims: 9
confidence: medium
from_proposal: 20261206-090648.json
---

# Lookalike-domain TDS lures (ClickFix, MSIX hijackers, search-hijack extensions) and push-notification abuse

## When this applies
- Users land on typo domains of AI tools (or banks and enterprise SaaS) and are then sent to a fake Cloudflare check, a fake "Security Check" download, or a Chrome Web Store listing [9d96703e2366c2eb].
- Default search engines change on endpoints without an obvious extension install [9d96703e2366c2eb].
- Users get OS-level scareware or fake-deposit notifications after reading a feed article (Google Discover on the Android home screen or the Chrome new tab page) [650f901ac44da90f].

## Triage signals
- **One fingerprint gate across many brands.** In TypoPrompting, the gate script collects a browser fingerprint and the public IP and then picks the lure by OS: a clipboard PowerShell command on Windows, a shell command on macOS, otherwise an archive download. The same script spans 211 domains, including bank, insurer and enterprise lookalikes, not only the 186 AI typos [9d96703e2366c2eb].
- **Trojanised Store app.** Net Guard was delivered as an MSIX file byte-for-byte identical to the Microsoft Store app with a valid Store signature. When the user is idle, it runs remote JavaScript, changes the default search engine, edits browser profiles and installs Chrome extensions [9d96703e2366c2eb].
- **Search hijack with no code.** The Quick Search family (16 Web Store listings, about 972k users) sets `chrome_settings_overrides.search_provider` to a monetised search endpoint, with no JavaScript and no declared permissions [9d96703e2366c2eb].
- **Push-notification abuse:**
  - the permission prompt fires right on page load;
  - notification icons don't match the sending domain;
  - clicking a notification opens another actor domain that asks for a new subscription, so subscriptions chain from site to site [650f901ac44da90f].
- **Tab-rotation ad fraud.** Buttons labelled Apply Now, Claim Now or Join WhatsApp open `target=_blank` tabs, while background tabs cycle through actor pages on timers to inflate ad loads [650f901ac44da90f].

## Investigation path (ordered)
1. **Sort the entry domains into delivery paths** (ClickFix, MSIX, Web Store redirect) by visiting live with realistic fingerprints and several OS user agents. The gate decides what each visitor sees [9d96703e2366c2eb].
2. **Capture the gate script and pivot on it** (hash or unique strings in urlscan/crawl data) to find all entry domains, especially the bank lookalikes that matter for fraud [9d96703e2366c2eb].
3. **For MSIX payloads,** compare the hash with the Store build. If they are identical, the app itself is two-faced, so decompile it for idle-triggered browser-control logic rather than assuming a repackage [9d96703e2366c2eb].
4. **For Web Store redirects,** read `chrome_settings_overrides`. Enumerate siblings by shared search-provider domain, naming patterns and clustered publish dates. The search endpoint is the monetisation hub to pivot from [9d96703e2366c2eb].
5. **On endpoints,** check `Preferences` and `Secure Preferences` (`default_search_provider_data`) for changes made during idle periods. Malware like Net Guard writes the profile directly, with no manifest override [9d96703e2366c2eb].
6. **WHOIS age:** some typo domains date back to 2023, so expect a long-running operation [9d96703e2366c2eb].
7. **Push-notification cases:**
   - find the traffic source (feed referrers, not ad networks or search);
   - check articles for signs of AI generation and financial or government lures;
   - collect notification payloads at OS level, and pivot on icon and click-through domains;
   - cluster the domains through shared bid-request patterns in ad telemetry (113 domains, 240M bid requests in 7 days);
   - pivot on deepfake ad creatives to other placements.

   [650f901ac44da90f]
8. **Disruption:** share the domain clusters with the feed provider. Google deployed a Discover fix after receiving the list [650f901ac44da90f].

## Detection ideas
- Navigation to domains within Levenshtein distance ≤2 of canonical AI-tool domains that ends in a Web Store redirect or an MSIX download [9d96703e2366c2eb].
- Extension inventory: a `search_provider` override pointing to something other than the major engines [9d96703e2366c2eb].
- Net Guard installed, followed within 24h by a search-engine change, profile edits or extension installs during idle time [9d96703e2366c2eb].
- Notification prompt within about 2 seconds of page load, from feed or new-tab referrers, where the icon's domain differs from the subscribing domain [650f901ac44da90f].
- Tab rotation: more than 3 distinct URLs from one domain cluster with fewer than 2 unique referrers within 5 minutes (a peer specialist's heuristic) [650f901ac44da90f].

## Pitfalls
- A valid Microsoft Store signature and an identical hash do not mean benign [9d96703e2366c2eb].
- A permission audit misses search hijackers that declare no permissions [9d96703e2366c2eb].
- Push subscriptions bypass ad blockers and persist at OS level. Revoke the site notification permissions as part of remediation [650f901ac44da90f].
- Whether the Discover placements were paid or achieved through SEO is unknown [650f901ac44da90f].

## Sources
- 9d96703e2366c2eb-browser: https://thehackernews.com/2026/11/186-fake-ai-domains-redirect-users-to.html
- 650f901ac44da90f-browser: https://www.humansecurity.com/learn/resources/satori-threat-intelligence-alert-pushpaganda-manipulates-google-discovery-feeds-with-ai-generated-content-to-spread-malicious-notifications/
