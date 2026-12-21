---
agent: browser
version: 2
updated: '2026-12-15'
last_confirmed: '2026-12-15'
sources: 3
claims: 32
single_source_claims: 22
uncited_claims: 1
confidence: medium
from_proposal: 20261206-091001.json
---

# Third-party JS supply-chain compromise and session-riding drainers

## When this applies
- A financial, crypto or fintech web front end shows unexplained outages, odd trades or withdrawals, or fund movements the user did not make, while credentials have not been reported stolen. [7d461fad5857dccb]
- A vendor script (performance monitoring, analytics, RUM, chat widget, tag manager, **A/B or experimentation platform**) loaded from a third-party domain is suspected of having changed. [7d461fad5857dccb, 5b2847903b52d6f9]
- The losses happen *inside* live authenticated sessions (ATS through the supply chain) [7d461fad5857dccb], or the payload is a multi-purpose script: skimmer plus clipboard wallet swapper plus mobile exploit-kit delivery [5b2847903b52d6f9].

## Triage signals
- Outages or errors on the platform at the same moment as a change in the hash or size of a third-party script. [7d461fad5857dccb]
- Injected logic that enumerates accounts, selects assets and sends them to a fixed destination address (drainer behaviour). [7d461fad5857dccb]
- Victims are limited to users who had the site open during a short window, meaning code runs at page time. [7d461fad5857dccb]
- The vendor cannot receive email on its own domain, suggesting a registrar, DNS or MX compromise. [7d461fad5857dccb]
- **Malicious code served from the vendor's legitimate CDN under the vendor's certificate.** This points to a vendor-platform compromise, not client-side tampering or DNS. In OPTIMJACK an Optimizely platform vulnerability let the attacker write into customers' custom "Project JavaScript" fields, reaching at least 178 organizations (media, tech, finance). [5b2847903b52d6f9]
- Third-party scripts reading and writing the clipboard on pages that show wallet addresses, or touching card fields on checkout. [5b2847903b52d6f9]

## Investigation path (ordered)
1. **Inventory every third-party `<script src>`** on the affected pages and diff it against known-good hashes (CSP/SRI reports, crawler history, archive.org, urlscan). [7d461fad5857dccb]
2. **Determine the swap mechanism. There are three routes, so check all of them:**
   a. Vendor CDN or origin file modified.
   b. Vendor domain DNS, registrar or NS hijack: check pDNS, CT and RDAP, and fetch with the victim site's Referer because content may be gated. [7d461fad5857dccb]
   c. **Vendor platform customer-config injection:** log into the vendor console (or ask the vendor) and inspect custom-code fields (Optimizely Project JavaScript, tag-manager custom HTML, experiment variations). Pull the platform audit log for who edited them and when. Ask the vendor whether access came from customer-account takeover or a platform auth bypass. The vendor's customer audit is the only way to list every affected tenant. [5b2847903b52d6f9]
3. **Deobfuscate the whole payload and list every behaviour.** Don't stop at the first one. Extract (a) session-riding API endpoints and destination wallets [7d461fad5857dccb]; (b) the **clipboard wallet swap** (read on copy, write the attacker address); (c) **card skimming** of checkout fields; (d) **UA-gated mobile exploit delivery** (OPTIMJACK served Coruna/DarkSword to iOS; hand to mobile-browser-exploit-kit-delivery-triage.md) [5b2847903b52d6f9].
4. **Clipper pivots.** Extract the address regexes and the replacement addresses, then pivot on them in blockchain explorers and other samples. The same pattern appears in mobile clippers (Bazuka clip_monitor: BTC/ETH/TRC20/SOL). [a62d155be7f6dd73, 5b2847903b52d6f9]
5. **Check whether step-up controls can be bypassed** (2FA on withdrawal, limits, cooldowns). [7d461fad5857dccb]
6. **Pivot to other customers of the same vendor or platform** (urlscan or crawl data for the vendor path, with the victim Referer), and to other domains at the same registrar. [7d461fad5857dccb, 5b2847903b52d6f9]
7. **Retrospective hunting:** search CDN and web logs for the injected-JS strings during the exposure window. [5b2847903b52d6f9]
8. **Quantify losses** from on-chain and trading logs. [7d461fad5857dccb]

## Containment (what worked)
- Remove the vendor tag, pause transfers, and **reset all active sessions**, because password resets alone do nothing against session riding. [7d461fad5857dccb]
- The vendor patched OPTIMJACK within 24h. Customers should still purge custom-code fields and re-audit them. [5b2847903b52d6f9]
- Keep non-essential third-party tags off authentication and checkout pages, and isolate payment fields in cross-origin iframes. [5b2847903b52d6f9]

## Detection ideas
- SRI on third-party scripts plus a CSP `script-src` allowlist with `report-to`. Alert on new script hashes. [7d461fad5857dccb]
  - CONFLICT/LIMIT: OPTIMJACK came from the trusted vendor origin, so origin-keyed CSP passes it. Experimentation snippets change legitimately, so SRI is often not used. Rely on behaviour monitoring for such vendors. [5b2847903b52d6f9]
- Behaviour: a third-party script calling `clipboard.readText` and then `writeText` (or execCommand copy), or a test that compares copied and pasted wallet values. Experimentation or analytics scripts reading card, CVV or expiry inputs. UA checks followed by createElement('script'/'iframe') for iPhone/iPad. [5b2847903b52d6f9]
- Synthetic crawler with a realistic fingerprint and the site's Referer that hashes external scripts hourly. Include a mobile-Safari UA profile so UA-gated branches show up. [7d461fad5857dccb, 5b2847903b52d6f9]
- Server-side: bursts of sell-all, withdraw or transfer calls to one destination right after page load. [7d461fad5857dccb]
- Monitor vendor domains for NS, registrar or MX changes and new certificates. [7d461fad5857dccb]

## Pitfalls
- News rarely includes IOCs. Get them from vendor advisories, post-mortems or researchers. [7d461fad5857dccb, 5b2847903b52d6f9]
- "No internal compromise" from the vendor does not clear it. Ask about registrar lock, DNSSEC and domain email [7d461fad5857dccb], and about edit logs on customer custom-code fields [5b2847903b52d6f9].
- Referer- or UA-gated variants look clean when fetched directly. [7d461fad5857dccb, 5b2847903b52d6f9]
- Planning around CDN or DNS compromise alone would have missed OPTIMJACK, where vendor DNS and CDN were untouched. [5b2847903b52d6f9]

## Open questions
- Drainer selectors and exfiltration for Polymarket are unpublished. [7d461fad5857dccb]
- The OPTIMJACK vulnerability, wallet addresses, skimmer exfiltration host and exploit-kit landing are unpublished. [5b2847903b52d6f9]

## Sources
- 7d461fad5857dccb: https://therecord.media/polymarket-returning-funds-to-customers-after-site-compromise
- 5b2847903b52d6f9: https://unit42.paloaltonetworks.com/optimjack-supply-chain-attack/
- a62d155be7f6dd73: https://www.threatfabric.com/blogs/bazuka-the-fraud-framework-that-can-do-it-all
