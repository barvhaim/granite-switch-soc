---
agent: threat
version: 1
updated: '2026-12-15'
last_confirmed: '2026-12-15'
sources: 1
claims: 26
single_source_claims: 12
uncited_claims: 14
confidence: low
from_proposal: 20261129-123547.json
---

# Remote injection configs (browser extension / injected-script DOM configs)

## When it applies
- You have a URL or domain serving a JSON config that tells an extension or script where to inject UI into a site (e.g. `/public/injection-config.json` targeting YouTube). The config contains no payload. [90f39854a4ec7804]
- Relevant to web-inject, adware and ad-fraud, and view-manipulation investigations: the injector can be updated remotely without redeploying. [90f39854a4ec7804]

## Investigation path (in order; cheapest decisive steps first)
1. **Fetch the config directly and save the full response with headers.** It was publicly reachable. Record `access-control-allow-origin` (a wildcard `*` lets any origin, including any extension or page, load it) and the server/last-modified details. [90f39854a4ec7804]
2. **Read the config structure before pivoting on infrastructure.** Note:
   - target DOM selectors (here `#experiment-overlay`, `ytd-watch-flexy`, `.ytp-chrome-top`, `#top-level-buttons-computed`) and which page modes they cover (shorts, normal, fullscreen);
   - insertion points (`insertBefore`/`insertAfter`) and timeouts (5–8 s);
   - embedded timestamps. Here the config said Jan 2024 but was collected Nov 2026; treat that as stale or backdated and say it is unresolved.
   [90f39854a4ec7804]
3. **Probe nearby paths** (`/`, `/public/`, `/config.json`). If only one path answers, the server is purpose-built for config delivery rather than a broader panel. [90f39854a4ec7804]
4. **Infrastructure:**
   - resolve the apex and the subdomain separately (here they were on different hosts);
   - WHOIS (registrar, country, DNS provider);
   - certificate: a wildcard cert implies multiple subdomains, so enumerate them through crt.sh, passive DNS and the VT subdomains endpoint;
   - JARM shared between apex and subdomain to find sibling servers.
   [90f39854a4ec7804]
5. **Pivot backwards to find what consumes the config.** This decides the case:
   - VirusTotal communicating/referrer files for the URL;
   - extension manifests with the domain in `host_permissions` or `externally_connectable`;
   - Chrome Web Store, GreasyFork and OpenUserJS searches for the distinctive selectors;
   - browser telemetry for fetches of the config path.
   [90f39854a4ec7804]
6. **Only then judge purpose and monetisation** (ads, clickjacking, view fraud, credential lures). Without the injector the threat is incomplete; say so. [90f39854a4ec7804]

## Detection ideas
- Proxy rule: requests to `*/injection-config.json` (and the known host) from browser processes. [90f39854a4ec7804]
- YARA on configs/extension bundles: several YouTube selectors together plus `insertBefore`/`insertAfter`. [90f39854a4ec7804]

## Pitfalls
- Low VT detection (1/92 on the apex here) means early-stage or untested infrastructure, not benign. [90f39854a4ec7804]
- A subdomain resembling an institution (`vcu-online`, possibly Virginia Commonwealth University) is a brand-abuse hypothesis, not a finding. [90f39854a4ec7804]
- Selectors break when YouTube changes its DOM; expect config churn and use it as a timeline signal. [90f39854a4ec7804]

## Open questions
- What extension or script consumes the config, and what does it inject? [90f39854a4ec7804]
- Do other subdomains under the wildcard cert serve sibling configs? [90f39854a4ec7804]

## Sources
- 90f39854a4ec7804-threat: case:Web-Injects/vcu-online.300624.com/20261117
