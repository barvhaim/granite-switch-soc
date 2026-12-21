---
agent: browser
version: 1
updated: '2026-12-15'
last_confirmed: '2026-12-15'
sources: 1
claims: 11
single_source_claims: 11
uncited_claims: 0
confidence: low
from_proposal: 20261206-035452.json
---

# Malvertising / popunder adware reaching active banking sessions

> First-hand analyst playbook (my-case). For high-volume 'clean-labelled' domains that show up inside banking sessions but show no direct inject.

## When this applies
- A domain appears at high volume in banking-session telemetry with label=clean and no inject hits, reaching users via popunder/redirect rather than DOM injection. [5e23d6634a930f16-browser]

## Triage signals
- High event volume (10k+ in 7 days) co-occurring with banking sessions at specific banks (here ABSA/South Africa, Banco del Bajío/Mexico) but no fraud label = pre-attack/distribution-reach signal; escalate for blocking even without a confirmed inject. [5e23d6634a930f16-browser]
- Brand impersonation on a high-abuse TLD (.click/.top/.xyz) with a 'COMING SOON'/minimal landing page = facade hiding ad/malware delivery. [5e23d6634a930f16-browser]

## Investigation path (ordered)
1. **Confirm the delivery mechanism is popunder/redirect, not inject.** Query telemetry for browser-extension context + session co-occurrence; distinguish popunder/redirect from inject patterns explicitly. [5e23d6634a930f16-browser]
2. **Enumerate WordPress REST API.** `/wp-json/wp/v2/` exposes custom post types (popunder, native, m18-ads, webhook) that leak the entire ad inventory, destination domains, and tracking callbacks. Theme names (e.g. 'popunder-theme') also leak in HTTP response headers — catch them in telemetry headers before manual probing. [5e23d6634a930f16-browser]
3. **Profile the operator.** Timezone in the WP API (America/Sao_Paulo) + Brazilian-Portuguese content (gambling/adult/scam ad units) = Brazilian operator targeting LATAM/emerging-market banking users. Use timezone + language in error messages for profiling. [5e23d6634a930f16-browser]
4. **Custom headers as pivots.** A non-standard header like `version: MS26072801` is an infra/versioning fingerprint to pivot across sibling sites. [5e23d6634a930f16-browser]
5. **Origin discovery is low-yield behind Cloudflare** — focus on WP API enumeration, custom headers, and destination-domain extraction instead of chasing the origin IP. [5e23d6634a930f16-browser]

## Detection ideas
- DNS: brand strings (ups/fedex/dhl) + high-abuse TLD suffixes, minus known-good. [5e23d6634a930f16-browser]
- Telemetry: referer=banking domain → current URL on high-abuse TLD, excluding major ad networks, filtered to >100 events/domain/7d; HTTP response headers matching /popunder|adnetwork|adserv/ theme names during banking sessions. [5e23d6634a930f16-browser]

## Pitfalls
- label=clean is not safe: proven distribution reach into banking sessions is itself the threat; the operator may pivot to credential harvesting or fake delivery-notification lures. [5e23d6634a930f16-browser]

## Sources
- 5e23d6634a930f16-browser: case:Web-Injects/upsups.click/investigation_report.md (my-case)
