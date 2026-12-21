---
agent: hunter
version: 1
updated: '2026-12-15'
last_confirmed: '2026-12-15'
sources: 1
claims: 40
single_source_claims: 40
uncited_claims: 0
confidence: low
from_proposal: 20261209-191756.json
---

# Web crawler fingerprinting and undeclared bot detection (forged referrers, TLS/HTTP/2 fingerprints, browser timing API leakage)

## When it applies
- Undeclared web crawlers appearing in analytics with forged HTTP referrers, suspicious headers, or behavioral patterns inconsistent with real user traffic [895daae90da5c08b].
- High-volume traffic with 100% bounce rate, single-page sessions, and consistent dwell times (~28 seconds) from rotating IP addresses [895daae90da5c08b].
- Browser fingerprints that claim to be Windows/Chrome but reveal Linux servers with Chinese fonts, Asia/Shanghai timezone, and 800x600 screen resolution [895daae90da5c08b].
- TLS ClientHello sizes, HTTP/2 priority settings, and Accept headers that match known crawler fingerprints but not legitimate browser traffic [895daae90da5c08b].
- Custom browser timing API fields (extensionTiming, internal loader names like 'forestResFrom') that no legitimate browser exposes [895daae90da5c08b].
- Example: ByteDance crawler traffic with forged referrer www.aocr.org starting September 2026, using US commercial proxies, TLS ClientHello sizes 1722/1754/1786/1818, HTTP/2 priority weight 256 exclusive [895daae90da5c08b].

## Triage signals
- Anomalous referrer in web analytics (GA4, PostHog, Plausible, etc.) with 100% bounce rate and single-page visits [895daae90da5c08b].
- Sec-Fetch-Site: none header indicates page was typed in or opened programmatically, not clicked from another site. Mismatch with referrer header reveals forgery [895daae90da5c08b].
- TLS ClientHello fingerprint clustering: specific byte sizes (1722/1754/1786/1818 for ByteDance example) appearing across traffic with other consistent properties [895daae90da5c08b].
- HTTP/2 priority weight 256 exclusive combined with Accept header including image/heif or image/avif formats [895daae90da5c08b].
- Missing expected browser headers (sec-ch-ua) that legitimate Chrome/Edge always send [895daae90da5c08b].
- Browser performance API telemetry showing custom timing fields: extensionTiming.forestResFrom, extensionTiming.forestResLoadStart, htmlPredictorHit, or similar non-standard fields [895daae90da5c08b].
- Source IPs from commercial proxy pools (Datacamp/CDN77, Web2Objects, Ace Data Centres, EGIHosting, M247) on unusual ports (1180, 40000, 60000) with near 1:1 ratio of unique IPs to sessions [895daae90da5c08b].
- IP reverse lookup showing real servers in foreign ASNs (AS132510 China Mobile for ByteDance case) despite US proxy front [895daae90da5c08b].
- Consistent session duration (~28 seconds wait and scroll time per page) across thousands of visits [895daae90da5c08b].
- Browser fingerprint claims Windows but reveals Linux x86_64 with Chinese fonts and Asia/Shanghai timezone [895daae90da5c08b].

## Investigation path (ordered)
1. **Anomalous referrer in analytics**: when you see suspicious referrer with 100% bounce rate, check Sec-Fetch-Site header first. 'none' = programmatic/typed, 'cross-site' = real click. This immediately distinguishes forged from legitimate referrers without contacting the alleged source [895daae90da5c08b].
2. **HTTP request header analysis**: analyze full request headers from web server logs and analytics platforms. Look for: Sec-Fetch-Site: none with referrer present (forgery), missing expected headers (sec-ch-ua for Chrome/Edge), Accept header including unusual formats (image/heif, image/avif) [895daae90da5c08b].
3. **TLS ClientHello fingerprinting**: capture and analyze TLS ClientHello sizes from network packet captures or TLS inspection. ByteDance example: 1722/1754/1786/1818 bytes. Cross-reference with known crawler fingerprints. Calculate match rate: specific sizes should appear in crawler traffic at high rate (100% for aocr.org, 56% for declared Bytespider) versus normal traffic (0.08% in this case) [895daae90da5c08b].
4. **HTTP/2 protocol analysis**: inspect HTTP/2 priority settings from network packet metadata or reverse proxy logs. ByteDance example: priority weight 256 exclusive. Combine with Accept header and TLS fingerprint for multi-signal detection [895daae90da5c08b].
5. **Browser performance API telemetry extraction**: if you have client-side telemetry (RUM, session replay), query for custom timing fields. Look for extensionTiming objects, non-standard loader names (forestResFrom, forestResLoadStart), or vendor-specific fields (htmlPredictorHit). Baseline real user sessions first—legitimate browsers should never expose these [895daae90da5c08b].
6. **Source IP and infrastructure analysis**: reverse lookup IP ownership via WHOIS and ASN databases. Identify commercial proxy services by known ASNs (Datacamp/CDN77, Web2Objects, Ace Data Centres, EGIHosting, M247) and unusual ports (1180, 40000, 60000). Calculate unique IP to session ratio—near 1:1 indicates rotating proxies. Trace real backend servers if possible [895daae90da5c08b].
7. **Browser fingerprint consistency check**: collect browser fingerprinting data (OS, screen size, timezone, fonts) via JavaScript. Look for contradictions: User-Agent claims Windows but timezone is Asia/Shanghai, screen 800x600, Chinese fonts detected, or memory/CPU specs matching server VMs (4 cores, 32GB RAM) [895daae90da5c08b].
8. **Behavioral pattern analysis**: calculate bounce rate, pages per session, session duration, and scroll/interaction time. Undeclared crawlers show: 100% bounce, 1 page/session, consistent dwell time (~28 seconds), no scroll depth variance [895daae90da5c08b].
9. **Historical baseline and evolution tracking**: query historical logs for the same fingerprint with different referrers or user-agents. Crawlers evolve tactics. ByteDance example: before late September 2026, same TLS/timezone/screen fingerprint probably used different tactics. Hunt for the delta, not just current presence [895daae90da5c08b].
10. **Multi-signal correlation and match-rate calculation**: layer all fingerprints together. Document match rate against known crawler traffic versus normal traffic. ByteDance example: TLS (1722/1754/1786/1818) + HTTP/2 (weight 256 exclusive) + Accept (image/heif) matched 199/199 aocr.org, 646/1142 declared Bytespider, 115/137964 other (0.08%). This gives reviewers data to judge confidence [895daae90da5c08b].

## Detection ideas
- **KQL (reconstructed from Cloudflare WAF guidance): ByteDance crawler by Accept header and missing sec-ch-ua** [895daae90da5c08b]
```kql
// Cloudflare WAF rule reconstructed from prose
// Catch ByteDance crawler by Accept header and missing sec-ch-ua
http.request.headers["accept"] contains "image/heif,image/avif"
and not http.request.headers contains "sec-ch-ua"
// Alternative: catch by forged referrer
or http.request.headers["referer"] contains "aocr.org"
```
Start in Log mode. Expect referrer to change but fingerprint (Accept header + missing sec-ch-ua) likely persistent. False positives: very low (0.08% of normal traffic has this fingerprint) [895daae90da5c08b].
- **Query (reconstructed from analytics exclusion guidance): PostHog analytics filter** [895daae90da5c08b]
```query
// PostHog analytics filter
$referring_domain = "www.aocr.org"
// Durable filter for underlying infrastructure
or ($timezone = "Asia/Shanghai" and $screen_width = 800)
```
The timezone+screen filter is more durable than referrer which may change [895daae90da5c08b].
- **Heuristic (reconstructed): Multi-signal fingerprint for undeclared crawler** [895daae90da5c08b]
```heuristic
TLS ClientHello size IN (1722, 1754, 1786, 1818) bytes
AND HTTP/2 priority weight = 256 (exclusive)
AND Accept header contains "image/heif"
AND Sec-Fetch-Site header = "none"
AND (missing sec-ch-ua header OR browser timing includes extensionTiming.forestResFrom OR extensionTiming.forestResLoadStart OR htmlPredictorHit)
```
Multi-signal fingerprint matched 100% of aocr.org traffic vs 0.08% of legitimate traffic. Requires deep packet inspection for TLS/HTTP/2, plus access to browser timing API data. Very low false-positive rate [895daae90da5c08b].
- **Query (reconstructed): Network behavior hunt for proxy-based crawling** [895daae90da5c08b]
```query
// Network behavior hunt
source_ip_count_per_session >= 0.99  // Near 1:1 ratio of IPs to sessions
AND bounce_rate > 0.95
AND pages_per_session = 1
AND session_duration BETWEEN 25 AND 31  // ~28 second wait/scroll
AND (source_port IN (1180, 40000, 60000)
     OR asn IN ("Datacamp", "CDN77", "Web2Objects", "Ace Data Centres", "EGIHosting", "M247"))
```
High volume of unique IPs with consistent dwell time. May catch other commercial crawlers using similar infrastructure [895daae90da5c08b].

## Pitfalls
- To catch undeclared crawlers, layer fingerprints: TLS ClientHello size + HTTP/2 priority + Accept headers + missing expected headers (sec-ch-ua) is more durable than any single signal. The 100% vs 0.08% match rate shows multi-signal fingerprints can achieve very low false-positive rates [895daae90da5c08b].
- Browser timing API fields leak internal implementation details. Query for extensionTiming, custom loader names (e.g., 'forestResFrom'), or non-standard performance fields that no legitimate browser exposes. Baseline real user sessions first (0/37 real users had these fields in ByteDance case) [895daae90da5c08b].
- When investigating forged referrers, check Sec-Fetch-Site header FIRST: 'none' means programmatic/typed, 'cross-site' means real click. This immediately distinguishes forged from legitimate referrers without needing to contact the alleged source [895daae90da5c08b].
- Don't hunt proxy IPs for high-volume crawlers; they rotate (186 IPs for 187 visits in ByteDance case). Instead detect the backend fingerprint (timezone, screen resolution, OS lies) or behavioral pattern (~28 second dwell time, 100% bounce, 1 page/session) [895daae90da5c08b].
- For analytics filtering, build both ephemeral (current referrer) and durable (timezone + screen size, or Accept + missing sec-ch-ua) rules. Document that the ephemeral one will break when the actor changes tactics [895daae90da5c08b].
- Use Cloudflare WAF Managed Challenge in Log mode first to measure false-positive rate before blocking. A 0.08% FP fingerprint still hits hundreds of users on large sites [895daae90da5c08b].
- Attribution via fingerprints is probabilistic. State confidence with match rates: 'matches Bytespider in 199/199 requests vs 646/1142 declared Bytespider and 115/137964 other traffic' gives reviewers data to judge, rather than asserting 'ByteDance did this'. Attribution to ByteDance is based on network and browser fingerprints but operational responsibility is not proven [895daae90da5c08b].
- Historical baseline matters for crawler detection. When a known crawler (Bytespider existed since 2024) adds stealth variant, diff 'old' (declared) vs 'new' (stealth) to understand which fingerprints are stable and which changed. Hunt for the delta, not just presence. Late September 2026 is when Windows Chrome 146 + US proxy + forged referrer started; before that, same infrastructure probably used different tactics [895daae90da5c08b].
- Client-side detection via performance API: query for performance.extensionTiming.forestResFrom, performance.extensionTiming.forestResLoadStart, or performance.htmlPredictorHit directly in browser telemetry. This catches the crawler even if they rotate all network-level fingerprints [895daae90da5c08b].
- When reverse engineering captured attacker toolkits (mentioned as 'toolkit'), prioritize understanding full capability set beyond initial indicators—TLS fingerprints and forged referrers are surface-level; internal loader names and custom timing fields are deeper implementation leaks harder to remove [895daae90da5c08b].

## Sources
- 895daae90da5c08b-hunter: https://hackernoon.com/getting-traffic-from-aocrorg-it-could-be-a-bytedance-crawler?source=rss