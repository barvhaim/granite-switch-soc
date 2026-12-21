---
agent: threat
version: 1
updated: '2026-12-15'
last_confirmed: '2026-12-15'
sources: 1
claims: 44
single_source_claims: 34
uncited_claims: 10
confidence: low
from_proposal: 20261202-121601.json
---

# Mobile ad fraud: VASTFLUX JavaScript injection and video stacking in iOS in-app advertising

## When it applies
- Mobile ad fraud investigations, especially iOS in-app advertising.
- Anomalous bid request patterns where one app generates multiple bid requests with varying app IDs.
- Video ad fraud schemes involving hidden or stacked players.
- Investigations where verification tags are systematically blocked or fail to load.
- Supply-side platform (SSP) or demand-side platform (DSP) abuse investigations.

## Triage signals
- Single running iOS app generating multiple bid requests with varying app IDs every few seconds (classic app spoofing). [746cadb9a4501b99]
- Bid request for 320x50 banner but rendered content has different width/height dimensions in configuration (w and h fields != 320x50). [746cadb9a4501b99]
- Multiple iframe elements with negative z-index values (-1 to -24) stacked within single ad slot container. [746cadb9a4501b99]
- Ad creative contains obfuscated JavaScript with encrypted configuration blobs calling external C2 domains (analytichd.com, bidderev.com, etc.). [746cadb9a4501b99]
- VAST player URLs contain base64-encoded parameters that decode to spoofed publisher IDs, app IDs, and screen resolutions different from actual device/app context. [746cadb9a4501b99]
- Ad creative configuration contains verification vendor blocklist arrays preventing legitimate fraud detection tags from loading. [746cadb9a4501b99]
- Battery drain + unexpected data usage + frequent app crashes on user devices. [746cadb9a4501b99]

## Investigation path
1. **When anomalous web traffic patterns are detected in iOS apps, perform traffic analysis and behavioral comparison.** Look for app spoofing: one running app generating dozens of bid requests with varying app IDs every few seconds. For VASTFLUX, detection started with anomalous traffic in a popular iOS app. [746cadb9a4501b99]

2. **Execute suspected app in controlled lab environment.** VASTFLUX-associated traffic revealed itself during app execution on Satori lab device, exposing the injection mechanism. [746cadb9a4501b99]

3. **Extract JavaScript from malicious ad traffic and reverse engineer.** For VASTFLUX, obfuscated JavaScript contained encrypted ad configurations, C2 callback logic, and multi-layered stacking instructions. Capture ad creative payloads and network traffic for analysis. [746cadb9a4501b99]

4. **Decrypt configuration blobs in JavaScript.** For VASTFLUX, configurations revealed split publisher/app ID spoofing mechanism (u+z=publisher, b+n=app), z-index stacking parameters, and C2 server addresses. Split-field obfuscation (u+z=publisher, b+n=app) is an effective tactic to evade string searches in JavaScript; always check for field concatenation logic when analyzing ad configurations. [746cadb9a4501b99]

5. **Decode base64-encoded URL parameters in VAST player URLs.** For VASTFLUX, alternative encoding scheme uncovered showing spoofed publisher ID, geo/language settings, app ID, and screen resolution parameters. Decode all suspicious URL segments, especially trailing path components, to reveal actual publisher/app/device parameters. [746cadb9a4501b99]

6. **Analyze z-index values and iframe structure via web view inspection.** For VASTFLUX, up to 25 video players stacked with z-index values from 0 to -24, all rendering behind visible static banner, cycling through playlists of ads. Z-index stacking detection: look for multiple iframes with negative z-index values (-1 and below) within ad containers—legitimate ads use z-index 0 or positive values. [746cadb9a4501b99]

7. **Review C2 configuration instructions for verification tag blocklists.** For VASTFLUX, blocklist of ad verification vendors embedded in configurations, actively preventing detection by major fraud detection services. Verification tag evasion via blocklists is a strong signal of sophisticated fraud operators; check C2 configurations for arrays of blocked domains/vendor names. [746cadb9a4501b99]

8. **Map infrastructure and coordinate takedown.** For VASTFLUX, three mitigation waves from June-July reduced traffic from 12B daily requests to zero; C2 servers taken down by December 6th via Human Collective partnership. [746cadb9a4501b99]

## Detection ideas
- Monitor for apps generating bid requests with multiple distinct app IDs when only one app is running on device (frequency: multiple times per few seconds). Requires device-level telemetry correlation between running apps and outbound ad bid requests. [746cadb9a4501b99]
- Bid request size mismatch: bid request for 320x50 banner but rendered content has different width/height dimensions in configuration (w and h fields != 320x50). [746cadb9a4501b99]
- Multiple iframe elements with negative z-index values (-1 to -24) stacked within single ad slot container. When hunting for similar stacking schemes, search for negative z-index values in -1 to -13 range first (Hunter noted this narrower range), then expand. [746cadb9a4501b99]
- Ad creative contains obfuscated JavaScript with encrypted configuration blobs calling external C2 domains. [746cadb9a4501b99]
- VAST player URLs contain base64-encoded parameters that decode to spoofed publisher IDs, app IDs, and screen resolutions different from actual device/app context. [746cadb9a4501b99]
- Ad creative configuration contains verification vendor blocklist arrays preventing legitimate fraud detection tags from loading. [746cadb9a4501b99]
- Battery drain + unexpected data usage + frequent app crashes on user devices = potential hidden video ad fraud; these behavioral signals can complement technical detections. [746cadb9a4501b99]

## Response checks
- Coordinate with Human Collective or similar industry partnerships for takedown of C2 infrastructure.
- Block C2 domains at network perimeter (analytichd.com, bidderev.com, etc.).
- Review and update verification vendor tag deployment to ensure they cannot be blocked by client-side JavaScript.
- Implement device-level telemetry correlation between running apps and outbound bid requests to detect app spoofing.
- Review iOS in-app advertising integrations for verification gaps; iOS restricted environments make detection harder.

## Pitfalls
- Split-field obfuscation detection (u+z=publisher, b+n=app) may generate false positives from legitimate anti-scraping techniques. When triaging hits on field concatenation logic, check if the reassembled values match legitimate context or are spoofed; legitimate anti-scraping won't change publisher/app identity. [746cadb9a4501b99]
- iOS in-app advertising is a high-value target for sophisticated fraud due to restricted verification environments; prioritize anomaly detection in iOS traffic even when web-based indicators are absent. [746cadb9a4501b99]
- Z-index stacking detection: Hunter noted z-index range was 0 to -13 (not -24 as initially recorded). When hunting for similar stacking schemes, search for negative z-index values in that narrower range first, then expand. [746cadb9a4501b99]
- Detection for dimension spoofing requires 'comparison of initial ad slot size vs. spawned player sizes'—build detection by logging both the bid request slot dimensions AND the actual rendered player dimensions, then diff them. [746cadb9a4501b99]

## Open questions
- What was the specific earlier 2020 ad fraud scheme that VASTFLUX adapted from? [746cadb9a4501b99]
- Who are the actual threat actors behind VASTFLUX - any attribution to known fraud groups or regions? [746cadb9a4501b99]
- What was the total monetary loss to advertisers during the operation's lifetime (June-December)? [746cadb9a4501b99]
- Which specific DSPs were most heavily used to deliver VASTFLUX payloads? [746cadb9a4501b99]
- What percentage of the 1,700 spoofed apps were actually legitimate vs. fraudulent apps that also hosted the malicious code? [746cadb9a4501b99]
- What specific technical adaptations did the actors make after the first two mitigation waves? [746cadb9a4501b99]
- Have any law enforcement actions been taken as of publication (similar to PARETO/Methbot)? [746cadb9a4501b99]
- What registration/hosting patterns connect the 21 C2 domains - shared registrants, name servers, or infrastructure? [746cadb9a4501b99]

## Sources
- 746cadb9a4501b99-threat: https://www.humansecurity.com/learn/blog/traffic-signals-the-vastflux-takedown
