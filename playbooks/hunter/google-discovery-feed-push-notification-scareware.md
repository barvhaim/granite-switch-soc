---
agent: hunter
version: 1
updated: '2026-12-15'
last_confirmed: '2026-12-15'
sources: 1
claims: 31
single_source_claims: 30
uncited_claims: 1
confidence: low
from_proposal: 20261209-172904.json
---

# Google Discovery feed abuse and push notification scareware distribution

## When it applies
- Threat actors inject AI-generated sensationalist content into Google Discovery feeds (Android home screens, Chrome blank tabs) to socially engineer users into enabling push notifications [650f901ac44da90f].
- Push notifications used to deliver scareware (fake arrest warrants, missed calls, false bank alerts), with icons deliberately mismatched from sending domains [650f901ac44da90f].
- JavaScript tab rotation algorithms inflate ad impressions by cycling inactive tabs through actor-controlled domains [650f901ac44da90f].
- Large-scale campaigns (113+ related domains, 240 million bid requests in 7 days) targeting mobile users initially in India, then expanding to Australia and United States [650f901ac44da90f].

## Triage signals
- Domain clusters hosting AI-generated content with unrealistic claims (e.g., $1390 IRS deposits, 300MP smartphone cameras) appearing in Google Discovery feed referrers [650f901ac44da90f].
- Immediate push notification permission prompts on page load from domains with Discovery feed referrer headers [650f901ac44da90f].
- Push notification content with icons that do not match the sending domain metadata (mimicking system alerts, police notices, bank deposits) [650f901ac44da90f].
- Buttons labeled 'Apply Now', 'Claim Now', 'Join WhatsApp' using `target='_blank'` attribute to open new tabs while JavaScript rotates inactive tabs through actor domains [650f901ac44da90f].
- Background tabs generating excessive ad bid requests (50+ requests in 5 minutes) to multiple domains in the same cluster [650f901ac44da90f].
- Deepfake videos and images of celebrities or medical professionals in advertisements on actor-controlled domains [650f901ac44da90f].

## Investigation path (ordered)
1. **Ad fraud telemetry alert or anomalous bid request volume** → Volume analysis and domain clustering *(via Ad fraud detection platforms, proxy logs)* → Identify domain clusters with 100+ bid requests per day from mobile devices, extract common referrer patterns (google.com properties) [650f901ac44da90f].
2. **Clustered domain list** → Content analysis of landing pages *(via Direct web scraping, archived copies)* → Document AI-generated content markers (synthetic writing patterns, unrealistic claims, low-quality images), record push notification prompt timing (immediate vs delayed) [650f901ac44da90f].
3. **Traffic source investigation** → Referrer analysis and user session tracking *(via Web proxy logs, mobile device telemetry)* → Correlate Discovery feed referrers (google.com) with notification permission grant events within 2 minutes [650f901ac44da90f].
4. **Push notification behavior post-subscription** → OS-level notification capture and domain correlation *(via Mobile EDR, browser extension telemetry)* → Record notification content, delivery frequency, icon metadata vs sending domain mismatch patterns [650f901ac44da90f].
5. **JavaScript analysis on actor domains** → Page source code and script inspection *(via Browser dev tools, automated JavaScript analysis)* → Identify tab rotation algorithms, `target='_blank'` button attributes, domain cycling patterns in inactive tabs [650f901ac44da90f].
6. **Ad creative forensics** → Media analysis of advertisements *(via Ad network data, visual similarity clustering)* → Detect deepfake artifacts in celebrity/medical professional endorsements, trace ad distribution beyond primary domain cluster [650f901ac44da90f].
7. **Notification permission timeline** → Correlate notification grants with subsequent multi-domain traversal *(via Browser telemetry, device timeline analysis)* → Calculate time between permission grant and first scareware notification delivery, map domain cycling frequency [650f901ac44da90f].

## Detection ideas
- **KQL (reconstructed)**: Detects rapid cycling through multiple domains with consistent referrer pattern. Requires network telemetry from endpoint or proxy. Tune TabCount and time window based on legitimate browsing patterns in your environment [650f901ac44da90f].
```kql
// Hunt for domains with JavaScript tab rotation behavior
let SuspiciousDomains = dynamic([/* populate from threat feed */]);
DeviceNetworkEvents
| where RemoteUrl has_any (SuspiciousDomains)
| summarize TabCount=dcount(RemoteUrl), UniqueReferers=dcount(Referer) by DeviceId, bin(TimeGenerated, 5m)
| where TabCount > 3 and UniqueReferers < 2
// Multiple different URLs from same domain cluster in short time with minimal referer variation
```
- **KQL (reconstructed)**: Correlates new push notification permissions with high-frequency domain traversal. Browser telemetry schema varies by vendor—adjust table and field names for Chrome, Edge, Safari. High FP from legitimate notification-heavy news sites; baseline first [650f901ac44da90f].
```kql
// Hunt for push notification subscriptions followed by rapid domain changes
BrowserNotifications
| where Action == "PermissionGranted" and NotificationType == "push"
| join kind=inner (
    DeviceNetworkEvents
    | where TimeGenerated > ago(1h)
    | summarize DomainCount=dcount(RemoteUrl) by DeviceId, bin(TimeGenerated, 10m)
    | where DomainCount > 5
) on DeviceId
| where datetime_diff('minute', DeviceNetworkEvents.TimeGenerated, BrowserNotifications.TimeGenerated) < 60
```
- **Heuristic (reconstructed)**: Behavioral profile combining multiple weak signals. Discovery feed referrer detection requires visibility into referrer headers at proxy or endpoint. Most effective when combined with content analysis of landing pages for AI-generated markers [650f901ac44da90f].
```heuristic
Flag domains appearing in Discovery feed referrers (google.com properties in Referer header) where: (1) notification permission API call within 2 seconds of page load, (2) HTML contains buttons with target='_blank' attribute, (3) same browser session shows >3 domain changes within known actor cluster in 10 minutes, (4) inactive tabs generate ad bid requests. Increase alert priority with AI-generated content markers (unrealistic financial/political claims, deepfake visual artifacts, synthetic image patterns).
```
- **Sigma (reconstructed)**: Browser telemetry schema is non-standard and vendor-specific. This rule assumes browser extension or EDR with notification API instrumentation. High FP rate from legitimate news sites; tune with domain reputation feed and time_since_page_load threshold [650f901ac44da90f].
```sigma
title: Suspicious Push Notification Permission Prompt on Page Load
status: experimental
description: Detects immediate push notification permission request upon landing from Discovery feed
logsource:
  category: browser_extension_telemetry
detection:
  selection:
    event_type: 'notification_permission_requested'
    referrer|contains: 'google.com'
    time_since_page_load: '<2'
  condition: selection
falsepositives:
  - Legitimate news sites with immediate notification prompts
level: medium
```
- **SQL query (reconstructed)**: For ad fraud telemetry platforms to identify domains generating excessive bid requests from background tabs. Threshold tuning required—legitimate content recommendation engines also generate background tab activity [650f901ac44da90f].
```sql
SELECT device_id, domain, COUNT(DISTINCT url) as unique_urls, COUNT(*) as total_requests
FROM ad_bid_requests
WHERE timestamp > NOW() - INTERVAL '7 days'
  AND referrer LIKE '%google.com%'
  AND tab_state = 'background'
GROUP BY device_id, domain
HAVING COUNT(DISTINCT url) > 5 AND COUNT(*) > 50
ORDER BY total_requests DESC
```

## Pitfalls
- Discovery feed abuse detection requires correlation: google.com referrer + immediate notification prompt + multi-domain cycling. Any single signal alone produces noise—Discovery feeds serve legitimate content, notification prompts are common, multi-tab browsing is normal [650f901ac44da90f].
- Push notification permissions are OS-level, persist across browser sessions, and bypass ad blockers. Standard web filtering does not catch scareware delivered via notifications after the initial permission grant—hunt in OS notification logs and browser notification metadata, not just web proxy [650f901ac44da90f].
- JavaScript tab rotation fingerprinting: look for `target='_blank'` button attributes combined with inactive tabs generating ad requests within 5-10 minutes. Legitimate sites use target='_blank' for external links, so pair with background tab bid request volume to reduce FP [650f901ac44da90f].
- AI-generated content detection patterns (unrealistic claims, synthetic visual artifacts) require NLP or image analysis in web proxy inspection. Static keyword lists break quickly—use content anomaly scoring (e.g., claim plausibility, image consistency) instead [650f901ac44da90f].
- False-positive baseline critical: news aggregators, content platforms, and legitimate publishers also use Discovery feeds, notification prompts, and multi-tab patterns. Differentiate by checking for deceptive button behavior (target='_blank' on non-link elements), icon/domain mismatches in notification metadata, and scareware content themes (legal threats, urgent financial actions) [650f901ac44da90f].
- When hunting notification icon/domain mismatches, compare notification icon source URL or embedded metadata against the registered sending domain in browser notification API logs. This requires OS-level notification telemetry or browser extension instrumentation, not just web traffic [650f901ac44da90f].
- Google deployed a fix to prevent low-quality manipulative content from appearing in Discovery feeds after being notified about Pushpaganda. Hunting this exact pattern may yield nothing in current traffic—instead, monitor for similar abuse of other content recommendation engines (Apple News, MSN, social media feeds) or shifts to progressive web app installations as alternative persistence [650f901ac44da90f].
- Notification permission prompts that block page content until granted are strong social engineering indicators. Hunt for pages where the main content div is hidden (CSS display:none or opacity:0) until notification permission is granted—this pattern differentiates malicious prompts from legitimate opt-ins [650f901ac44da90f].

## Sources
- 650f901ac44da90f-hunter: https://www.humansecurity.com/learn/resources/satori-threat-intelligence-alert-pushpaganda-manipulates-google-discovery-feeds-with-ai-generated-content-to-spread-malicious-notifications/
