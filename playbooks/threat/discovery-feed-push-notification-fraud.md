---
agent: threat
version: 1
updated: '2026-12-15'
last_confirmed: '2026-12-15'
sources: 1
claims: 81
single_source_claims: 21
uncited_claims: 60
confidence: low
from_proposal: 20261122-020248.json
---

# Google Discovery feed manipulation for push notification subscription fraud and ad fraud

## When it applies
- Mobile ad fraud investigations showing high bid volumes from Android or Chrome users with Discovery feed referrers.
- Push notification abuse campaigns where notifications deliver scareware, fake legal threats, or financial scams unrelated to the subscription source.
- SEO manipulation or content recommendation abuse at scale (millions of bid requests per week from a domain cluster).
- Deepfake-laden advertisements appearing across unrelated domains or ad networks.

## Triage signals
- Bid request volumes exceeding 1M per day from individual domains where primary referrer is Google Discovery feed properties (android.app.homepage, chrome://newtab, Google Discover). [650f901ac44da90f]
- Immediate push notification subscription prompts on landing pages, especially when the subscription flow bypasses user intent signals (no content interaction before prompt). [650f901ac44da90f]
- Push notification icons and content that do not match the originating domain metadata (e.g., notifications claiming to be from police, IRS, or family members but originating from unrelated domains). [650f901ac44da90f]
- Session telemetry showing target='_blank' redirects followed by background tab rotation behavior (original tab cycles through multiple actor-owned domains while inactive). [650f901ac44da90f]
- Content with AI-generation hallmarks: sensationalist financial headlines ("$[amount] IRS Deposit Approved"), unrealistic tech specs ("[low price] smartphone with [unrealistic specs]MP camera"), political clickbait, combined with domain age <90 days. [650f901ac44da90f]
- Deepfake videos and images in ads featuring celebrities or fake medical professionals, appearing across multiple unrelated domains. [650f901ac44da90f]

## Investigation path
1. **When you detect invalid traffic spikes with high bid volumes, pivot to referrer analysis first.** Query bid request logs for Referer header values. Look for patterns like:
   - `com.google.android.googlequicksearchbox` (Android home screen Discovery feed)
   - `chrome://newtab` or blank Chrome tab
   - `https://www.google.com/discover`
   If >50% of traffic from a domain cluster originates from Discovery feed properties, suspect feed manipulation. In the Pushpaganda case, 240 million bid requests in 7 days came primarily from Discovery feeds. [650f901ac44da90f]

2. **Analyze the content that appeared in Discovery feeds.** Scrape or archive the articles/pages. Check for:
   - AI-generated text: sensationalist headlines, grammatical patterns indicating machine generation, factual impossibilities (e.g., "$8000 IRS deposit approved for all citizens", "$99 smartphone with 300MP camera")
   - Image artifacts: AI image generation signatures (distorted hands, inconsistent lighting, facial anomalies)
   - Domain clustering: multiple domains publishing similar content with slight variations
   - Publication velocity: if 113 domains published hundreds of articles in a short period, suspect automation
   Build a corpus of these articles to train classifiers for early detection of new domains. [650f901ac44da90f]

3. **Reconstruct the user journey from Discovery feed to notification subscription.** Instrument browser sessions or use urlscan.io/sandbox to replay:
   - User clicks Discovery feed article
   - Redirect chain to actor-controlled domain
   - Immediate push notification permission prompt on landing
   - User clicks 'Allow' on browser notification permission
   - OS-level push notification subscription is created (this bypasses ad blockers)
   This flow is the core of the fraud; the notification subscription is the persistence mechanism. [650f901ac44da90f]

4. **Analyze push notification content delivered after subscription.** Collect notifications from subscribed devices or from telemetry if instrumented. Check for:
   - Scareware content: fake arrest warrants, false legal threats, missed calls from "Mom", fake bank deposit alerts
   - Notification icon vs. domain mismatch: icon shows police badge but domain is unrelated clickbait site
   - Redirection targets: where do notifications lead when clicked? (Often gift card scams, fake tech support, financial fraud pages)
   The notification content reveals the monetization strategy and targeting geography (e.g., IRS-themed notifications target US users). [650f901ac44da90f]

5. **Trace the JavaScript tab rotation mechanism.** Analyze page JavaScript for:
   - Buttons with deceptive labels ("Apply Now", "Claim Now", "Join WhatsApp") that execute `target='_blank'` redirects
   - Background tab rotation algorithms that cycle the original tab through additional actor-owned pages
   - Measure dwell time per URL in background tabs: if a tab changes URLs every few seconds without user interaction, it's automated rotation
   This generates additional ad impressions (ad fraud) beyond the initial visit. [650f901ac44da90f]

6. **Correlate deepfake ad creative across the campaign.** If deepfake videos/images appear in ads on the actor domains:
   - Extract frames and compute perceptual hashes (pHash, dHash) or video fingerprints
   - Search for the same creative across other domains, ad networks, and campaigns via reverse image search, TinEye, or ad transparency tools (Google Ads Transparency Center, Meta Ad Library)
   - If the same deepfake appears across unrelated domains, it's either a shared resource or a service offering. Pivot on the creative to find the broader campaign or supplier. [650f901ac44da90f]

7. **Cluster the domain infrastructure.** Collect WHOIS, DNS, certificate, hosting, and JARM/JA4 data for all 113 observed domains (or as many as available). Look for:
   - Shared registrar or registrant patterns
   - Common nameservers or hosting providers
   - Certificate issuer, serial number, or subject/SAN overlap
   - Creation date clustering (many domains registered within days of each other)
   - Favicon hashes, HTTP header fingerprints, or page structure similarities
   These pivots enable proactive hunting: when you find one domain, predict and block siblings before they generate significant invalid traffic. [650f901ac44da90f]

8. **Coordinate with Google to confirm and remediate Discovery feed placement.** Share:
   - Domain list
   - Referrer patterns
   - Content samples
   - Bid request telemetry showing volume spikes correlated with Discovery feed referrers
   Google confirmed deployment of a fix to prevent low-quality manipulative content from appearing in Discovery feeds after coordination in the Pushpaganda case. Platform coordination is essential for takedown. [650f901ac44da90f]

9. **Track geographic expansion and targeting shifts.** In Pushpaganda, the campaign began targeting India, then expanded to Australia and the US. Monitor:
   - Geographic distribution of bid requests over time
   - Language and currency in content (INR vs USD vs AUD)
   - Notification content themes (IRS for US, ATO for Australia, etc.)
   This reveals the actor's targeting strategy and enables predictive alerting for new regions. [650f901ac44da90f]

## Detection ideas
- **Bid volume + referrer pattern:** Alert on domains generating >1M bid requests/day where >50% of referrers are Google Discovery feed properties (android home screen, chrome://newtab, google.com/discover). [650f901ac44da90f]
- **Immediate notification prompt:** Flag domains that trigger push notification permission prompts within 5 seconds of landing, with no prior user interaction (scroll, click). [650f901ac44da90f]
- **Icon/domain mismatch:** Monitor OS-level push notification APIs for subscriptions where notification icon metadata or sender name does not match the originating domain's branding. [650f901ac44da90f]
- **Tab rotation behavior:** Detect sessions that open multiple tabs via target='_blank' where the original tab generates ad requests with changing URLs (>5 unique URLs in <5 minutes) while inactive/backgrounded. Use browser instrumentation or JavaScript telemetry to measure dwell time per URL. [650f901ac44da90f]
- **AI-generated content patterns:** Build regex or NLP classifiers for sensationalist headlines: `$\d{3,5} (IRS|ATO|CRA) (deposit|refund) approved`, `$\d{2,3} (smartphone|laptop) with \d{2,3}MP (camera|display)`, `(Government|Police) (alert|warning|notice)`. Flag domains publishing >10 articles matching these patterns in <7 days. [650f901ac44da90f]
- **Domain age + publication velocity:** Alert on domains <90 days old publishing >50 articles in <14 days, especially when combined with Discovery feed referrers and notification subscription prompts. [650f901ac44da90f]
- **Deepfake creative reuse:** When deepfake content is detected in ads, compute perceptual hashes and search for reuse across other domains/campaigns. Alert when the same creative appears on 3+ unrelated domains. [650f901ac44da90f]

## Response checks
- Coordinate with Google via ad fraud reporting channels and provide domain lists, referrer telemetry, content samples, and bid volume data to enable Discovery feed filtering.
- Block actor-controlled domains at the ad exchange or SSP level to prevent bid request generation.
- For users who subscribed to notifications: push browser updates or admin policies that revoke notification permissions for known malicious domains. (Chrome/Edge: push GPO or MDM policy; Safari: cannot revoke remotely but educate users to manually unsubscribe.)
- Share domain and infrastructure indicators with industry partners (TAG, ad fraud consortia) to enable coordinated blocking.
- If deepfake creative is identified, report to ad networks and platforms for creative-level blocking (prevents reuse even if domains change).
- Implement content-level filtering: train ML models on the corpus of AI-generated lure content to proactively flag new domains before they scale.
- Monitor for geographic expansion: if the campaign initially targeted India, set alerts for similar patterns (AI content + Discovery referrers + notification prompts) in adjacent markets (Southeast Asia, Australia, US).

## Pitfalls
- **Push notification abuse bypasses traditional ad fraud detection because notifications are OS-level.** Ad blockers, browser extensions, and network filters do not block push notifications once subscribed. Detection must occur at the subscription point (immediate prompt on landing) or via notification metadata analysis (icon/domain mismatch). [650f901ac44da90f]
- **Discovery feed placements may be paid promotion or SEO manipulation.** The Pushpaganda report states uncertainty on the mechanism. Do not assume purely organic reach; consider both advanced SEO (manipulating Google's recommendation algorithm) and paid placement (buying Discovery feed ads). Investigate both vectors. [650f901ac44da90f]
- **The 113-domain list was shared with Google but not published.** Downstream investigators lack direct indicators. When encountering similar patterns, build your own domain corpus via bid request clustering and content scraping. [650f901ac44da90f]
- **AI-generated content detection has false positives.** Sensationalist headlines alone are not definitive proof. Correlate with domain age, publication velocity, referrer patterns, and notification behavior for higher confidence. [650f901ac44da90f]
- **Deepfake ads may originate from separate actors.** The report notes deepfake content appeared on Pushpaganda domains but does not confirm the same actor created the deepfakes. Treat deepfake creative as potentially shared infrastructure (purchased from a service) unless code or payment overlap proves same-actor operation. [650f901ac44da90f]
- **Tab rotation fraud requires client-side instrumentation.** Server-side logs (bid requests, impressions) will show the ad loads but not the mechanism. Use browser telemetry or sandbox replays to reconstruct the JavaScript behavior. [650f901ac44da90f]
- **Normal user behavior includes multi-tab browsing.** Establish baselines per user cohort (e.g., mobile users open fewer tabs than desktop) before flagging rotation. The KQL example in sources uses 5 tabs in 5 minutes as a threshold; adjust based on your environment. [650f901ac44da90f]

## Open questions
- Were the Discovery feed placements achieved through paid promotion, SEO manipulation, or a combination of both?
- What specific AI models or tools did actors use for content and image generation?
- What was the full domain generation or registration pattern? (Registrar, nameserver, certificate overlap for proactive hunting.)
- What percentage of users who clicked 'Allow' on push notifications subsequently engaged with scareware notifications?
- What are the final monetization endpoints for scareware notifications (gift card scams, fake tech support, financial fraud pages, affiliate payouts)?
- Did the deepfake ads originate from the Pushpaganda actors, or were they purchased from a separate deepfake-as-a-service operation?
- What was the conversion rate from Discovery feed click → notification subscription → notification click → monetization action?
- Which ad exchanges and SSPs carried the majority of the invalid traffic?

## Sources
- 650f901ac44da90f-threat: https://www.humansecurity.com/learn/resources/satori-threat-intelligence-alert-pushpaganda-manipulates-google-discovery-feeds-with-ai-generated-content-to-spread-malicious-notifications/