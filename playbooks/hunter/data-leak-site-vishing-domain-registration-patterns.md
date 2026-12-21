---
agent: hunter
version: 1
updated: '2026-12-15'
last_confirmed: '2026-12-15'
sources: 1
claims: 45
single_source_claims: 32
uncited_claims: 13
confidence: low
from_proposal: 20261214-133715.json
---

# Data leak site tracking and vishing campaign correlation via domain registration patterns

## When it applies
- Voice phishing (vishing) campaigns where operators call targets while directing them to phishing pages to harvest credentials and MFA approvals in real-time [c4ed564253ff3bb5].
- Threat clusters using data leak sites (DLS) to publish stolen data for extortion, with victim appearance timing correlating to phishing infrastructure registration [c4ed564253ff3bb5].
- Domain registration pattern analysis revealing thematic evolution (legal-themed, help desk, support, claims) and timing relationships between registration and victim compromise [c4ed564253ff3bb5].
- Data leak site rebranding after law enforcement disruption, indicating actor continuity despite infrastructure changes [c4ed564253ff3bb5].

## Triage signals
- Voice phishing attacks reported where caller directs victim to phishing page during active phone call, socially engineering MFA approval [c4ed564253ff3bb5].
- Domain registration patterns with thematic names (legal-<target>.com, <target>-legal.com, <target>.legal) registered via specific registrars (NiceNIC, Spaceship, Tucows, NameSilo) on or within a day of campaign start [c4ed564253ff3bb5].
- Target organizations appearing on data leak sites 1-28 days after phishing infrastructure registration for same target [c4ed564253ff3bb5].
- Gap in data leak site publication activity following law enforcement action, then resumption on new DLS with overlapping victim lists [c4ed564253ff3bb5].
- Authentication attempts from or referred by recently registered themed domains (<90 days old) to identity providers (Okta, NetIQ) [c4ed564253ff3bb5].
- Successful authentication from first-time source IP followed by rapid access to multiple SaaS applications (≥3) within 30 minutes [c4ed564253ff3bb5].

## Investigation path
1. **Voice phishing attacks reported** → Track campaigns and correlate phishing infrastructure *(via Identity provider telemetry, Okta/similar logs)* → Cluster attacks by timing, target selection, domain themes, and authentication interception techniques; tag consistent clusters with tracking IDs (e.g., O-UNC-053) [c4ed564253ff3bb5].
2. **Phishing domains from clustered campaigns** → Analyze domain registration patterns *(via WHOIS data, domain registration records)* → Extract registration dates, registrars (NiceNIC, Spaceship, Tucows, NameSilo), and naming themes; O-UNC-053 used legal-themed domains (legal-<target>.com patterns) starting October 2026 after earlier help desk/support/claims themes; domains registered on or within a day of campaign start [c4ed564253ff3bb5].
3. **Target organizations from phishing campaigns** → Monitor data leak sites for victim appearance *(via ShinyHunters DLS, INCEPTION DLS, other DLS monitoring)* → Track when target names appear on DLS; correlate appearance timing with phishing infrastructure registration (1-28 day pattern observed for O-UNC-053 targets on ShinyHunters DLS March-September 2026) [c4ed564253ff3bb5].
4. **Data leak site publication pattern** → Track gaps in publication activity and site transitions *(via Dark web leak site monitoring)* → Note when DLS goes offline (ShinyHunters late September 2026 after arrests) and gap in publication (early September through early November 2026); correlate with known law enforcement actions or threat actor disruptions [c4ed564253ff3bb5].
5. **New data leak site emergence** → Compare victim listings on new site with known cluster targets *(via INCEPTION DLS monitoring starting November 16, 2026)* → Identify overlap between victims on new DLS and targets from prior cluster (O-UNC-053 targets appeared on INCEPTION site); timing gap and victim overlap suggest rebrand rather than new actor [c4ed564253ff3bb5].
6. **Phishing kit analysis** → Reverse engineer credential interception mechanism *(via Phishing page source analysis, proxy behavior testing)* → Determine what authentication flows are intercepted (Okta, NetIQ), how MFA is bypassed (social engineering push approvals, capturing OTP codes), and what filtering is applied (Cloudflare-proxied infrastructure routing non-targets to legitimate sites) [c4ed564253ff3bb5].
7. **Authentication log analysis** → Identify successful compromises and account takeover *(via Identity provider logs, SaaS application access logs)* → Look for successful authentications from first-time source IPs followed by rapid multi-app access within 30 minutes; correlate with vishing call timing if phone system logs available [c4ed564253ff3bb5].
8. **Domain theme evolution tracking** → Map thematic changes over campaign timeline *(via Historical domain registration analysis)* → Document progression: help desk/support/claims themes (earlier) → legal themes (October 2026+); anticipate next thematic rotation by monitoring for new patterns from same registrars [c4ed564253ff3bb5].

## Detection ideas
- **Query: Authentication from legal-themed domains (reconstructed)**: hunts for authentications originating from or referred by legal-themed domains. High FP if organization legitimately uses .legal TLD. Baseline legitimate legal department domains first. Evaded by switching to different thematic patterns (already seen with help desk, support, claims) [c4ed564253ff3bb5].
```query
# Hunt for authentication from domains matching legal-themed patterns
# Requires DNS logs or HTTP referrer in authentication logs
source_domain MATCHES "legal-.*\.com" OR source_domain MATCHES ".*-legal\.com" OR source_domain MATCHES ".*\.legal"
AND event_type = "authentication_attempt"
| stats count by source_domain, target_user, timestamp
| where count > 0
```
- **Query: Rapid domain registration for themed domains (reconstructed)**: proactive detection of newly registered themed domains from known registrars. Requires threat intel feed integration. Low FP rate but requires timely domain registration data. Adapt theme patterns based on observed evolution [c4ed564253ff3bb5].
```query
# Detect rapid domain registration for themed domains
# Requires domain registration feed or threat intel integration
domain_created_date >= now() - 1d
AND (domain MATCHES "legal-.*\.com" OR domain MATCHES ".*-legal\.com" OR domain MATCHES ".*\.legal" OR domain MATCHES ".*-support\.com" OR domain MATCHES "helpdesk-.*\.com" OR domain MATCHES ".*-claims\.com")
AND registrar IN ("NiceNIC", "Spaceship", "Tucows", "NameSilo")
| stats count by domain, registrar, created_date
```
- **Query: Account takeover pattern detection (reconstructed)**: detects successful authentication from new IP followed by access to multiple SaaS apps within 30 minutes. Tune threshold for environment. FP from legitimate users traveling or using VPN [c4ed564253ff3bb5].
```query
# Detect authentication followed by rapid data access across SaaS apps
# Requires Okta or identity provider logs with app access events
event_type = "user.session.start" 
| join user, timestamp (event_type = "app.access" AND timestamp <= session_start + 30m)
| stats dc(app_name) as unique_apps by user, source_ip, session_start
| where unique_apps >= 3 AND first_time_source_ip = true
```
- **Query: MFA approval during active phone call (reconstructed)**: requires integration between authentication system and phone/VoIP logs. Detects MFA approval during active inbound call, characteristic of vishing. Low volume but high fidelity if phone data available [c4ed564253ff3bb5].
```query
# Detect MFA push approval during active phone call window
# Requires correlation of authentication logs with phone system logs (if available)
event_type = "mfa.push.approved"
| join user, timestamp (phone_call_active = true AND call_duration > 60s)
| where time_diff(mfa_approval_time, call_start_time) < call_duration
| stats count by user, source_ip, mfa_approval_time
```
- **Sigma: Legal-themed phishing domain access (reconstructed)**: proxy log detection for access to legal-themed domains. Must maintain whitelist of legitimate legal services. Evaded by switching to different thematic patterns [c4ed564253ff3bb5].
```sigma
title: O-UNC-053 Legal-Themed Phishing Domain Access
status: experimental
description: Detects authentication or web access to legal-themed domains associated with vishing campaigns
logsource:
    category: proxy
detection:
    selection:
        c-uri|contains:
            - 'legal-'
            - '-legal.com'
            - '.legal'
    filter_legitimate:
        c-uri|contains:
            - 'legalzoom.com'
            - 'legal.com'
            - 'legaldepartment.internal'
    condition: selection and not filter_legitimate
falsepositives:
    - Legitimate legal service providers using similar naming
    - Internal legal department portals
level: high
```
- **Heuristic: Thematic domain monitoring with authentication correlation (reconstructed)**: behavioral heuristic combining domain monitoring with authentication telemetry. Requires maintaining list of company names to monitor. Very low FP for targeted detection. Adapt theme list based on observed evolution [c4ed564253ff3bb5].
```heuristic
Monitor for domains matching patterns: <theme>-<company_name>.com, <company_name>-<theme>.com, <company_name>.<theme> where:
- theme in ["legal", "helpdesk", "support", "claims", "service", "portal"]
- company_name matches your organization or partner names
Alert on:
1. Registration within 24 hours via NiceNIC, Spaceship, Tucows, NameSilo
2. Authentication attempts within 7 days of registration
3. First-time source IP combined with multi-app access within 30 minutes
```

## Pitfalls
- Domain registration timing is a leading indicator for vishing campaigns: O-UNC-053 registers themed domains on or within a day of campaign start. Monitor for newly registered domains via known registrars (NiceNIC, Spaceship, Tucows, NameSilo) with thematic patterns (legal-<target>.com, <target>-legal.com); baseline legitimate legal department domains before alerting [c4ed564253ff3bb5].
- Data leak site victim appearance timing creates detection windows: O-UNC-053 victims appeared on ShinyHunters DLS 1-28 days after phishing infrastructure registration. When a target receives vishing attempts, proactively monitor DLS for 30 days post-incident to catch stolen data before public release; this window enables early containment and notification [c4ed564253ff3bb5].
- Thematic domain patterns evolve to evade detection: O-UNC-053 shifted from help desk/support/claims themes to legal themes in October 2026. Build detection regex flexibly to catch pattern variations; create alerting for ANY newly registered <org_name>-prefixed domain regardless of theme, then investigate context [c4ed564253ff3bb5].
- Data leak site rebranding after law enforcement action indicates actor continuity: track gaps in DLS publication (ShinyHunters offline late September 2026, gap until early November) and compare victim lists on new sites (INCEPTION starting November 16, 2026). Victim overlap between old and new DLS strongly suggests rebrand rather than new actor; maintain historical victim tracking across site transitions [c4ed564253ff3bb5].
- Phishing kits that filter traffic by forwarding non-targets to legitimate auth infrastructure evade sandbox detection: O-UNC-053 kit uses Cloudflare to route non-targets to real Okta/NetIQ sign-in. Test detections against filtered kits by simulating target-specific conditions or look for behavioral patterns post-authentication (data exfiltration, rapid app access) rather than phishing page characteristics alone [c4ed564253ff3bb5].
- Voice phishing effectiveness comes from real-time social engineering during authentication: detect by correlating MFA approvals with active phone calls (requires phone system log integration) or look for first-time source IPs followed by rapid multi-app access within 30 minutes. Without phone logs, the rapid app access pattern (≥3 apps in 30 min from new IP) has acceptable signal-to-noise [c4ed564253ff3bb5].
- Phishing-resistant MFA (passkeys, Okta FastPass, FIDO2) blocks vishing-based MFA interception: prioritize detection where phishing-resistant methods aren't deployed. Hunt for accounts still using SMS/OTP/push in high-value applications as priority targets; these are the accounts vishing campaigns can compromise [c4ed564253ff3bb5].
- Cloudflare-proxied phishing infrastructure hides origin but creates detectable pattern: legitimate auth flow for non-targets, phishing content for targets. Collaborate with Cloudflare abuse team and monitor for domains with split behavior based on User-Agent or source IP; this filtering behavior is characteristic of sophisticated phishing kits [c4ed564253ff3bb5].

## Sources
- c4ed564253ff3bb5-hunter: https://thehackernews.com/2026/11/okta-links-shinyhunters-associated.html
