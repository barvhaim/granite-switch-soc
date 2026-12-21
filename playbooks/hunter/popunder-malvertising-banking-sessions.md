---
agent: hunter
version: 1
updated: '2026-12-15'
last_confirmed: '2026-12-15'
sources: 1
claims: 41
single_source_claims: 33
uncited_claims: 8
confidence: low
from_proposal: 20261130-041836.json
---

# Popunder malvertising targeting active banking sessions via brand impersonation and WordPress infrastructure

## When it applies
- High-volume (>100 events/week) connections to domains on abuse TLDs (.click, .top, .xyz, .loan) appearing in browser telemetry during active banking sessions, but no web-inject signatures triggered [5e23d6634a930f16].
- Brand impersonation domains with reduplicated names (e.g., upsups.click impersonating UPS) or typosquats serving adult content, gambling, or scam advertisements [5e23d6634a930f16].
- WordPress sites with custom themes named 'popunder-theme', 'adserv-theme', 'redirect-theme' or similar, exposing REST API endpoints for ad units (/wp-json/wp/v2/popunder, /wp-json/wp/v2/native, /wp-json/wp/v2/m18-ads) [5e23d6634a930f16].
- Browser extension telemetry (Trusteer, Kaspersky, enterprise browser security tools) flagging domains as 'clean' but showing high event counts reaching users at financial institutions [5e23d6634a930f16].

## Triage signals
- Domain structure: brand name + brand name + abuse TLD (e.g., upsups.click, paypalpal.top, amazonzon.xyz). Page title matches brand name exactly but content is placeholder or 'COMING SOON' [5e23d6634a930f16].
- Browser telemetry: event_type=navigation with context=banking_session metadata, destination domain on .click/.top/.xyz/.loan TLD, label=clean (no inject detected), event count >100 in 7 days per domain [5e23d6634a930f16].
- WordPress indicators: HTTP response headers contain 'X-Powered-By: WordPress', custom theme names in HTML source or REST API responses, Brazilian Portuguese locale (pt_BR) in error messages, America/Sao_Paulo timezone in Date headers [5e23d6634a930f16].
- REST API enumeration via /wp-json/wp/v2/ shows custom post types with names like 'popunder', 'native', 'm18-ads', 'adult-ads', 'gambling', 'scam' containing destination URLs to adult content, gambling, or fake prize sites [5e23d6634a930f16].
- Cloudflare-proxied infrastructure: all ports (80/443/8080/8443) return Cloudflare headers, origin IP masked, custom version headers present (e.g., 'version: MS26072801') [5e23d6634a930f16].
- Webhook endpoints in WordPress configuration for tracking or logging user interactions [5e23d6634a930f16].

## Investigation path (ordered)
1. **Domain flagged in banking session telemetry**: extract domain, event count, affected users, session context (which bank/financial site), and timeframe from browser extension telemetry or proxy logs [5e23d6634a930f16].
2. **Domain structural analysis**: parse domain name for brand impersonation patterns (reduplicated names, typosquats), check TLD against abuse registries (.click, .top, .xyz, .loan high-abuse; .com/.net lower risk), query WHOIS for registration date (newly registered <90 days is higher risk), registrar (discount/privacy registrars common for abuse) [5e23d6634a930f16].
3. **Live HTTP reconnaissance**: connect to domain over HTTP/HTTPS, capture response headers (X-Powered-By, Server, custom version headers), page title, HTML source. Record Cloudflare presence (CF-RAY header, Cloudflare error pages). Check for WordPress indicators: wp-content, wp-includes, wp-json in HTML or response headers [5e23d6634a930f16].
4. **WordPress REST API enumeration**: if WordPress confirmed, query /wp-json/wp/v2/ endpoint to list post types. Look for custom post types beyond default (posts, pages, media): 'popunder', 'native', 'ads', 'm18', 'adult', 'gambling'. For each custom type, fetch samples via /wp-json/wp/v2/<type>/ and extract destination URLs, ad unit titles, creation dates [5e23d6634a930f16].
5. **Theme and plugin fingerprinting**: extract theme name from HTML source (<link> tags with /wp-content/themes/<name>/) or REST API responses. Search for theme names matching /popunder|adserv|redirect|malvertising/ regex. Query plugin list if exposed via REST API or HTML comments [5e23d6634a930f16].
6. **Destination URL analysis**: from REST API ad units, extract all destination domains. Categorize by content type (adult, gambling, tech support scam, fake prize, survey fraud). Check destination domains for shared infrastructure (IP, nameserver, registrar) with popunder domain [5e23d6634a930f16].
7. **Operational timeline**: find earliest WordPress post creation date via REST API (sort by ID ascending, check 'date' field). Record when infrastructure became operational. Correlate with browser telemetry: when did first events appear, how quickly did volume ramp [5e23d6634a930f16].
8. **Victim scoping**: in browser telemetry, count unique users reaching the domain, map their session context (which banks/financial sites), correlate with geography (which countries, cities). Check if targeting is specific (single bank, single country) or opportunistic (all banking sessions globally) [5e23d6634a930f16].
9. **Monetization model assessment**: look for affiliate tracking parameters in destination URLs (utm_source, aff_id, ref), webhook endpoints in WordPress config (tracking scripts), or JavaScript on popunder domain that fingerprints users. Determine if monetization is CPA (cost per action), affiliate commissions, or direct malware payload delivery [5e23d6634a930f16].
10. **Infrastructure pivot**: query passive DNS for other domains on same IP (pre-Cloudflare), same nameserver, same registrant email/org. Check for version header values (e.g., MS26072801) in passive scan databases (Shodan, Censys) to find other sites with same custom header [5e23d6634a930f16].

## Detection ideas
- **Sigma: WordPress popunder theme access during banking session (high confidence, from card)**: requires browser telemetry with session context. FP: legitimate advertising partners serving ads during banking (rare, baseline first) [5e23d6634a930f16].
```sigma
title: WordPress Popunder Theme Access During Banking Session
status: experimental
description: Detects access to WordPress popunder-theme infrastructure during active banking sessions
logsource:
  product: browser_extension
  category: web_navigation
detection:
  selection_wordpress:
    - http_response_headers|contains: 'popunder-theme'
    - url|contains: '/wp-json/wp/v2/popunder'
    - url|contains: '/wp-json/wp/v2/native'
    - url|contains: '/wp-json/wp/v2/m18-ads'
  selection_banking:
    session_context|contains:
      - 'banking'
      - 'finance'
      - 'retail_banking'
  condition: selection_wordpress and selection_banking
falsepositives:
  - Legitimate advertising platforms (baseline known-good ad partners)
level: high
```
- **KQL: High-volume abuse-TLD domains during banking sessions (medium confidence, reconstructed)**: hunts for >100 events in 7 days on abuse TLDs during banking sessions. Tune event threshold and timeframe based on environment. FP: legitimate services on .click/.top (some CDN, URL shorteners); exclude known-good domains [5e23d6634a930f16].
```kql
let timeframe = 7d;
let event_threshold = 100;
let banking_domains = dynamic(['absa.co.za', 'bancodelbajio.com.mx', 'chase.com', 'wellsfargo.com', 'barclays.co.uk']);
let abuse_tlds = dynamic(['.click', '.top', '.xyz', '.loan', '.win', '.gq', '.ml', '.tk']);
BrowserTelemetry
| where TimeGenerated > ago(timeframe)
| extend CurrentHost = tostring(parse_url(CurrentUrl).Host)
| extend ReferrerHost = tostring(parse_url(ReferrerUrl).Host)
| where ReferrerHost in~ (banking_domains) or CurrentHost in~ (banking_domains)
| extend IsBankingSession = iff(ReferrerHost in~ (banking_domains) or CurrentHost in~ (banking_domains), true, false)
| where IsBankingSession == true
| extend CurrentTLD = extract(@"(\\.click|\\.top|\\.xyz|\\.loan|\\.win|\\.gq|\\.ml|\\.tk)$", 1, CurrentHost)
| where isnotempty(CurrentTLD)
| summarize EventCount=count(), UniqueUsers=dcount(UserId), FirstSeen=min(TimeGenerated), LastSeen=max(TimeGenerated) by CurrentHost, CurrentTLD
| where EventCount > event_threshold
| order by EventCount desc
```
- **YARA: WordPress popunder-theme infrastructure HTTP response (medium confidence, reconstructed)**: targets HTTP response bodies or HTML source. Useful for proxy log scanning or web crawl corpus analysis [5e23d6634a930f16].
```yara
rule WordPress_Popunder_Infrastructure {
    meta:
        description = "Detects WordPress popunder-theme infrastructure in HTTP responses"
        author = "Hunter Specialist"
        date = "2026-11-06"
        confidence = "medium"
    strings:
        $wp_theme = "popunder-theme" nocase ascii wide
        $wp_api_popunder = "/wp-json/wp/v2/popunder" nocase ascii
        $wp_api_native = "/wp-json/wp/v2/native" nocase ascii
        $wp_api_m18 = "/wp-json/wp/v2/m18-ads" nocase ascii
        $wp_api_adult = "/wp-json/wp/v2/adult" nocase ascii
        $version_header = /version:\s*MS\d{8}/ nocase ascii
        $br_locale = "pt_BR" nocase ascii
        $sao_paulo_tz = "America/Sao_Paulo" nocase ascii
    condition:
        $wp_theme or (2 of ($wp_api_*)) or ($version_header and ($br_locale or $sao_paulo_tz))
}
```
- **Heuristic: Brand impersonation on abuse TLD (low-to-medium confidence, reconstructed)**: lexical analysis of domain names. High FP for legitimate services; use as enrichment, not primary alert [5e23d6634a930f16].
```heuristic
Flag domains matching pattern: [brand_name][brand_name].[abuse_tld] OR [brand_name][typo].[abuse_tld], where brand_name is in list of top 500 brands (UPS, FedEx, PayPal, Amazon, Microsoft, etc.), abuse_tld is .click/.top/.xyz/.loan/.win/.gq/.ml/.tk, AND page title exactly matches brand_name, AND domain registration date is <90 days. Cross-reference with internal telemetry: alert only if >10 internal users reached domain in past 7 days.
```
- **Suricata: WordPress REST API popunder endpoint access (medium confidence, reconstructed)**: network-based detection. FP: legitimate WordPress sites with custom post types named 'popunder' (very rare) [5e23d6634a930f16].
```suricata
alert http any any -> any any (msg:"WordPress Popunder REST API Access"; flow:established,to_server; http.uri; content:"/wp-json/wp/v2/"; http.uri; pcre:"/\\/(popunder|native|m18-ads|adult-ads)"; reference:url,github.com/your-org/threat-intel; classtype:trojan-activity; sid:9000020; rev:1;)
alert http any any -> any any (msg:"Brand Impersonation Domain on Abuse TLD"; flow:established,to_server; http.host; pcre:"/^(ups|fedex|paypal|amazon|dhl)(ups|fedex|paypal|amazon|dhl)?\\.(click|top|xyz|loan)$/i"; reference:url,github.com/your-org/threat-intel; classtype:trojan-activity; sid:9000021; rev:1;)
```

## Pitfalls
- Popunder/redirect malvertising during banking sessions often appears in telemetry as 'clean' (no web-inject signature match) with high event counts—do not dismiss high-volume clean events during financial sessions. Query for event_type=navigation + context=banking + destination TLD in (.click, .top, .xyz) even when label=clean [5e23d6634a930f16].
- WordPress REST API enumeration (/wp-json/wp/v2/) is a low-cost, high-value reconnaissance step for identifying purpose-built malvertising platforms. Check for custom post types beyond WordPress defaults (posts, pages, media); names like 'popunder', 'native', 'm18', 'ads', 'adult' are red flags. Automate this check in threat intel pipelines [5e23d6634a930f16].
- Cloudflare-proxied infrastructure hides origin IPs; focus detection on HTTP response metadata (custom headers like 'version: MS26072801'), WordPress theme names in HTML, REST API patterns, and content categorization (adult, gambling, scam). Do not rely on IP-based blocking alone [5e23d6634a930f16].
- Brazilian Portuguese locale (pt_BR) + America/Sao_Paulo timezone in WordPress installations targeting non-Brazilian banks (South Africa, Mexico, global) is an operator/infrastructure geographic mismatch worth tracking. Pivot on this: query Shodan/Censys for WordPress sites with pt_BR locale AND custom popunder/native post types to find related infrastructure [5e23d6634a930f16].
- Session context telemetry (which banking site was active when user reached popunder domain) is critical for distinguishing targeted malvertising from general web traffic. Ensure browser security extensions or proxies log Referrer URL or session labels (banking, finance, retail) for correlation. Without this, popunder detection is too noisy [5e23d6634a930f16].
- Brand impersonation detection via reduplicated names (upsups, paypalpal) or typosquats combined with abuse TLDs is a structural heuristic with manageable FP when you also check: (1) page title exactly matches brand name, (2) domain age <90 days, (3) >10 internal users reached it. Legitimate services rarely use reduplicated brand names on .click/.top [5e23d6634a930f16].
- Monetization model assessment (CPA, affiliate, malware delivery) informs response priority. Pure affiliate popunders (adult content, gambling) are lower severity than popunders leading to credential phishing or malware. Check destination URLs: if they lead to fake login pages or executable downloads, escalate. If they lead to adult content or gambling sites with affiliate parameters, treat as policy violation + brand risk [5e23d6634a930f16].
- When browser telemetry shows high event counts but no detections, the infrastructure may be pivoting from pure malvertising to credential harvesting or malware delivery. Monitor destination URL content categories over time: if adult/gambling shifts to fake tech support or phishing, re-escalate [5e23d6634a930f16].

## Sources
- 5e23d6634a930f16-hunter: case:Web-Injects/upsups.click/investigation_report.md
