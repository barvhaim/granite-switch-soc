---
agent: hunter
version: 1
updated: '2026-12-15'
last_confirmed: '2026-12-15'
sources: 1
claims: 54
single_source_claims: 40
uncited_claims: 14
confidence: low
from_proposal: 20261214-170533.json
---

# Holiday shopping threat infrastructure: domain registration, infostealer logs, underground services, payment skimming

## When it applies
- Seasonal campaigns (holiday shopping, Black Friday/Cyber Monday, back-to-school) where threat actors pre-register malicious domains and prepare credential theft/payment fraud infrastructure 60-90 days before peak shopping periods [7e3e6c626d508232].
- Investigation of e-commerce platform compromises, payment skimming, or large-scale credential stuffing incidents with temporal correlation to shopping seasons [7e3e6c626d508232].
- Proactive threat hunting for newly registered domains impersonating carriers, retailers, or e-commerce platforms during pre-holiday periods [7e3e6c626d508232].

## Triage signals
- Bulk registration of domains (100+) containing holiday, shopping, carrier, or retail brand keywords within 60-90 day window before peak shopping dates [7e3e6c626d508232].
- Domain registration patterns showing 35% containing parcel/delivery/shipping terms vs 1.64% Black Friday terms—tactical shift toward delivery-themed lures [7e3e6c626d508232].
- Infostealer marketplace listings offering logs filtered by e-commerce platform (Amazon, eBay, AliExpress) with session cookie presence, priced by platform popularity [7e3e6c626d508232].
- Underground service advertisements for bulk email/SMS spoofing, automated payment card checking, fraudulent refund services, or access to storefronts (OpenCart, Magento) for JavaScript injection [7e3e6c626d508232].
- JavaScript modifications to checkout paths (/checkout, /payment, /cart) on e-commerce sites, especially from non-CI/CD sources or during pre-holiday deployment freezes [7e3e6c626d508232].
- Authentication spikes from anomalous geolocations with session cookie-based authentication (no password entry), indicating stolen credential reuse [7e3e6c626d508232].
- Clusters of small-value payment attempts (<$5) from same source followed by larger transactions—card testing followed by fraud [7e3e6c626d508232].

## Investigation path
1. **60-90 days before peak shopping season** → Domain registration monitoring and classification *(via Newly registered domain feeds with keyword filtering)* → Query for domains registered in target timeframe containing holiday/shopping/delivery/carrier/brand keywords; classify as malicious based on lookalike patterns, hosting on bulletproof/anonymous infrastructure, or landing page content analysis [7e3e6c626d508232].
2. **Malicious domain corpus from step 1** → Live domain inspection for content analysis *(via HTTP crawling and HTML parsing)* → Visit registered domains to identify fake delivery redelivery-fee pages impersonating USPS/UPS/FedEx/DHL, fraudulent storefronts copying major retailer branding (Walmart, Target), or payment capture forms [7e3e6c626d508232].
3. **Major e-commerce platforms (Amazon, eBay, AliExpress)** → Infostealer log collection and underground marketplace monitoring *(via Dark web forum scraping and marketplace data feeds)* → Collect infostealer log marketplace listings; filter for logs tagged with e-commerce platforms, session cookie presence, and pricing patterns. Quantify volume per platform (example: 1.49M Amazon logs out of 1.72M total) [7e3e6c626d508232].
4. **Underground marketplace listings** → Catalog criminal service offerings *(via Dark web and forum monitoring)* → Document services advertised: bulk email/SMS sending, caller ID/SMS spoofing, automated payment card checkers, fraudulent refund services, OpenCart storefront access for JavaScript injection, AI-assisted localization of scam content [7e3e6c626d508232].
5. **E-commerce platform security advisories** → Vulnerability exploitation tracking *(via Vendor security bulletins and exploit monitoring)* → Correlate confirmed exploitation of e-commerce platform CVEs (OpenCart, Magento, WooCommerce) with timing of malicious domain registrations and underground access sales [7e3e6c626d508232].
6. **Customer authentication logs and payment processing logs** → Session hijacking and payment fraud detection *(via IdP logs, payment gateway logs, web application logs)* → Hunt for cookie-based authentications from anomalous geolocations, authentication spikes without password entry, card testing patterns (multiple small transactions <$5), and transaction velocity anomalies [7e3e6c626d508232].
7. **Web server file integrity and deployment logs** → JavaScript injection artifact detection *(via File integrity monitoring, CI/CD logs, web application firewall logs)* → Identify unauthorized modifications to /checkout, /payment, /cart JavaScript files, especially modifications from non-deployment sources or during change freeze periods [7e3e6c626d508232].

## Detection ideas
- **Query (reconstructed)**: Hunt for newly registered domains containing delivery/carrier keywords during pre-holiday window. Requires newly registered domain feed with registration date and WHOIS data. Baseline legitimate logistics company registrations first; adjust age threshold (90 days shown) based on campaign timing [7e3e6c626d508232].
```query
SELECT domain, registration_date, keywords 
FROM newly_registered_domains 
WHERE registration_date >= date_sub(current_date, interval 90 days) 
  AND (domain LIKE '%delivery%' OR domain LIKE '%parcel%' OR domain LIKE '%shipping%' 
       OR domain LIKE '%usps%' OR domain LIKE '%fedex%' OR domain LIKE '%ups%' OR domain LIKE '%dhl%') 
  AND (domain NOT IN (SELECT domain FROM known_legitimate_carriers)) 
ORDER BY registration_date DESC
```
- **KQL (reconstructed)**: DNS query hunt for newly registered carrier-themed domains. Low query counts suggest targeted phishing rather than legitimate services. Breaks if attacker uses aged domains or omits carrier keywords [7e3e6c626d508232].
```kql
let holiday_period = ago(90d);
let carrier_keywords = dynamic(['usps', 'fedex', 'ups', 'dhl', 'delivery', 'parcel', 'shipping', 'redelivery']);
DnsEvents
| where TimeGenerated >= holiday_period
| where Name has_any (carrier_keywords)
| extend DomainAge = datetime_diff('day', now(), DomainRegistrationDate)
| where DomainAge <= 90
| where Name !has 'usps.com' and Name !has 'fedex.com' and Name !has 'ups.com' and Name !has 'dhl.com'
| summarize QueryCount=count(), UniqueClients=dcount(ClientIP) by Name, DomainRegistrationDate
| where QueryCount < 100
| order by DomainRegistrationDate desc
```
- **KQL (reconstructed)**: Hunt for session cookie reuse indicating stolen credential usage. Looks for bursts of cookie-based authentications from suspicious locations. High FP with legitimate VPN users; baseline normal travel and VPN usage per account first [7e3e6c626d508232].
```kql
SigninLogs
| where AppDisplayName in ('Amazon', 'eBay', 'Walmart', 'Target')
| where ResultType == '0'
| extend SessionCookiePresent = tostring(parse_json(AuthenticationDetails)[0].authenticationMethod) == 'Cookie'
| where SessionCookiePresent == true
| summarize LoginCount=count() by UserPrincipalName, IPAddress, Location, bin(TimeGenerated, 1h)
| where LoginCount > 10 or Location has_any ('VPN', 'Proxy', 'Tor')
| order by LoginCount desc
```
- **Query (reconstructed)**: Hunt for fake storefronts impersonating major retailers with holiday promotions. Requires web crawling and HTML content analysis. Check for brand name in domain but not on legitimate TLD [7e3e6c626d508232].
```query
SELECT url, timestamp, response_body 
FROM web_crawl_data 
WHERE (url LIKE '%walmart%' OR url LIKE '%target%' OR url LIKE '%amazon%') 
  AND url NOT LIKE '%.walmart.com%' AND url NOT LIKE '%.target.com%' AND url NOT LIKE '%.amazon.com%' 
  AND response_body LIKE '%Black Friday%' 
  AND domain_age_days < 90 
ORDER BY timestamp DESC
```
- **Sigma (reconstructed)**: Hunt for unauthorized JavaScript modifications to checkout paths. Requires file integrity monitoring or web application firewall logs. Tune by baselining legitimate deployment patterns and excluding known CI/CD sources [7e3e6c626d508232].
```sigma
title: Potential JavaScript Injection in E-commerce Checkout
status: experimental
logsource:
  category: web_application_logs
  product: file_integrity_monitoring
detection:
  selection_checkout:
    request_path|contains:
      - '/checkout'
      - '/payment'
      - '/cart'
  selection_js_modification:
    file_path|contains:
      - '.js'
      - 'checkout'
      - 'payment'
    action: 'modified'
  condition: selection_checkout and selection_js_modification
falsepositives:
  - Legitimate site updates and deployments
  - A/B testing frameworks
level: high
```
- **Heuristic (reconstructed)**: Behavioral detection for card testing followed by fraud. Correlate small transaction attempts with subsequent larger transactions. Requires payment gateway logs with transaction amount and time. FPs from legitimate small purchases; tune threshold and velocity [7e3e6c626d508232].
```heuristic
Monitor for failed or successful payment attempts <$5 (>20 attempts within 10 minutes) followed within 1 hour by transactions >$100 from same card/source, indicating card testing followed by fraud. Correlate with session origin anomalies and geolocation changes.
```
- **Heuristic (reconstructed)**: Hunt for infostealer access to e-commerce cookies. Requires EDR telemetry with browser data access monitoring. Very narrow—will miss most stealers without obvious process names. Baseline legitimate browser extensions and backup tools first [7e3e6c626d508232].
```heuristic
Alert on non-browser processes accessing browser cookie stores for e-commerce platforms (Chrome/Edge/Firefox User Data folders, specifically Login Data, Cookies, Web Data files for amazon.com, ebay.com, aliexpress.com, walmart.com). Exclude known backup tools and password managers from allowlist.
```

## Pitfalls
- Newly registered domain monitoring must start 60-90 days before peak shopping season, not during the season itself—threat actors pre-register infrastructure with lead time. Query for domains registered in August-October for November/December holiday campaigns [7e3e6c626d508232].
- Domain keyword filtering showing 35% parcel/delivery/shipping vs 1.64% Black Friday suggests attackers prefer delivery-themed lures over deal-themed lures. Prioritize delivery/carrier keywords in domain hunting queries over holiday/sale keywords [7e3e6c626d508232].
- Infostealer logs are sold with marketplace filtering by website and cookie presence—attackers pre-select logs with active sessions for specific e-commerce platforms. Hunt for cookie-based authentication spikes (no password entry) from anomalous geolocations, not just failed login attempts [7e3e6c626d508232].
- Payment skimming JavaScript injection hunts must focus on checkout paths (/checkout, /payment, /cart) and correlate with deployment logs. Baseline legitimate CI/CD deployment patterns first; alert on modifications from non-deployment sources or during change freeze windows [7e3e6c626d508232].
- Card testing appears as clusters of small payment attempts (<$5); correlate with session origin anomalies and velocity to distinguish from legitimate small purchases. Tune threshold based on baseline transaction patterns per merchant [7e3e6c626d508232].
- Underground marketplace monitoring reveals distribution infrastructure (bulk email, SMS spoofing services) as a pivot point between domain registration and victim contact. Track these services to identify campaign operators, not just domains [7e3e6c626d508232].
- AI-assisted localization of scams (example: Romanian language with local financial practices) is requested in underground forums—expect more convincing regional targeting that bypasses language-based phishing detection. Update detection to include cultural/regional context anomalies, not just language [7e3e6c626d508232].
- Session cookie reuse detection requires distinguishing legitimate VPN/travel from stolen credential usage. Baseline per-user normal travel patterns and VPN usage over 30+ days before alerting on geolocation anomalies [7e3e6c626d508232].
- OpenCart storefront access sales (1,000+ storefronts advertised) enable JavaScript injection at scale across many small merchants. Prioritize file integrity monitoring on checkout paths for small e-commerce sites without dedicated security teams [7e3e6c626d508232].

## Takeaways
- To hunt holiday-themed phishing infrastructure, monitor newly registered domains 90 days before peak shopping season; focus on delivery/shipping/parcel keywords which appeared in 35% of malicious domains vs 1.64% for Black Friday terms—attackers shifted to delivery lures [7e3e6c626d508232].
- Stolen e-commerce session cookies are sold with marketplace filtering by website and cookie presence; hunt for cookie-based authentication spikes from anomalous locations rather than just failed login attempts [7e3e6c626d508232].
- Payment skimming hunts should focus on unauthorized JavaScript modifications to checkout paths before high-volume periods; baseline legitimate deployment patterns from CI/CD first to reduce false positives from normal updates [7e3e6c626d508232].
- Underground access sales for 1,000+ storefronts enable JavaScript injection at scale; prioritize file integrity monitoring on /checkout and /payment paths, alerting on unexpected modifications especially from non-deployment sources [7e3e6c626d508232].
- Card testing appears as clusters of small payment attempts; correlate with session origin anomalies and failed authentication bursts to distinguish stolen credential usage from legitimate customer activity [7e3e6c626d508232].
- AI-assisted localization of scams is requested in underground forums for specific languages and financial practices; expect more convincing regional targeting that bypasses traditional language-based phishing detection [7e3e6c626d508232].
- Domain registration timing matters: 60-90 day lead time before holidays is when infrastructure is built. Query for domains registered in August-October for November/December campaigns, not during the shopping season [7e3e6c626d508232].

## Open questions
- What specific infostealer families contributed to the 1.72M log entries? Knowing this would enable targeted detection of those specific malware families.
- What vulnerabilities in e-commerce platforms were actively exploited? The report mentions confirmed exploitation but doesn't specify CVEs or affected versions.
- How are underground marketplace buyers validating stolen session cookies before purchase? Understanding their validation infrastructure could reveal detection opportunities.
- What underground marketplaces were monitored for this research? Knowing specific forums/markets would help others track similar activity.
- What was the average time between domain registration and malicious usage? This could inform domain aging thresholds in detections.
- Were there specific OpenCart vulnerabilities enabling the advertised 1,000+ storefront access, or was this compromised credentials?

## Sources
- 7e3e6c626d508232-hunter: https://feeds.fortinet.com/~/973907930/0/fortinet/blog/threat-research~Fake-Delivery-Notices-Stolen-Logins-and-Malicious-Domains-Threaten-Holiday-Shoppers