---
agent: hunter
version: 1
updated: '2026-12-15'
last_confirmed: '2026-12-15'
sources: 1
claims: 43
single_source_claims: 33
uncited_claims: 10
confidence: low
from_proposal: 20261211-234502.json
---

# Phishing credential harvesting with real-time 2FA relay (adversary-in-the-middle)

## When it applies
- Phishing campaigns targeting online gaming accounts, cryptocurrency exchanges, financial services, or cloud platforms where 2FA is common.
- Attacks timed around product launches, promotions, or service migrations when users expect legitimate authentication flows.
- Real-time credential validation where the phishing kit relays credentials to the legitimate service and returns server responses to adjust the phishing flow.
- Example: Fake Prime Gaming x FC 27 reward site harvesting EA passwords and 2FA codes, with server-side validation and traffic source tracking [0e7692ebe6f93425].

## Triage signals
- DNS queries or HTTP requests to recently registered domains (<30 days) combining brand terms (game titles, platform names) with non-official TLDs (.shop, .online, .site) [0e7692ebe6f93425].
- Landing pages with artificial delays (1-2 seconds) displaying fake "connecting" or "redirecting" messages before credential entry [0e7692ebe6f93425].
- Social login buttons that are non-functional (no href or onClick handlers) steering users toward manual credential entry [0e7692ebe6f93425].
- Form submissions sending credentials to separate endpoints for email, password, and 2FA fields (not posting to single handler) [0e7692ebe6f93425].
- JavaScript control flow with conditional branching based on server responses, displaying "incorrect credentials" or requesting 2FA codes dynamically [0e7692ebe6f93425].
- HTML meta tags with noindex/noarchive directives and comments like "Private team tool" or "internal use" [0e7692ebe6f93425].
- Terms/Privacy pages describing the site as "internal authentication portal" or "authorized personnel only" to evade detection [0e7692ebe6f93425].
- Traffic tracking code recognizing specific ad platform click IDs (fbclid, ttclid) and labeling referrer sources [0e7692ebe6f93425].
- Post-credential submission redirect to legitimate service domain within seconds (<5 minutes) [0e7692ebe6f93425].

## Investigation path
1. **Domain analysis**: Check domain registration date, registrar, and hosting provider. Query certificate transparency logs for SSL certificates issued in same timeframe as domain registration [0e7692ebe6f93425].
2. **Landing page forensics**: Capture HTML source and JavaScript. Extract delay timings, form action URLs, and server endpoint addresses. Document social login button behavior (functional vs decorative) [0e7692ebe6f93425].
3. **Credential flow tracing**: Analyze form submission handlers to identify separate endpoints for email, password, and 2FA fields. Typically structured as `/api/validate_email`, `/api/validate_password`, `/api/validate_2fa` or similar [0e7692ebe6f93425].
4. **Server response analysis**: Examine JavaScript conditional logic handling server responses. Look for error message triggers, 2FA request triggers, and success redirect logic [0e7692ebe6f93425].
5. **Traffic tracking inspection**: Review JavaScript for analytics implementations (Umami, Google Analytics) and referrer detection code. Document which ad platforms or traffic sources are tracked (Facebook fbclid, TikTok ttclid, Instagram, Messenger) [0e7692ebe6f93425].
6. **Exfiltration server pivot**: Identify credential collection server domain/IP from form action URLs. Check for other phishing campaigns using same infrastructure. Query passive DNS for subdomains and IP history [0e7692ebe6f93425].
7. **Redirect destination**: Confirm post-submission redirect target. Legitimate service domains (ea.com in this case) appearing within 5 minutes of phishing domain access is strong behavioral indicator [0e7692ebe6f93425].
8. **Victim scope**: For enterprise detection, correlate device network events showing phishing domain access followed by legitimate service access within tight timeframe (<5 min). These are likely compromised accounts [0e7692ebe6f93425].
9. **Account compromise assessment**: On identified victim devices, check for unusual authentication patterns on the legitimate service (new locations, devices, MFA re-enrollment attempts) within 24-48 hours of phishing event [0e7692ebe6f93425].

## Detection ideas
- **DNS query detection (Sigma, from card)**: Catches exact IOCs but trivially evaded by domain rotation. Use as retro-hunt and supplement with behavioral detections [0e7692ebe6f93425].
```sigma
title: DNS Query to Known Phishing Domains
status: experimental
logsource:
  product: dns
  category: dns_query
detection:
  selection:
    query_name|endswith:
      - 'fc27-prime.shop'
      - 'fc27prime.shop'
      - 'fc27utprime.com'
      - 'fc27utprime.online'
      - 'fcutprime.online'
      - 'fedserv.thenewsip.site'
  condition: selection
falsepositives:
  - None expected
level: high
```
- **Network correlation hunt (KQL, from card)**: Detects phishing domain access followed by legitimate service within 5 minutes. More robust than single domain lookup but still IOC-dependent [0e7692ebe6f93425].
```kql
DeviceNetworkEvents
| where RemoteUrl has_any ("fc27-prime.shop", "fc27prime.shop", "fc27utprime.com", "fc27utprime.online", "fcutprime.online", "fedserv.thenewsip.site")
| project Timestamp, DeviceName, InitiatingProcessFileName, RemoteUrl, RemoteIP
| join kind=inner (DeviceNetworkEvents
  | where RemoteUrl contains "ea.com"
  | project DeviceName, EAAccessTime=Timestamp) on DeviceName
| where Timestamp < EAAccessTime and datetime_diff('minute', EAAccessTime, Timestamp) < 5
```
- **Suricata for credential exfiltration (from card)**: Detects POST to known collection server. Only catches specific infrastructure; would miss domain rotation [0e7692ebe6f93425].
```suricata
alert http any any -> any any (msg:"Possible phishing credential exfil to known collection server"; flow:established,to_server; content:"POST"; http_method; content:"fedserv.thenewsip"; http_host; pcre:"/email|password|code/i"; classtype:credential-theft; sid:9000001; rev:1;)
```
- **YARA for phishing kit HTML (reconstructed from card)**: Useful for scanning web scrapes or captured pages. Evaded by changing text strings [0e7692ebe6f93425].
```yara
rule Phishing_Kit_Gaming_Platform {
    meta:
        description = "Detects phishing kit with evasion markers and traffic tracking"
        confidence = "medium"
    strings:
        $evasion1 = "Private team tool — do not index or archive" ascii
        $evasion2 = "internal use by authorized personnel" ascii
        $evasion3 = "noindex" ascii
        $tracking1 = "fbclid" ascii
        $tracking2 = "ttclid" ascii
        $tracking3 = "Umami" ascii
        $behavior1 = "Redirecting to" ascii
        $behavior2 = "Connect your" ascii
    condition:
        2 of ($evasion*) and 1 of ($tracking*) and 1 of ($behavior*)
}
```
- **Heuristic: proactive domain hunting (reconstructed from card)**: Hunt for phishing infrastructure before widespread use. Requires domain registration monitoring, certificate transparency logs, web crawling. High initial noise but can find campaigns early [0e7692ebe6f93425].
```heuristic
Hunt for domains registered recently (< 30 days) that combine gaming brand terms (fc27, prime, ea, ut, steam, playstation, xbox) or crypto platform terms (binance, coinbase, kraken) with non-official TLDs (.shop, .online, .site, .store, .club), include auth/login/fedserv/prime/reward substrings, and have SSL certificates issued in same timeframe. Cross-reference with web crawl data for pages containing brand name + login form HTML structure but hosted outside official domains. Focus on domains registered 2-4 weeks before major product launches or promotional events.
```

## Pitfalls
- Real-time credential validation phishing requires detecting both the phishing page AND the exfiltration server traffic; blocking DNS alone may not stop data already sent during the session [0e7692ebe6f93425].
- Post-redirect behavior (phishing domain → legitimate service within <5 minutes) is a more durable detection signal than individual domain IOCs. Build this temporal correlation into hunts [0e7692ebe6f93425].
- Gaming account phishing around major title launches is predictable; proactively hunt for newly registered domains combining game title + platform names 2-4 weeks before and after launch dates. Same pattern applies to crypto platform phishing around exchange listings or platform migrations [0e7692ebe6f93425].
- HTML meta tags with noindex/noarchive plus "internal tool" or "authorized personnel" language in Terms/Privacy pages are evasion markers. Scan web crawl corpuses for these patterns—they indicate the kit is designed to avoid search engine indexing [0e7692ebe6f93425].
- Traffic source tracking code recognizing specific ad platform click IDs (fbclid for Facebook, ttclid for TikTok) indicates possible paid ad distribution. When found, coordinate with platform abuse teams to report malicious ads [0e7692ebe6f93425].
- Password managers refusing to autofill due to domain mismatches is a user-facing detection. Educate users to trust this behavior and consider enterprise browser security extensions that warn on domain typosquatting [0e7692ebe6f93425].
- The artificial delay (1-2 seconds) before credential entry with "connecting" messages is a UX design choice to build false legitimacy. Timing analysis of page transitions may help fingerprint related kits, but this is low-confidence [0e7692ebe6f93425].
- When credentials are sent to separate endpoints per field (email, password, 2FA), the phishing kit can validate each step before proceeding. Hunt for form submissions with multiple sequential POSTs to different paths within seconds, not just a single login POST [0e7692ebe6f93425].
- Detecting the real-time relay mechanism requires either network visibility into the phishing server's outbound connections (to the legitimate service) or forensic analysis of server-side code—both are difficult. Focus detection on client-side artifacts and behavioral patterns instead [0e7692ebe6f93425].

## Sources
- 0e7692ebe6f93425-hunter: https://www.malwarebytes.com/blog/threat-intel/2026/11/fake-prime-gaming-x-fc-27-reward-site-harvests-ea-passwords-and-2fa-codes
