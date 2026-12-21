---
agent: hunter
version: 1
updated: '2026-12-15'
last_confirmed: '2026-12-15'
sources: 1
claims: 29
single_source_claims: 29
uncited_claims: 0
confidence: low
from_proposal: 20261130-014038.json
---

# Android banking trojan MaaS platforms with SMS interception and call forwarding (Indian banks)

## When it applies
- Multi-tenant malware-as-a-service platforms providing customized Android banking trojans to affiliates via Telegram storefronts and builder tools [e0fe93c38240162a].
- Attacks targeting banks, telecoms, utilities, and government services in regions with SMS-based OTP reliance, especially India [e0fe93c38240162a].
- Malware intercepts SMS OTPs, displays fake overlays for credential harvesting, and silently enables call forwarding to bypass fraud checks [e0fe93c38240162a].
- Examples: MR ROBOT platform with 'APK Shield' Telegram bot, FatBoyPanel, RedWing [e0fe93c38240162a].

## Triage signals
- Reports of fraudulent transactions at scale despite correct OTPs/credentials entered by legitimate account holders [e0fe93c38240162a].
- MDM/EMM telemetry showing apps with SMS READ permissions installed from non-Play Store sources, especially apps with bank/government/utility keywords in package or display name [e0fe93c38240162a].
- Call forwarding enabled on mobile devices without user request, especially forwarding to unknown international or VoIP numbers [e0fe93c38240162a].
- Firebase database or exposed control panel telemetry showing device counts, intercepted message volumes, and affiliate activity [e0fe93c38240162a].
- Apps hiding from launcher after installation (launcher icon hidden) combined with SMS permissions and network communication to non-Google Firebase instances [e0fe93c38240162a].
- Security vendor reports or Telegram channels advertising malware-as-a-service offerings with Android banking trojan builders [e0fe93c38240162a].

## Investigation path
1. **Reported fraudulent transactions or compromised banking credentials** → Correlate with victim mobile device characteristics *(via Fraud investigation, customer support tickets)* → Identify common patterns: Android devices, SMS-based authentication, recent app installations from non-Play Store sources [e0fe93c38240162a].
2. **Identified compromised devices** → Analyze installed applications and permissions *(via MDM/EMM telemetry, mobile forensics)* → Enumerate apps with SMS READ permissions installed from non-Play Store sources; filter by bank/government/utility keywords in package or display name; check call forwarding status [e0fe93c38240162a].
3. **Suspicious applications identified** → Extract and analyze APK samples *(via Mobile forensics, malware sandbox)* → Static analysis for Firebase project IDs, C2 infrastructure, signing certificates; dynamic analysis for SMS interception, overlay display, call forwarding activation [e0fe93c38240162a].
4. **Firebase project IDs or C2 infrastructure discovered** → Pivot to exposed databases or control panels *(via OSINT, Firebase database enumeration)* → Search for Firebase databases with public read access; query for device telemetry, intercepted message counts, affiliate identifiers [e0fe93c38240162a].
5. **APK builder infrastructure or Telegram storefront** → Track affiliate activity and campaign scope *(via Telegram channel monitoring, control panel forensics)* → Identify number of lure apps offered (~36 in MR ROBOT case), affiliate device counts (153-154 in tracked cases), intercepted message volumes (3270-5407 messages) [e0fe93c38240162a].
6. **Intercepted message data in Firebase or control panel** → Analyze message sources and device configurations *(via Firebase database contents, control panel logs)* → Identify bank/telecom short codes (~4000 messages from short codes), call forwarding prevalence (58% of devices in MR ROBOT campaign) [e0fe93c38240162a].
7. **Campaign infrastructure mapped** → Notify affected organizations and users *(via Threat intelligence sharing, user notification campaigns)* → Coordinate with banks, telecoms, government services to alert users; share IOCs and behavioral indicators [e0fe93c38240162a].

## Detection ideas
- **Heuristic (reconstructed)**: Hunt for behavioral combination: SMS READ permissions + call forwarding enabled + non-Play Store install + bank/government/utility-themed naming. High FP risk from legitimate apps with this permission combination. Requires baseline of known-good apps. Call forwarding activation without user interaction is strongest signal [e0fe93c38240162a].
- **Heuristic (reconstructed)**: Alert on Android app installation from non-Play Store source (sideloaded APK) impersonating known bank package names or displaying bank branding without matching legitimate signing certificate. Requires maintaining list of legitimate bank app package names and signing certificates. Each MaaS build uses fresh certificate [e0fe93c38240162a].
- **Query (reconstructed)**: Hunt for bank-themed apps not installed from Play Store. Requires maintaining whitelist of legitimate bank certificates. Cost: low if MDM/EMM telemetry available [e0fe93c38240162a].
```query
SELECT device_id, app_package_name, install_source, signing_certificate 
FROM android_apps 
WHERE (app_package_name LIKE '%bank%' OR app_display_name LIKE '%bank%') 
  AND install_source != 'com.android.vending' 
  AND signing_certificate NOT IN (SELECT cert FROM known_legitimate_bank_certs)
```
- **Query (reconstructed)**: Detect unexpected call forwarding activation. Requires baseline of legitimate forwarding (corporate voicemail, carrier services, etc). 58% device infection rate in MR ROBOT campaign. Cost: low if carrier or EMM telemetry available [e0fe93c38240162a].
```query
SELECT device_id, call_forwarding_number, timestamp 
FROM android_call_settings 
WHERE call_forwarding_enabled = true 
  AND timestamp > (NOW() - INTERVAL 30 DAYS) 
  AND call_forwarding_number NOT IN (SELECT approved_numbers FROM business_approved_forwarding)
```

## Pitfalls
- MaaS platforms generate per-customer builds with fresh signing certificates; detection by certificate hash will fail. Hunt instead by behavioral combination: SMS read + call forwarding + non-Play Store install + bank-themed naming [e0fe93c38240162a].
- When investigating Android banking MaaS, query for certificate age <30 days + financial app branding + non-standard distribution as a combination; cert freshness alone is a stronger filter than individual indicators [e0fe93c38240162a].
- Pivot strategy: when finding one compromised device, cluster by app signing certificate and package structure to map the affiliate's full victim set rather than attempting to map the entire operation [e0fe93c38240162a].
- Distribution hunt: legitimate banks never distribute via messaging app links—this is a high-confidence negative hunt. Any banking app installed from SMS/WhatsApp/Telegram link with fake Play Store landing page is malicious [e0fe93c38240162a].
- Exposed Firebase databases are a high-value pivot for tracking Android malware affiliate activity; search for Firebase project IDs associated with known malware builders and query for device telemetry. Use them to cluster victims by affiliate, revealing campaign scale per threat actor [e0fe93c38240162a].
- Call forwarding activation is the strongest low-noise signal (58% of infected devices had this enabled in MR ROBOT campaign); baseline legitimate corporate/carrier forwarding first, then alert on unexpected activations correlated with other suspicious app behaviors [e0fe93c38240162a].
- The strongest low-cost hunt for this campaign class: query MDM/EMM telemetry for apps with SMS permissions installed from non-Play Store sources in the past 90 days, filter by apps with bank/government/utility keywords in package or display name, then check call forwarding status on those devices [e0fe93c38240162a].
- Telegram bots are increasingly used as automated malware storefronts; when investigating Android campaigns, search for associated Telegram channels/bots in APK strings or network traffic [e0fe93c38240162a].

## Sources
- e0fe93c38240162a-hunter: https://www.infosecurity-magazine.com/news/robot-malware-indian-bank-customers/
