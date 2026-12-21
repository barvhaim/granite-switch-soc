---
agent: threat
version: 1
updated: '2026-12-15'
last_confirmed: '2026-12-15'
sources: 1
claims: 52
single_source_claims: 30
uncited_claims: 22
confidence: low
from_proposal: 20261113-224140.json
---

# Android banking MaaS with Telegram storefront, call forwarding, and Firebase exfiltration

## When it applies
- Android banking trojan investigations targeting Indian financial institutions, utilities, telecom, or government services.
- Multi-tenant malware-as-a-service platforms distributing banking trojans via Telegram bots.
- Incidents involving SMS interception, call forwarding abuse, and overlay attacks on Android devices.
- Investigations where exposed Firebase databases or admin panels reveal affiliate activity and victim telemetry.
- Cases where malware is distributed via fake Play Store pages and links sent through SMS, WhatsApp, or Telegram.

## Triage signals
- Android apps requesting SMS_READ + CALL_FORWARD permissions simultaneously, especially apps with signing certificates less than 30 days old. [e0fe93c38240162a]
- Apps that hide from launcher post-installation but maintain SMS and call forwarding permissions. [e0fe93c38240162a]
- Banking, utility, telecom, traffic fine portal, or government service apps installed from SMS/WhatsApp/Telegram links rather than official Play Store. [e0fe93c38240162a]
- Communications to Firebase projects not controlled by Google or the legitimate app vendor, especially from apps with financial branding. [e0fe93c38240162a]
- Call forwarding activation on Android devices without user interaction or business approval, particularly when correlated with recent app installs. [e0fe93c38240162a]
- Exposed Firebase databases containing device IDs, intercepted SMS messages, and call forwarding status. [e0fe93c38240162a]
- Telegram bots advertising 'APK Shield' or similar APK generation services with banking/financial themes. [e0fe93c38240162a]

## Investigation path
1. **When you detect suspicious Android banking app activity, hunt for the MaaS infrastructure first.** Look for exposed control panels and Firebase databases that reveal the full affiliate network, not just individual samples. MR ROBOT exposed a control panel (version 7.0) and Telegram storefront (APK Shield bot) that disclosed ~36 lure applications and multiple affiliate campaigns. [e0fe93c38240162a]

2. **Enumerate the Telegram distribution channel.** Interact with the Telegram bot (if still active) to list available lure applications. MR ROBOT's APK Shield bot offered approximately 36 apps impersonating banks, utility providers, telecom services, traffic fine portals, and government services. Each affiliate receives unique application IDs. [e0fe93c38240162a]

3. **Pivot on exposed admin panels to track affiliate activity.** When you find a control panel, enumerate enrolled devices, intercepted message counts, and call forwarding activation rates. One MR ROBOT affiliate panel showed ~154 devices with ~3270 intercepted messages; 58% of devices had active call forwarding. This data scopes impact without needing endpoint access. [e0fe93c38240162a]

4. **Locate the Firebase backend.** Pull Firebase project IDs from decompiled APKs or network traffic. Exposed databases are a primary intelligence source. A second MR ROBOT affiliate database contained 153 devices and 5407 messages collected July 16-30, with ~4000 from bank and telecom short codes. [e0fe93c38240162a]

5. **Cluster victims by unique application ID and signing certificate.** MaaS platforms issue per-affiliate or per-customer builds with fresh certificates. When you find one compromised device, pivot on the app package structure, certificate serial, and application ID to find the affiliate's full victim set. Do not cluster across the entire MaaS operation; each affiliate is a separate campaign. [e0fe93c38240162a]

6. **Hunt for call forwarding abuse as the primary fraud signal.** Query telemetry for Android devices where call forwarding was activated outside business-approved contexts (legitimate forwarding to corporate voicemail, etc.). In the MR ROBOT campaign, 58% of compromised devices had active call forwarding to attacker-controlled numbers, enabling fraud-check callback interception. [e0fe93c38240162a]

7. **Analyze distribution artifacts.** Pull SMS/WhatsApp/Telegram messages containing links to fake Play Store-style landing pages. Legitimate banking apps never distribute via messaging app links. Track the landing page infrastructure (hosting, domain registration, page templates) to find related campaigns. [e0fe93c38240162a]

8. **Compare against known Android banking MaaS families.** Check whether the control panel UI, builder tooling, or storefront matches prior reporting on FatBoyPanel, RedWing, or other Android banking MaaS platforms. Feature overlap (call forwarding, per-customer builders) proves ecosystem knowledge but not necessarily shared operators. Panel UI, builder tool signatures, and storefront infrastructure are stronger attribution pivots. [e0fe93c38240162a]

9. **Build a whitelist of legitimate bank app certificates.** Maintain a database of known-good signing certificates for target financial institutions. When a new app appears with financial branding but a certificate not in your whitelist, especially with certificate age <30 days, treat as impersonation until proven otherwise. [e0fe93c38240162a]

10. **Scope adjacent fraud activity using intercepted data.** When you access Firebase databases or panel exports showing intercepted OTP messages, immediately pivot to fraud transaction logs from the corresponding banks. Correlate message interception timestamps with fraudulent transaction attempts to measure operational impact. [e0fe93c38240162a]

## Detection ideas
- Alert on Android apps requesting SMS_READ + CALL_FORWARD permissions simultaneously, especially when the app hides from launcher post-installation. Filter against business-approved apps (corporate MDM, legitimate telecom utilities). [e0fe93c38240162a]
- Flag banking, utility, telecom, government service apps installed from sources other than official Play Store (package installer != com.android.vending), especially when installation followed SMS/WhatsApp/Telegram message receipt within 1 hour. [e0fe93c38240162a]
- Detect communications to Firebase projects not controlled by Google or the legitimate app vendor, particularly from apps with financial branding. Query Firebase project IDs against a whitelist of known-good projects. [e0fe93c38240162a]
- Monitor for call forwarding activation on Android devices without user interaction or business approval. Baseline legitimate forwarding (corporate voicemail, on-call rotation services) and alert on deviations, especially when correlated with recent app installations. [e0fe93c38240162a]
- Hunt for fresh signing certificates (age <30 days) on apps with financial institution branding that are not in your known-good certificate database. [e0fe93c38240162a]
- Alert on Telegram bot interactions advertising 'APK' services, especially bots with financial or banking themes in name or description. [e0fe93c38240162a]

## Response checks
- When you identify an affected device, immediately disable call forwarding and rotate any credentials entered into the malicious app (banking passwords, PINs, card details).
- Remove the malicious app, but understand that uninstall alone may not revoke SMS interception or call forwarding if the malware has admin privileges. Check device admin settings and factory reset if necessary.
- Notify affected financial institutions immediately with device IDs and interception timestamps so they can block fraudulent transactions and reset account credentials.
- When you find an exposed Firebase database or admin panel, extract all victim identifiers, affiliate identifiers, and intercepted message samples for impact scoping. Coordinate takedown with Firebase abuse reporting and law enforcement.
- Rotate credentials for any accounts where OTP messages were intercepted. Assume the attacker has the OTP and any credentials entered into overlay screens.
- Review MDM or mobile threat defense policies to block installation from unknown sources and enforce app reputation checks.
- Educate users that legitimate banks never distribute apps via SMS/WhatsApp/Telegram links; all official apps come from the Play Store or official vendor websites.

## Pitfalls
- Fresh signing certificates per build defeat traditional cert-based reputation lookups. Hunt on behavioral signals (SMS_READ + CALL_FORWARD + hide from launcher + non-Play Store install) rather than relying on certificate blacklists. [e0fe93c38240162a]
- MaaS platforms issue unique application IDs per affiliate, so clustering by package name or certificate alone may undercount the full campaign. Use Firebase project IDs, control panel access, and infrastructure overlaps to link affiliates. [e0fe93c38240162a]
- Call forwarding activation is a high-confidence fraud indicator but may have legitimate enterprise use cases (on-call rotations, corporate voicemail). Build a baseline of approved forwarding destinations before alerting. [e0fe93c38240162a]
- Exposed Firebase databases and admin panels are often short-lived. When you find one, extract all data immediately; do not assume it will remain accessible for follow-up investigation. [e0fe93c38240162a]
- The card does not provide specific package names, certificate hashes, Firebase project IDs, or Telegram bot usernames. These are critical pivots; if you have access to the original CloudSEK report, extract them for hunting. [e0fe93c38240162a]
- Distribution via messaging apps (SMS/WhatsApp/Telegram) is the primary vector, but some samples may also use malvertising, fake app stores, or SEO poisoning. Do not assume messaging links are the only delivery method. [e0fe93c38240162a]
- Comparing MaaS families requires careful analysis. Shared features like call forwarding prove ecosystem knowledge, but panel UI, builder tooling, and storefront infrastructure are the distinguishing artifacts for attribution. MR ROBOT shares features with FatBoyPanel and RedWing but is assessed as a distinct operation. [e0fe93c38240162a]

## Open questions
- What specific banks were impersonated in the 36 lure apps? Package name patterns would enable targeted VirusTotal/Koodous hunting.
- What is the pricing structure for MR ROBOT licenses and sub-admin accounts?
- What Firebase project IDs can be pivoted on to find additional affiliate panels?
- What are the specific application IDs or package naming conventions used by tracked affiliates?
- What Telegram bot username/ID for APK Shield can be monitored for current lure rotation?
- Are there code-level overlaps with FatBoyPanel/RedWing beyond feature similarity, or is this parallel development?
- What percentage of intercepted messages contained actionable OTPs versus other content?
- How does the tiered reseller model work technically—different panel URLs or just credential access?
- What are the attacker-controlled phone numbers used for call forwarding destinations?
- What infrastructure patterns connect the MR ROBOT distribution landing pages?

## Sources
- e0fe93c38240162a-threat: https://www.infosecurity-magazine.com/news/robot-malware-indian-bank-customers/
