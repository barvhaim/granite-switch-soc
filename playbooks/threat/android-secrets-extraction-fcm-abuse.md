---
agent: threat
version: 1
updated: '2026-12-15'
last_confirmed: '2026-12-15'
sources: 1
claims: 50
single_source_claims: 7
uncited_claims: 43
confidence: low
from_proposal: 20261121-004850.json
---

# Extracting and weaponizing Firebase Cloud Messaging (FCM) server keys from Android APKs

## When it applies
- Mobile application security assessments, especially bug bounty programs covering Android apps.
- Incident response where push notification abuse is suspected (unauthorized notifications to app users).
- Supply-chain compromise investigations involving hard-coded cloud API keys in mobile applications.
- Cloud credential exposure cases where FCM server keys grant broad messaging privileges.

## Triage signals
- Push notifications sent to app users that were not initiated by legitimate backend infrastructure.
- FCM send API requests (fcm.googleapis.com/fcm/send) from unexpected source IPs or with unusual Authorization headers.
- Reports of unauthorized notifications claiming to be from legitimate apps (Google Play Music, Hangouts, YouTube variants).
- Hard-coded API keys in decompiled APK resources (strings.xml, AndroidManifest.xml, .smali files) with variable names like 'server_key', 'notification_server_key', 'google_notification_key'.
- FCM API requests using condition parameters with logical NOT expressions (e.g., "!('random' in topics)") that broadcast to all app users.

## Investigation path
1. **Build your APK corpus from bug bounty programs or target app stores.** Use tools like apkcombo or h1passets to download APK files. For bug bounty-focused research, pull package IDs from HackerOne/Bugcrowd program scopes. For incident response, obtain APKs from the target organization's distribution channels or Google Play Store archives. [4e8c761014ddcf20]

2. **Mass decompile the APK corpus.** Use apktool.jar in a bash loop to decompile all APKs into directories containing resources (XML, images) and smali bytecode. This creates a searchable corpus for secret hunting. Example: `for apk in *.apk; do apktool d "$apk" -o "decompiled/$(basename "$apk" .apk)"; done`. [4e8c761014ddcf20]

3. **Grep for FCM server keys using three regex patterns.** FCM keys come in three valid formats:
   - Legacy: `AIzaSy[0-9A-Za-z_-]{33}`
   - Recommended: `AAAA[A-Za-z0-9_-]{7}:[A-Za-z0-9_-]{140}`
   - GCM-migrated keys with FCM permissions (same as legacy format)
   
   Use gf wrapper or grep to search strings.xml, AndroidManifest.xml, and .smali files. Look for suspicious variable names: 'server_key', 'notification_server_key', 'google_notification_key'. These variable names are strong indicators of privilege level. [4e8c761014ddcf20]

4. **Validate suspected keys against the FCM send endpoint.** For each candidate key, send a test request:
   ```bash
   curl -H "Authorization: key=$KEY" -H "Content-Type: application/json" \
     -d '{"registration_ids":["DUMMY_TOKEN"]}' \
     https://fcm.googleapis.com/fcm/send
   ```
   HTTP 200 OK confirms a valid FCM server key, regardless of whether the dummy token exists. Any other status (401, 403) means invalid. Write a bash loop to check keys at scale and append only valid keys to your output file. [4e8c761014ddcf20]

5. **Map each valid key to its target application.** Extract an Instance ID (IID) token from the app (see step 6–7), then query:
   ```bash
   curl -H "Authorization: key=$KEY" \
     https://iid.googleapis.com/iid/info/$IID_TOKEN?details=true
   ```
   The 'application' field in the response proves the key has authority over that app. The 'authorizedEntity' field provides a second confirmation. [4e8c761014ddcf20]

6. **Extract IID tokens for PoC via static or dynamic analysis.** 
   - **Static:** Decompile the APK with JADX GUI. Search for `import com.google.firebase.iid.FirebaseInstanceId`. Find methods calling `getInstanceId().getResult().getToken()`. These methods return the IID token.
   - **Dynamic:** For obfuscated or runtime-only token generation, use Frida to hook the token retrieval method. Write a Frida script with `Java.choose()` to hook non-static methods like `getFcmIidToken()` and capture the return value. Example class: `com.google.android.music.sync.google.gcm.FcmRegistrationHandler`.
   - **Storage:** IID tokens are often stored in Android SharedPreferences via `getDefaultSharedPreferences()`. Check device storage (if you have access) for quick extraction. [4e8c761014ddcf20]

7. **Broadcast to all app users without knowing topics or tokens.** FCM supports logical conditions in topic expressions. Craft a condition that always evaluates true: `"!('xyz_random_unlikely_string' in topics)"`. This forces the FCM backend to enroll all users for the notification. Randomize the topic name to avoid collision with any real topic. Send via:
   ```bash
   curl -H "Authorization: key=$KEY" -H "Content-Type: application/json" \
     -d '{"condition": "!('''random_topic_12345''' in topics)", "notification": {"title": "Test", "body": "PoC"}}' \
     https://fcm.googleapis.com/fcm/send
   ```
   This bypasses the need to know device registration tokens or topic subscriptions. [4e8c761014ddcf20]

8. **For incident response: check Firebase documentation and migration guides** to understand key types and authorization models. Legacy HTTP protocol uses AIzaSy keys for authorization; modern HTTP v1 uses OAuth2. Both can coexist. GCM-migrated keys (old Google Cloud Messaging keys) may still have FCM privileges. [4e8c761014ddcf20]

9. **Pivot to server-side key management.** If you discover widespread key exposure in a vendor's apps, check whether they have server-side FCM key management (preferred) or client-side key embedding (vulnerable). Review Firebase console access logs for unauthorized key creation or usage.

## Detection ideas
- Alert on FCM send API requests from unexpected source IPs or ASNs, especially if Authorization headers contain keys not managed by your organization.
- Monitor for FCM condition parameters with logical NOT expressions (e.g., `"!('random' in topics)"`) in API request bodies—these indicate broadcast attempts.
- Hunt GitHub, GitLab, and public code repositories for the three FCM key regex patterns. Automate with GitHub/GitLab search APIs and your secret scanner.
- Flag APK submissions (app stores, enterprise deployment) that contain hard-coded FCM keys in strings.xml or AndroidManifest.xml during static analysis in CI/CD pipelines.
- Monitor Firebase console audit logs for key regeneration or key usage anomalies (e.g., keys used from unexpected geolocations).

## Response checks
- Immediately rotate exposed FCM server keys via Firebase console. Notify all affected app users that unauthorized notifications may have been sent.
- Review push notification logs (if available) to identify what messages were sent, to whom, and from which source IPs.
- Move to server-side FCM key management: keys should be stored in secure backends (secret managers, key vaults), not embedded in APKs.
- Audit all mobile apps in your organization for hard-coded cloud API keys (FCM, AWS, GCP, Azure) using the decompilation and grep methodology above.
- For Google apps affected (Play Music, Hangouts, YouTube variants): check if your organization uses these apps and whether users reported suspicious notifications.
- Implement static analysis in your mobile app CI/CD pipeline to block APK builds containing hard-coded secrets matching known patterns (AIzaSy, AAAA, AWS access keys, etc.).

## Pitfalls
- The three FCM key formats (AIzaSy{33}, AAAA{7}:{140}, and GCM-migrated AIzaSy{33}) are all valid; missing any one in your regex will cause false negatives. Always search for all three. [4e8c761014ddcf20]
- HTTP 200 OK from the FCM send endpoint with a dummy token confirms the key is valid, but does NOT mean the key has been exploited. Treat validation as a vulnerability finding, not an incident indicator.
- Variable names like 'server_key' are indicators but not proof. Some apps use these names for non-FCM keys. Always validate against the FCM API.
- IID tokens are long-lived and persist across sessions. An attacker with one token can send targeted notifications indefinitely until the token is revoked. Treat token exposure as a persistent threat. [4e8c761014ddcf20]
- The logical condition broadcast technique (`"!('random' in topics)"`) was novel at the time of disclosure (2020). It may now be detected by Google or mitigated in newer FCM API versions. Test current behavior before relying on it for red team exercises. [4e8c761014ddcf20]
- Decompiling APKs and searching for secrets is legal in bug bounty contexts and security research, but may violate terms of service for some app stores or apps. Ensure you have authorization.
- FCM keys embedded in APKs are client-side secrets by design (for older FCM implementations). Not all occurrences are misconfigurations; check Firebase documentation to distinguish legacy design from current best practices.
- JADX and apktool may fail on heavily obfuscated or protected APKs (e.g., apps using DexGuard or native code obfuscation). Frida dynamic analysis is your fallback.

## Open questions
- What is the current prevalence of exposed FCM keys in the wild post-2020 disclosure?
- Are there automated scanners checking public GitHub/GitLab for these three FCM key patterns at scale?
- Can FCM condition injection be used for other API abuse beyond broadcast (e.g., subscription enumeration, analytics poisoning)?
- What percentage of Android applications use server-side FCM key management versus client-side key embedding in 2024+?
- Do other mobile push notification services (Apple Push Notification Service, OneSignal, Pusher) have similar logical condition features exploitable for broadcast?
- How many legacy GCM keys with FCM privileges remain active as of 2024+?
- What telemetry exists in Firebase console to detect historical unauthorized key usage or notification abuse?

## Sources
- 4e8c761014ddcf20-threat: https://abss.me/posts/fcm-takeover/
