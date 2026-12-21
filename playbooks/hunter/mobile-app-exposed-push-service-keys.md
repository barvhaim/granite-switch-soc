---
agent: hunter
version: 1
updated: '2026-12-15'
last_confirmed: '2026-12-15'
sources: 1
claims: 16
single_source_claims: 16
uncited_claims: 0
confidence: low
from_proposal: 20261206-032159.json
---

# Exposed push-notification server keys in mobile apps (Firebase Cloud Messaging takeover)

## When it applies
- Exposure hunting or app-security review of your own Android apps. The trigger is server-side credentials misplaced in client code (strings.xml, smali, AndroidManifest.xml). One source [4e8c761014ddcf20].
- Impact: a valid FCM server key lets anyone push arbitrary notifications to every user of the app, which enables phishing at scale [4e8c761014ddcf20].

## How the researcher found it
- They bulk-downloaded 50–70 APKs from bug bounty scopes, decompiled them with apktool, and grep'd with secret regexes. Variable names `server_key`, `notification_server_key` and `google_notification_key` pointed to FCM [4e8c761014ddcf20].
- They read the FCM legacy HTTP protocol docs to learn the key formats and what the keys can do [4e8c761014ddcf20].

## Triage signals
- Key formats: `AAAA[A-Za-z0-9_-]{7}:[A-Za-z0-9_-]{140}` (server key), `AIzaSy[0-9A-Za-z_-]{33}` (legacy), or GCP API keys with FCM rights [4e8c761014ddcf20].
- Variable context separates server keys from benign client keys: `server_key`/`notification_server_key` are bad, while `google_api_key`/`geo.API_KEY` are usually benign [4e8c761014ddcf20].

## Investigation path (ordered)
1. Decompile every release APK you ship and grep strings.xml, AndroidManifest.xml and smali for the regexes [4e8c761014ddcf20].
2. **Validate safely:** POST to `https://fcm.googleapis.com/fcm/send` with header `Authorization: key=<KEY>` and a dummy `registration_ids:["ABC"]`. HTTP 200 means a valid key. Never send to real tokens or topics during validation [4e8c761014ddcf20].
3. **Map key to app:** GET `https://iid.googleapis.com/iid/info/<token>?details=true` with the key. The `application` field gives the package name. Tokens can come from Frida hooks on the IID getter (e.g. getFcmIidToken) or from SharedPreferences, where IID tokens persist long-term [4e8c761014ddcf20].
4. **Understand blast radius:** FCM conditions like `!('<random>' in topics)` evaluate true for every device, so one request reaches all users without knowing any topic names [4e8c761014ddcf20].
5. **Remediate:** legacy auto-created server keys must be regenerated or deleted on the GCP Credentials page (not in the Firebase console). Deletion has a 24-hour revert window [4e8c761014ddcf20].

## Detection ideas
- **YARA/CI secret scan (reconstructed):** FCM key regex AND a context string (`server_key`, `notification_server_key`, `google_notification_key`, `fcm.googleapis.com`) in build outputs. Fail the build on a match [4e8c761014ddcf20].
- **Code search (reconstructed):** in your own repos, `AIzaSy` with fcm/firebase/server_key in xml/smali/java/kt, and `AAAA` + `:APA91b` [4e8c761014ddcf20].
- Base64 or encrypted keys evade static regex. Only moving the key server-side fixes the problem [4e8c761014ddcf20].

## Pitfalls
- Many `AIzaSy` keys are scoped Maps/Geocoding keys. Only a 200 from the FCM send endpoint confirms an exposed server key [4e8c761014ddcf20].
- Open: whether other Firebase or push services (Realtime DB, OneSignal, SNS) have equivalent hardcoded-key exposure. Not covered by this source [4e8c761014ddcf20].

## Sources
- 4e8c761014ddcf20-hunter: https://abss.me/posts/fcm-takeover/
