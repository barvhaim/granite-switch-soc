---
agent: threat
version: 1
updated: '2026-12-15'
last_confirmed: '2026-12-15'
sources: 1
claims: 61
single_source_claims: 16
uncited_claims: 45
confidence: low
from_proposal: 20261121-005937.json
---

# Android exported Activity/component Intent manipulation for file exfiltration

## When it applies
- Mobile malware investigations targeting Android devices, especially data theft campaigns
- Analysis of Android apps with exported components that handle file:// or content:// scheme Intents
- Post-exploitation analysis when sensitive application sandbox files (databases, credentials, configs) were exfiltrated from Android devices
- Incidents involving social engineering via Android share sheet or inter-app communication

## Triage signals
- Android app with exported Activities containing intent-filters for `scheme="file"` or `scheme="content"` without explicit `android:permission` requirements in AndroidManifest.xml [78d71cc568c6b499]
- Malicious app invoking `startActivity()` or `sendBroadcast()` with Intent containing `file:///data/data/<target_package>/` URIs pointing to sensitive sandbox paths (databases, shared_prefs, credentials) [78d71cc568c6b499]
- Android logcat entries showing Intent with ACTION_SEND or ACTION_VIEW where data URI points to database files, config files, or credential stores [78d71cc568c6b499]
- Share sheet UI showing file renamed to generic name (e.g., 'image.jpg') masking actual content type, especially when original file was database or credential file [78d71cc568c6b499]
- App with StrictMode.VmPolicy set to permissive mode (bypassing FileUriExposedException on Android 7+) combined with external Intent sending [78d71cc568c6b499]
- Crash logs or DoS conditions in legitimate apps after receiving malformed file:// Intent (secondary indicator) [78d71cc568c6b499]

## Investigation path
1. **When you identify a suspicious Android app or malware sample, immediately enumerate exported components.** Use `adb shell dumpsys package <pkg>` on a live device or extract and parse AndroidManifest.xml from the APK. Look for `android:exported="true"` combined with intent-filters containing `scheme="file"`, `scheme="content"`, or actions like ACTION_SEND, ACTION_VIEW. Exported components without explicit permission requirements are high-value attack surfaces. [78d71cc568c6b499]

2. **For each exported component with file/content scheme support, trace the code path that handles the incoming Intent URI.** Decompile the APK with jadx or apktool and analyze the Activity/Service/Receiver code. Look for:
   - Intent.getData() or Intent.getParcelableExtra() calls that extract the file URI
   - File I/O operations (FileInputStream, ContentResolver.openInputStream) that read from the URI without validating the path
   - Absence of checks like `checkCallingPermission()`, `checkUriPermission()`, or PackageManager queries to validate caller identity
   - Code that processes the file then returns it via ACTION_SEND Intent or displays it in UI ("relay back" pattern)
   [78d71cc568c6b499]

3. **Reconstruct the exfiltration chain end-to-end.** Build a test APK that crafts a malicious Intent:
   ```java
   Intent intent = new Intent();
   intent.setClassName("com.target.app", "com.target.app.VulnerableActivity");
   intent.setData(Uri.parse("file:///data/data/com.target.app/databases/sensitive.db"));
   intent.setAction(Intent.ACTION_VIEW);
   startActivity(intent);
   ```
   Test whether the target app processes the file and either:
   - Displays the content in UI (allowing screenshots or screen recording)
   - Offers to share the file via ACTION_SEND Intent back to attacker app
   - Crashes with useful stack traces revealing internal paths
   [78d71cc568c6b499]

4. **Check for social engineering amplifiers in the share flow.** When the vulnerable app presents a share sheet:
   - Note if attacker app can manipulate its position in the share list via `android:label` tricks (e.g., "aaaaaaa" prefix to sort first)
   - Identify if file type masking occurs (e.g., database renamed to 'image.jpg' in UI)
   - Check if the share preview reveals file size or other metadata that could expose the real content
   [78d71cc568c6b499]

5. **For confirmed vulnerable apps, identify all sensitive files in the sandbox.** Common high-value targets:
   - Databases: `/data/data/<pkg>/databases/*.db` (user data, credentials, tokens)
   - Shared preferences: `/data/data/<pkg>/shared_prefs/*.xml` (settings, API keys)
   - Internal storage: `/data/data/<pkg>/files/` (documents, cached credentials)
   - External storage accessible via file:// if app has storage permissions
   [78d71cc568c6b499]

6. **Hunt for StrictMode bypass indicators.** On Android 7+ (API 24), file:// Intents should trigger FileUriExposedException. Check decompiled code for:
   ```java
   StrictMode.VmPolicy.Builder builder = new StrictMode.VmPolicy.Builder();
   builder.permitAll(); // or detectFileUriExposure().penaltyLog()
   StrictMode.setVmPolicy(builder.build());
   ```
   This indicates deliberate bypassing of file URI exposure protection, a red flag for Intent-based exfiltration capability. [78d71cc568c6b499]

7. **Correlate with Android audit logs and endpoint telemetry.** If you have MDM or mobile threat defense telemetry:
   - Alert on Intents with file:// scheme where source and target packages differ
   - Flag ACTION_SEND Intents containing database or credential file paths in data URIs
   - Detect share events where displayed filename differs from actual file extension
   [78d71cc568c6b499]

8. **Map the attack to broader campaign infrastructure.** When you identify malicious apps using this technique:
   - Extract C2 domains/IPs from network traffic during exfiltration
   - Check if exfiltrated files are uploaded to attacker servers or remain local in attacker app storage
   - Correlate malicious app package names with known malware families or sideloading campaigns
   [78d71cc568c6b499]

## Detection ideas
- **Static analysis:** Flag Android apps with exported Activities/Services/Receivers where `android:exported="true"` AND intent-filter contains `scheme="file"` or `scheme="content"` AND no `android:permission` attribute is set. This configuration is inherently vulnerable to Intent injection. [78d71cc568c6b499]

- **Runtime behavioral detection:** Alert when an Android app invokes an Intent with:
  - `file://` scheme URI
  - Target component in a different package
  - Data path contains `/data/data/<package>/databases/`, `/data/data/<package>/shared_prefs/`, or other sensitive sandbox paths
  - Action is `android.intent.action.SEND` or `android.intent.action.VIEW`
  Especially when source app has no declared file-sharing relationship with target (no FileProvider configuration). [78d71cc568c6b499]

- **Share sheet monitoring:** Detect share events where the MIME type reported by the share target differs from the file extension in the URI, or where file size suggests database/credential file but displayed name is generic (image.jpg, document.pdf). [78d71cc568c6b499]

- **StrictMode bypass detection:** Flag apps that call `StrictMode.VmPolicy.Builder().permitAll()` or disable `detectFileUriExposure()` checks, especially when combined with external Intent sending code. [78d71cc568c6b499]

## Response checks
- When you identify a vulnerable exported component in a legitimate app, immediately report to the vendor or CERT. Include proof-of-concept Intent code and list of exfiltrable files.
- For enterprise mobile environments, push app blocklists or uninstall commands for confirmed vulnerable versions via MDM.
- Rotate credentials and API keys that could have been exposed via database exfiltration (OAuth tokens, session IDs, encryption keys stored in app databases).
- Review and harden Android app security policies: require explicit permission declarations on all exported components, enforce FileProvider usage for file sharing (no raw file:// URIs), and audit intent-filters for scheme types.
- When malicious apps are identified, extract and analyze exfiltrated data on attacker infrastructure (if accessible via C2 sinkholing or seizure) to determine scope of credential compromise.

## Pitfalls
- **Exported component enumeration via `adb shell dumpsys package` requires a live device.** For bulk analysis of malware samples, automate AndroidManifest.xml extraction from APKs with apktool or androguard and parse XML directly. [78d71cc568c6b499]
- **File extension renaming by legitimate apps masks exfiltration payloads.** Do not rely on displayed file names in share UI or logs; correlate with actual MIME types, file sizes, and source paths to identify database/credential theft. [78d71cc568c6b499]
- **Social engineering success is hard to measure.** The label manipulation trick ("aaaaaaa" prefix in share sheet) may or may not work depending on Android version and launcher. Test on representative devices before assessing likelihood of exploitation. [78d71cc568c6b499]
- **DoS conditions (like the conversation module crash in Google Photos) are secondary findings.** Prioritize file exfiltration paths over DoS when triaging for threat actor capability; DoS can degrade security monitoring but data theft is the primary objective. [78d71cc568c6b499]
- **FileUriExposedException on Android 7+ (API 24) is not a complete mitigation.** Apps can bypass it via StrictMode configuration or by using content:// URIs with overly permissive FileProvider configurations. Always check for bypass indicators. [78d71cc568c6b499]
- **Google VRP rewards ($1,337 for the Google Photos case) indicate medium-high severity local attacks requiring user interaction.** Use reward tiers to calibrate likelihood of in-the-wild exploitation: $1K–$3K bugs are plausible phishing payloads; sub-$500 bugs are lower priority. [78d71cc568c6b499]

## Open questions
- How widespread is the StrictMode bypass pattern in Android malware families? Survey known infostealer and banking trojan samples for permissive VmPolicy configurations.
- Are there automated tools to scan Google Play or third-party app stores for apps with vulnerable exported component configurations?
- What is the distribution of affected apps by category (messaging, photo, file manager, social) and install count?
- Can this technique be chained with accessibility service abuse or overlay attacks to automate user interaction (clicking "share" without user awareness)?

## Sources
- 78d71cc568c6b499-threat: https://servicenger.com/blog/mobile/google-photos-theft-of-database-arbitrary-files-android-vulnerability/