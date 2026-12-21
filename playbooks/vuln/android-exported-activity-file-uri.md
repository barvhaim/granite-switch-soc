---
agent: vuln
version: 1
updated: '2026-12-15'
last_confirmed: '2026-12-15'
sources: 1
claims: 47
single_source_claims: 27
uncited_claims: 20
confidence: low
from_proposal: 20261122-075810.json
---

# Android Exported Activity File URI Exploitation

## When it applies
- Auditing Android applications with exported activities
- Investigating file access vulnerabilities in Android apps
- Reviewing intent handling in activities that accept file:// or content:// URIs
- Hunting for confused deputy attacks where privileged apps access files on behalf of unprivileged callers

## Root cause in one sentence
An exported Android activity accepts file:// URIs via Intent without validating that the calling app has permission to access the specified file path, allowing third-party apps to use the privileged app as a confused deputy to read arbitrary files from its sandbox.

## How it was found
Researcher analyzed Google Photos AndroidManifest.xml, found exported HostPhotoPagerActivity with file:// scheme support, crafted Intent with file:///data/data/com.google.android.apps.photos/databases/gphotos0.db URI, and confirmed Photos opened the file without permission checks. Using Photos' share functionality, the database was exfiltrated back to the attacker app. [78d71cc568c6b499-vuln]

## Trust boundaries
- **Third-party app → exported activity**: Unprivileged apps send Intents to exported activities but should not be able to trigger access to files outside their own sandbox
- **Activity URI parameter → file operations**: Activities accepting file:// URIs must validate caller permissions before opening, sharing, or processing the file
- **App sandbox boundary**: Files in /data/data/com.target.app/ should only be accessible to that app, not to third-party callers via Intent redirection

## Investigation path

### Finding vulnerable exported activities
1. **Extract and analyze AndroidManifest.xml**: Use apktool or jadx to decompile the target APK. Grep AndroidManifest.xml for `android:exported="true"` combined with `<intent-filter>` elements. [78d71cc568c6b499-vuln]
2. **Identify activities accepting URI schemes**: Check intent filters for `<data android:scheme="file"/>`, `<data android:scheme="content"/>`, or `<action android:name="android.intent.action.VIEW"/>`. Activities that accept file:// or content:// URIs are high-value targets. [78d71cc568c6b499-vuln]
3. **Check for permission checks in activity code**: Decompile the activity class and trace how it handles incoming Intents. Look for checkCallingPermission(), checkUriPermission(), or PackageManager queries that validate the caller. If missing, the activity is vulnerable. [78d71cc568c6b499-vuln]
4. **Enumerate sensitive file paths**: Identify high-value files in the app's sandbox: databases (*.db), shared preferences (*.xml), credential stores, cached tokens, internal configuration. For Google Photos: /data/data/com.google.android.apps.photos/databases/gphotos0.db. [78d71cc568c6b499-vuln]

### Testing file access exploitation
5. **Craft malicious Intent with file:// URI**: Build a proof-of-concept Android app that sends an Intent to the vulnerable activity with a file:// URI pointing to a sensitive path in the target app's sandbox. Example:
   ```java
   Intent intent = new Intent();
   intent.setClassName("com.google.android.apps.photos", 
                       "com.google.android.apps.photos.pager.HostPhotoPagerActivity");
   intent.setData(Uri.parse("file:///data/data/com.google.android.apps.photos/databases/gphotos0.db"));
   startActivity(intent);
   ```
   [78d71cc568c6b499-vuln]
6. **Trigger file preview or processing**: Check if the activity opens the file, displays it, or performs operations on it. Many apps preview images, documents, or media without validating access. [78d71cc568c6b499-vuln]
7. **Exfiltrate via share functionality**: If the activity has share/send functionality, use it to relay the file back to your app. Test ACTION_SEND, share sheet, and export features. The Google Photos case used the share sheet to send the database file back to the attacker app. [78d71cc568c6b499-vuln]
8. **Confirm data exfiltration**: Verify that your app received the file content. For databases, check if schema and records are intact. For credentials, check if tokens or passwords are readable. [78d71cc568c6b499-vuln]

### Testing denial-of-service variants
9. **Test with malformed or unexpected URIs**: Send file:// URIs pointing to non-existent paths, special files (/dev/null, /proc/), or paths with unexpected formats. The Google Photos conversation module crashed with IllegalArgumentException when processing certain URIs. [78d71cc568c6b499-vuln]
10. **Check for persistent DoS**: Some crashes corrupt app state, causing persistent failures on restart. Test whether the app recovers after force-stop or requires reinstall. [78d71cc568c6b499-vuln]

## Variant hypotheses
- **Other exported activities in the same app**: If one activity is vulnerable, check all other exported activities in the app for similar file URI handling. [78d71cc568c6b499-vuln]
- **Other apps from the same vendor**: Google Photos' vulnerability may exist in other Google apps (Drive, Gmail, Docs) with file preview features and exported activities. [78d71cc568c6b499-vuln]
- **Other URI schemes**: Test content://, android.resource://, and custom schemes (app-specific) for similar confused deputy issues. [78d71cc568c6b499-vuln]
- **Other file operations**: Beyond preview and share, test whether exported activities expose copy, move, delete, or modify operations on file:// URIs. [78d71cc568c6b499-vuln]

## Detection ideas
- **Monitor Intents to exported activities with file:// URIs**: Alert when an Intent from a third-party app targets an exported activity with a file:// URI pointing to /data/data/<target_app>/. [78d71cc568c6b499-vuln]
- **ACTION_SEND with internal file paths**: Flag share Intents where the shared URI originates from the app's internal storage but the initiating app differs from the owner. [78d71cc568c6b499-vuln]
- **Anomalous MIME types in share sheet**: Legitimate photo apps share image/jpeg or image/png; sharing application/octet-stream or application/x-sqlite3 is suspicious. [78d71cc568c6b499-vuln]
- **Crashed activities with URI parsing errors**: Monitor logcat for IllegalArgumentException, SecurityException, or FileNotFoundException in exported activities, especially those handling file:// URIs. [78d71cc568c6b499-vuln]

## Pitfalls
- **Don't assume android:exported="false" by default**: On Android <12, activities with intent-filters are exported by default unless explicitly set to false. Always check the manifest, not assumptions. [78d71cc568c6b499-vuln]
- **Content URIs are not inherently safer**: While content:// URIs have better permission models, apps can grant URI permissions that bypass normal checks. Test both file:// and content:// schemes. [78d71cc568c6b499-vuln]
- **Share sheet position matters for social engineering**: The android:label attribute determines app order in the share sheet. Apps with lexicographically early labels ("aaa", "000") appear at the top, increasing exploitation success. [78d71cc568c6b499-vuln]
- **Local-only vulnerability ≠ low severity**: Third-party apps are local to the device. File exfiltration from a privileged app's sandbox is high severity regardless of network requirements. [78d71cc568c6b499-vuln]

## Code review checklist
When auditing Android activities for file URI vulnerabilities:
1. Grep AndroidManifest.xml for `android:exported="true"` and `<intent-filter>` entries
2. For each exported activity, check if intent filters accept file:// or content:// schemes
3. Decompile the activity and trace Intent handling in onCreate(), onNewIntent(), and onActivityResult()
4. Verify that the activity calls checkCallingPermission() or checkUriPermission() before accessing the file
5. Test with file:// URIs pointing to sensitive paths in the app's sandbox (/data/data/, /databases/, /shared_prefs/)
6. Check if share/export functionality relays the file without re-validating ownership
7. Test edge cases: non-existent paths, special files, malformed URIs, paths outside sandbox

## Real-world example: Google Photos HostPhotoPagerActivity file exfiltration
Google Photos (5+ billion installs) exported com.google.android.apps.photos.pager.HostPhotoPagerActivity with an intent filter supporting file:// URIs. A third-party app sent an Intent with file:///data/data/com.google.android.apps.photos/databases/gphotos0.db as the URI. Photos opened the database in preview mode without checking caller permissions. The attacker used Photos' share sheet to send the database back to their app, achieving arbitrary file read from Photos' sandbox. A variant targeting the conversation module with malformed URIs caused IllegalArgumentException ("baseUrl is not a fife Url"), triggering permanent DoS of the conversation feature. [78d71cc568c6b499-vuln]

**Attack surface**: Any Android device with Google Photos installed, exploitable by any third-party app with no special permissions.

**Impact**: Arbitrary file read from Google Photos sandbox, including SQLite database with user photo metadata, album information, and potentially cached image paths. DoS of conversation module.

## Takeaways
- When auditing Android apps, grep AndroidManifest.xml for android:exported="true" combined with intent-filter elements, then check if those activities handle file:// or content:// URIs without validating caller permissions via checkCallingPermission or PackageManager queries. [78d71cc568c6b499-vuln]
- Exported activities that accept URIs and perform operations (preview, share, open) are confused deputy candidates: test by passing file:// URIs to paths the calling app shouldn't access (/data/data/<target_app>/). [78d71cc568c6b499-vuln]
- Chain component trust boundaries: even if direct file access fails, check if the privileged app will relay the file back via share/send Intent after processing. The Google Photos case exfiltrated the database via share sheet after the activity opened it. [78d71cc568c6b499-vuln]
- For Android apps with 'share' functionality, trace how URIs flow from initial Intent receipt through share sheet back to caller—missing validation at activity entry is the root cause even if share itself is secure. [78d71cc568c6b499-vuln]
- DoS conditions in Android often appear when unexpected URI schemes or malformed paths hit string validation or parsing code—test edge cases like non-standard schemes, special files, and paths outside expected directories. [78d71cc568c6b499-vuln]
- Dynamic testing with crafted Intents is essential: manifest analysis alone won't reveal whether permission checks exist in code. Build a PoC app that sends file:// URIs to the target activity and monitor logcat for access attempts. [78d71cc568c6b499-vuln]

## Open questions
- What specific code in HostPhotoPagerActivity handled the file:// URI without checking caller permissions?
- Were other exported activities in Google Photos vulnerable to similar file:// URI manipulation?
- What is the complete list of file types and paths that could be exfiltrated beyond the database?
- Why did the conversation module crash specifically with "fife URL" validation error—what is the expected fife URL format?
- Were other Google apps using similar exported activity patterns vulnerable?

## Sources
- 78d71cc568c6b499-vuln: https://servicenger.com/blog/mobile/google-photos-theft-of-database-arbitrary-files-android-vulnerability/ (Google Photos HostPhotoPagerActivity exported activity file:// URI exploitation, arbitrary file read and DoS)
