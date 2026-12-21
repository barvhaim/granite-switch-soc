---
agent: vuln
version: 1
updated: '2026-12-15'
last_confirmed: '2026-12-15'
sources: 1
claims: 48
single_source_claims: 19
uncited_claims: 29
confidence: low
from_proposal: 20261120-091326.json
---

# Android Intent Handling: Confused Deputy and Missing User Confirmation

## When it applies
- Auditing Android apps that register intent filters for privileged actions (ACTION_SENDTO, ACTION_CALL, ACTION_VIEW with scheme handlers)
- Reviewing default handlers for system functions (SMS, dialing, payments, sharing)
- Investigating permission bypasses where unprivileged apps trigger privileged operations
- Analyzing Wear OS apps and other form-factor-specific Android variants

## Root cause pattern
An app with privileged permissions (like SEND_SMS) registers an intent filter for an action (like ACTION_SENDTO with sms:/smsto:/mms:/mmsto: schemes) and handles those intents without requiring:
1. **User confirmation**: No UI prompt or confirmation dialog before performing the privileged action
2. **Caller permission checks**: No validation that the calling app possesses the required permission (SEND_SMS)
3. **User interaction context**: Intent can be triggered programmatically without user gesture

This creates a **confused deputy** vulnerability: the privileged app acts on behalf of unprivileged callers, performing actions they shouldn't be able to trigger. [f1fd36e78f7583ea]

Key indicators:
- Intent filter with `<data android:scheme="sms"/>` or similar privileged schemes
- Activity with `android:exported="true"` (implicit if intent-filter present)
- No user-facing confirmation UI before sensitive action
- Caller identity not validated in intent handler

## Investigation path

### Finding vulnerable intent handlers
1. **Enumerate intent filters in AndroidManifest.xml**: Extract or decompile the APK, grep for `<intent-filter>` declarations. Focus on:
   - ACTION_SENDTO, ACTION_SEND, ACTION_VIEW, ACTION_DIAL, ACTION_CALL
   - Scheme handlers: `sms:`, `smsto:`, `mms:`, `mmsto:`, `tel:`, `mailto:`, payment URIs
   - Activities that handle these without user-facing UI [f1fd36e78f7583ea]
2. **Check exported status**: Verify if the activity/service is exported (accessible to other apps). If `android:exported="false"` is missing and an intent-filter exists, it's implicitly exported. [f1fd36e78f7583ea]
3. **Trace intent handling code**: Decompile the app (jadx, apktool) and find the Activity/Service that handles the intent. Check for:
   - Confirmation dialogs before sensitive actions (startActivity with result, AlertDialog)
   - Caller permission checks (`checkCallingPermission()`, `checkCallingOrSelfPermission()`)
   - User gesture requirements (`startActivityIfNeeded()`, touch event listeners) [f1fd36e78f7583ea]
4. **Test with proof-of-concept app**: Create a minimal Android app that issues the vulnerable intent:
   ```java
   Intent intent = new Intent(Intent.ACTION_SENDTO);
   intent.setData(Uri.parse("smsto:+1234567890"));
   intent.putExtra("sms_body", "Test message");
   startActivity(intent);
   ```
   Deploy to test device (physical device or emulator matching the target OS version/form factor). Check if message is sent without user interaction. [f1fd36e78f7583ea]

### Wear OS and form-factor variants
5. **Test on target form factor**: Wear OS, Android TV, Android Auto may have different default handlers or UI constraints. Install the vulnerable app on the specific form factor and test intent invocation. [f1fd36e78f7583ea]
6. **Check for alternative invocation methods**: Beyond `startActivity()`, test if Tiles (Wear OS), Complications, or background services can trigger the intent. [f1fd36e78f7583ea]

### Confirming impact
7. **Verify unprivileged execution**: Ensure the PoC app does **not** declare SEND_SMS or equivalent permission in its manifest. Successful exploitation must work from any installed app. [f1fd36e78f7583ea]
8. **Test multiple URI schemes**: If one scheme (sms:) is vulnerable, test related schemes (smsto:, mms:, mmsto:) as they may share the same handler. [f1fd36e78f7583ea]

## Variant hypotheses
- **Other privileged intent handlers**: Check default handlers for ACTION_CALL (tel: scheme), ACTION_VIEW with payment URIs (bitcoin:, ethereum:), file sharing (content:// providers), location sharing (geo:). [f1fd36e78f7583ea]
- **Other Google apps on Wear OS**: If Google Messages on Wear OS has this pattern, check Google Phone, Google Assistant, Google Pay, and other first-party apps with Wear OS variants. [f1fd36e78f7583ea]
- **Third-party messaging apps**: WhatsApp, Telegram, Signal, Facebook Messenger—check if their Wear OS or Android TV versions register similar intent filters without confirmation. [f1fd36e78f7583ea]
- **System apps with privileged permissions**: Default dialer, contacts app, calendar app—any system app that handles intents for privileged operations.
- **Other form factors**: Android TV's ACTION_VIEW handlers for media URIs, Android Auto's ACTION_DIAL handlers for calling.

## Exploitation
### CVE-2025-12080: Google Messages on Wear OS
Google Messages for Wear OS registered intent filters for ACTION_SENDTO with sms:, smsto:, mms:, and mmsto: URI schemes. When another app issued such an intent, Google Messages would send the message without user confirmation or permission check.

**Attack steps**:
1. Attacker app (no special permissions) is installed on Pixel Watch or other Wear OS device
2. Attacker app invokes:
   ```kotlin
   val intent = Intent(Intent.ACTION_SENDTO).apply {
       data = Uri.parse("smsto:+1234567890")
       putExtra("sms_body", "Malicious message")
   }
   startActivity(intent)
   ```
3. Google Messages handles the intent and sends SMS without user interaction
4. Victim is unaware message was sent [f1fd36e78f7583ea]

**Impact**: Silent message sending from any installed app, SMS phishing/spam, financial fraud via premium-rate numbers.

## Detection ideas
- **Static analysis**: Scan AndroidManifest.xml for intent-filters with sensitive schemes (sms, tel, geo, payment URIs) where the handling activity is exported and doesn't have confirmation UI.
- **Dynamic monitoring**: On-device monitoring for intent invocations to privileged handlers (ACTION_SENDTO, ACTION_CALL) from apps lacking corresponding permissions. Alert when unpermissioned app successfully triggers privileged action.
- **Runtime permission checks**: Instrument Android framework to log when a privileged action (SMS send, call initiation) occurs without matching caller permission.
- **User-facing alerts**: Modify system to show notification when background/non-interactive intent triggers privileged action, even if the handler app doesn't show UI.

## Pitfalls
- **Intent filters are implicitly exported**: If `android:exported` is not explicitly set to `false` and an intent-filter exists, the component is exported to all apps. Don't assume default is safe. [f1fd36e78f7583ea]
- **User-facing UI doesn't mean confirmation**: An app may show a message sending UI, but if the intent already populated all fields (recipient, body), the user might just tap send habitually without reviewing. Confirmation means the user must **choose** to proceed, not just witness the action.
- **Caller identity is not automatically validated**: `getCallingPackage()` can be spoofed via intermediaries. Use `checkCallingPermission()` to verify the **entire call chain** has required permissions.
- **Form factor matters**: Wear OS lacks full keyboard/screen for complex confirmation flows, but this doesn't excuse missing confirmation—minimal confirmation dialogs are still required. [f1fd36e78f7583ea]

## Takeaways
- When auditing Android apps for intent handling security, enumerate every intent-filter in AndroidManifest.xml that handles privileged actions (ACTION_SENDTO with sms:/tel:, ACTION_CALL, ACTION_VIEW with payment URIs), then trace the handler Activity to verify user confirmation is required before executing the sensitive action. Grep for `<intent-filter>` + `<data android:scheme="sms"/>` and similar. [f1fd36e78f7583ea]
- Confused deputy pattern in Android: when a privileged app accepts intents from unprivileged callers, it must validate that the caller has appropriate permissions (via `checkCallingPermission()`) or require user confirmation before acting. Intent handlers are trust boundaries. [f1fd36e78f7583ea]
- To find variants: enumerate default handlers for ACTION_SENDTO, ACTION_CALL, ACTION_VIEW on Android variants (Wear OS, Android TV, Auto) via `dumpsys package` or by testing intent resolution. Check if handlers require user confirmation or permission checks. Test handlers for tel:, mailto:, geo:, and payment URI schemes. [f1fd36e78f7583ea]
- Intent-based vulnerabilities don't require special permissions in the attacker app—any installed app can invoke implicit intents. The vulnerability is in what the **receiving app does**, not what the caller can do. Focus exploitation checks on the deputy's behavior. [f1fd36e78f7583ea]
- When reviewing Android apps that perform privileged actions, verify sensitive operations can't be triggered solely by external intent invocation. Check if activity is exported (`android:exported` in manifest, or implicit via intent-filter), whether it validates caller identity (`checkCallingPermission()`), and whether user interaction is required before completing the action (confirmation dialog, gesture requirement). [f1fd36e78f7583ea]
- Form-factor-specific Android variants (Wear OS, TV, Auto) may have different UI constraints or default handlers than phone Android—test vulnerabilities on the actual target form factor. Wear OS apps may omit confirmation flows due to smaller screens, creating higher-severity vulnerabilities. [f1fd36e78f7583ea]

## Sources
- f1fd36e78f7583ea: https://towerofhanoi.it/writeups/cve-2025-12080/ (CVE-2025-12080: Google Messages for Wear OS ACTION_SENDTO intent handler, silent message sending without user confirmation or SEND_SMS permission check)
