---
agent: threat
version: 1
updated: '2026-12-15'
last_confirmed: '2026-12-15'
sources: 1
claims: 71
single_source_claims: 16
uncited_claims: 55
confidence: low
from_proposal: 20261118-163111.json
---

# Android lock screen bypass via physical access and race conditions

## When it applies
- Mobile device forensics and incident response for Android devices (especially Google Pixel) where physical access lock screen bypass is suspected.
- Security research on Android lock screen mechanisms, security UI components, and state machine vulnerabilities.
- Investigations of unauthorized device access where traditional password/PIN cracking or forensic tools were not used.
- Physical security assessments where threat model includes brief physical access to locked devices.

## Triage signals
- Device unlocked without entering correct PIN/password/pattern, but with evidence of SIM card manipulation (SIM tray ejected, different SIM inserted). [8bec58ac89c6553b-threat]
- Fingerprint authentication accepted immediately after device reboot before PIN/password entry (violates Android's "before first unlock" security model). [8bec58ac89c6553b-threat]
- Device stuck on boot screen ("Pixel is starting...") after SIM PIN lockout and PUK reset on fresh boot. [8bec58ac89c6553b-threat]
- Forensic timeline showing SIM PIN lockout events (3+ failed PIN attempts), PUK reset, then full device unlock without lock screen credential entry. [8bec58ac89c6553b-threat]
- CVE-2022-20465 indicators: Google Pixel phones (all models up to November 2022 patch), Android security screen stack race condition exploitation. [8bec58ac89c6553b-threat]

## Investigation path
1. **Verify device state and patch level to determine vulnerability window.** Check Android security patch level in Settings → About phone → Android security patch level. CVE-2022-20465 affects all Google Pixel phones with patches **before** November 2022. If patch level is October 2022 or earlier, device is vulnerable. Also check device model and Android version, as exploit was confirmed on Pixel 5 and Pixel 6. [8bec58ac89c6553b-threat]

2. **Reconstruct physical access timeline and SIM manipulation events.** Query device logs, forensic timeline, and physical security records:
   - When was device last in legitimate user's possession (lock screen active)?
   - When was SIM tray ejected (physical logs, security camera footage)?
   - Was a different SIM card inserted (carrier logs, IMEI/IMSI changes)?
   - How many SIM PIN entry attempts were logged?
   - When was PUK reset performed (timestamp from carrier logs or device logs)?
   - When was device subsequently unlocked without lock screen credentials?
   
   This establishes whether the exploitation window (physical access + SIM swap + PUK reset) aligns with unauthorized access. [8bec58ac89c6553b-threat]

3. **Test the exploitation primitive to confirm vulnerability (controlled environment only).** **WARNING: This is for security research or controlled forensic testing only. Do not test on production devices without authorization.** The exploitation sequence is:
   - **From locked state (NOT fresh boot):** Hot-swap the SIM tray while device is locked. Insert attacker-controlled SIM with known PIN and PUK.
   - Deliberately enter wrong PIN 3 times to trigger PUK requirement.
   - Enter known PUK code and set new PIN.
   - Observe if device bypasses lock screen and shows home screen without entering device lock screen credentials.
   
   If bypass succeeds, the device is vulnerable to CVE-2022-20465. If starting from fresh boot (before first unlock), the exploit causes device to get stuck on "Pixel is starting..." screen instead of full bypass. [8bec58ac89c6553b-threat]

4. **Analyze the root cause: race condition in security screen stack dismiss() function.** According to the Android open source patch analysis, the vulnerability stems from:
   - Android security screens are "stacked" (multiple screens can be active: fingerprint, PIN, PUK)
   - SIM PUK component calls `dismiss()` function without specifying target screen type
   - Background SIM monitoring service changes active security screen **after** PUK reset initiated but **before** `dismiss()` executes
   - Non-type-checked `dismiss()` call removes wrong security screen from stack (fingerprint/lock screen instead of PUK screen)
   - Device grants full access because it believes security screen was legitimately dismissed
   
   The fix added a `SecurityMode` parameter to `dismiss()` to explicitly target screen types, preventing unintended dismissal. [8bec58ac89c6553b-threat]

5. **For proactive hunting in Android source code, grep for similar race condition patterns in security UI components.** Search AOSP codebase for:
   - Callers of `dismiss()` or stack-popping functions on security UI components that do NOT pass explicit type/mode parameters
   - Functions that operate on 'current' security screen state without checking if background services modified that state
   - Security-critical state transitions during external hardware events (SIM insertion/removal, USB, NFC, battery events)
   
   Use pattern: `grep -r "dismiss()" frameworks/base/packages/SystemUI/src/com/android/keyguard/` and trace background services that might modify security screen state between check and use. [8bec58ac89c6553b-threat]

6. **Test edge cases involving external hardware events during sensitive state transitions.** Beyond SIM card manipulation, test other hardware events that might trigger similar race conditions:
   - SIM insertion/removal during lock screen credential reset
   - USB cable connection during authentication
   - NFC tag presentation during lock screen
   - SD card insertion/removal during boot
   - Battery death/recharge during authentication flows
   
   These trigger background handlers that can race with main authentication flow. For each event, document whether security screen state is properly preserved. [8bec58ac89c6553b-threat]

7. **Assess scope across Android vendors and device models.** CVE-2022-20465 was confirmed on Google Pixel 5 and Pixel 6. Check:
   - Which other Android vendors incorporate the same security screen stack architecture?
   - Are Samsung, OnePlus, Xiaomi, Motorola devices using similar code paths?
   - Do OEM-modified Android versions (OneUI, MIUI, OxygenOS) have equivalent vulnerabilities?
   - Query CVE databases and vendor security bulletins for related lock screen bypass CVEs in the same timeframe (Q4 2022).
   
   This scopes the impact beyond Google devices. [8bec58ac89c6553b-threat]

8. **For incident response: correlate with other physical access indicators.** If lock screen bypass is suspected, check for:
   - Unauthorized data access or exfiltration (file timestamps, cloud sync logs, app usage logs)
   - Installation of surveillance apps or spyware after bypass
   - Credential theft (saved passwords, authentication tokens, session cookies)
   - Device configuration changes (disabled Find My Device, added new fingerprints/face scans)
   - Physical tampering evidence (scratches near SIM tray, adhesive residue, modified screws)
   
   Physical bypass is often followed by persistent compromise; scope full impact. [8bec58ac89c6553b-threat]

## Detection ideas
- **Forensic timeline anomaly:** Alert when device logs show SIM PIN lockout (3+ failed attempts) followed by PUK reset, then device unlock **without** corresponding lock screen credential entry (PIN/password/pattern entry event missing from logs). [8bec58ac89c6553b-threat]
- **Fingerprint authentication before first unlock:** Flag fingerprint authentication events that occur within minutes of device reboot/power-on, before any PIN/password entry. This violates Android's "before first unlock" (BFU) security model. [8bec58ac89c6553b-threat]
- **SIM swap during locked state:** Monitor for SIM card changes (IMSI/ICCID changes) while device is in locked state, especially if followed by PIN lockout and PUK reset within short timeframe. [8bec58ac89c6553b-threat]
- **Stuck boot screen after PUK reset:** Device stuck on boot animation ("Pixel is starting...") immediately after SIM PUK reset suggests attempted exploitation from Before First Unlock state. [8bec58ac89c6553b-threat]

## Response checks
- Patch all Android devices to November 2022 security patch level or later to remediate CVE-2022-20465.
- For devices that cannot be patched (EOL devices, delayed vendor updates), implement physical security controls: device lanyards, lockboxes, tamper-evident seals on SIM trays.
- Audit device logs for suspicious SIM events: review all SIM PIN lockout and PUK reset events in recent history, correlate with device unlock events and user activity.
- Rotate credentials and secrets accessible from potentially compromised devices: passwords, authentication tokens, encryption keys, session cookies.
- Implement mobile device management (MDM) policies that enforce remote wipe capabilities and detect unauthorized device access.
- For high-security environments, consider devices with hardware-backed lock screen security that does not rely on software state machines (e.g., devices with Titan M security chip and verified boot).

## Pitfalls
- **Exploitation path differs between locked state and fresh boot state.** The full bypass (lock screen completely bypassed, home screen accessed) only works from **locked state** where device has been unlocked before. From **fresh boot** (before first unlock), the exploit causes device to get stuck on boot screen instead. Test both paths separately during security research. [8bec58ac89c6553b-threat]
- **Attacker needs their own SIM with known PIN and PUK.** This is not a "universal bypass" that works without preparation. Attacker must bring their own PIN-locked SIM card and know its PUK code. This limits opportunistic exploitation but does not prevent targeted attacks. [8bec58ac89c6553b-threat]
- **Scope of fix indicates architectural robustness.** The fix required adding `SecurityMode` parameter across multiple files, not just a one-line patch. This suggests the security screen stack architecture may have other similar vulnerabilities where dismiss/pop operations lack proper type checking. Do not assume one patch eliminates all related bugs. [8bec58ac89c6553b-threat]
- **Physical demonstration accelerates fix timelines.** The researcher's initial disclosure was closed as duplicate with poor vendor response, but in-person demos at security conference (ESCAL8) appeared to shift priority and accelerate patching. For high-impact vulnerabilities with slow vendor response, physical demonstration (with authorization) can be more effective than written reports. [8bec58ac89c6553b-threat]
- **Hot-swapping hardware components is a viable attack vector research area.** Beyond SIM cards, consider SD cards, USB-C accessories, NFC tags, and other hot-swappable components as potential state machine attack surfaces. These create asynchronous event handlers that can race with security-critical flows. [8bec58ac89c6553b-threat]
- **Race conditions in security UI are weaponizable.** When auditing mobile OS code, do not assume synchronous execution in security flows. Attackers can weaponize network latency, hardware events, or background service timing to manipulate state machines. Test all state transitions with artificial delays and concurrent events. [8bec58ac89c6553b-threat]

## Open questions
- Which other Android vendors beyond Google Pixel were affected by CVE-2022-20465?
- What was the content and timeline of the original duplicate report that preceded this disclosure?
- Were there any observed in-the-wild exploitations of this vulnerability before the November 2022 patch?
- What specific background component was monitoring SIM state and changing the active security screen?
- Does the refactored `dismiss()` function with `SecurityMode` parameter prevent all similar race conditions, or could other security screen types still be vulnerable?
- Are there similar race conditions in biometric authentication flows (face unlock, fingerprint) that could be triggered by hardware events?

## Sources
- 8bec58ac89c6553b-threat: https://bugs.xdavidhu.me/google/2022/11/10/accidental-70k-google-pixel-lock-screen-bypass/
