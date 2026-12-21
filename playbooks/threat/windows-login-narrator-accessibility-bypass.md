---
agent: threat
version: 1
updated: '2026-12-15'
last_confirmed: '2026-12-15'
sources: 1
claims: 54
single_source_claims: 19
uncited_claims: 35
confidence: low
from_proposal: 20261130-160919.json
---

# Pre-authentication code execution via Windows accessibility features (Narrator, WsiAccount, USB autoplay)

## When it applies
- Physical access investigations where code execution occurred without user authentication.
- Windows login screen exploitation or bypass techniques.
- Attacks leveraging accessibility features (Narrator, Magnifier, On-Screen Keyboard) at the login screen.
- Incidents involving ephemeral accounts (WsiAccount) or USB-based code execution.

## Triage signals
- Narrator.exe launched from the login screen before user authentication. [374b04a871cd34f4]
- SystemSettings.exe spawned with WsiAccount as the parent process. [374b04a871cd34f4]
- USB device insertion events correlated with Explorer.exe spawning child processes from removable media paths at the login screen. [374b04a871cd34f4]
- Registry modifications to AutoplayHandlers or AutoRun keys by WsiAccount. [374b04a871cd34f4]
- Process creation from USB paths (D:\, E:\, etc.) without user authentication, especially with medium-integrity WsiAccount as the parent. [374b04a871cd34f4]

## Investigation path
1. **When investigating pre-authentication code execution, check for accessibility feature usage at the login screen.** Narrator, Magnifier, and On-Screen Keyboard can be invoked via keyboard shortcuts (Windows+U, Windows++, etc.) without authentication. These features may expose off-screen UI components or interact with background processes. [374b04a871cd34f4]

2. **For Narrator-based attacks, reconstruct the navigation path to SystemSettings.** Narrator can focus on off-screen WsiAccount components (the ephemeral account used during login prompts) that are invisible but accessible via screen-reader navigation. Check process telemetry for:
   - Narrator.exe launch from winlogon.exe or LogonUI.exe
   - Focus events or accessibility API calls targeting WsiAccount elements
   - SystemSettings.exe spawned by Narrator or WsiAccount context
   [374b04a871cd34f4]

3. **Investigate USB autoplay configuration changes by WsiAccount.** WsiAccount is ephemeral but can persist settings that affect future sessions. Check registry keys:
   - `HKEY_CURRENT_USER\Software\Microsoft\Windows\CurrentVersion\Explorer\AutoplayHandlers` (per-user autoplay settings)
   - `HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\AutoRun` (system-wide autoplay)
   
   Look for modifications by WsiAccount or at timestamps correlating with Narrator/SystemSettings activity. [374b04a871cd34f4]

4. **Correlate USB insertion events with Explorer.exe and child process creation.** When USB autoplay is configured for WsiAccount, inserting a USB device triggers Explorer.exe to open automatically in WsiAccount context. Hunt for:
   - USB device insertion events (Event ID 2003, 2102, 2100 in System log, or USBStor registry changes)
   - Explorer.exe launched by WsiAccount within seconds of USB insertion
   - Child processes spawned from removable media paths (D:\*, E:\*, etc.)
   [374b04a871cd34f4]

5. **Check process integrity levels to scope impact.** Code execution via this technique occurs at medium integrity level under WsiAccount, not SYSTEM or high integrity. This limits some attack capabilities (no kernel driver loading, restricted registry/filesystem access) but still allows:
   - Arbitrary code execution without authentication
   - Credential harvesting from USB-based tools
   - Network connections, lateral movement reconnaissance
   [374b04a871cd34f4]

6. **Hunt for variants using other accessibility features.** Magnifier.exe, osk.exe (On-Screen Keyboard), and other accessibility tools may expose similar attack surfaces. Check whether they can launch SystemSettings, Explorer, or control-panel components from the login screen. [374b04a871cd34f4]

7. **Review the broader vulnerability class (CERT/CC VU#789985).** This attack is a specific demonstration of off-screen UI component accessibility via screen readers. Investigate what other hidden dialogs, background windows, or system components are accessible via Narrator navigation at the login screen. [374b04a871cd34f4]

8. **For forensic analysis, extract WsiAccount activity logs.** WsiAccount is ephemeral and cleans up after login, but some artifacts persist:
   - Registry keys modified by WsiAccount (AutoplayHandlers, etc.)
   - Process creation logs showing WsiAccount as parent
   - USB device history and autoplay events
   [374b04a871cd34f4]

## Detection ideas
- **Monitor for Narrator.exe launch from login screen (parent: LogonUI.exe or winlogon.exe) followed by SystemSettings.exe spawn with WsiAccount as parent.** This sequence is unusual and indicates potential exploitation. [374b04a871cd34f4]
- **Alert on USB device insertion events at the login screen (before user authentication) combined with Explorer.exe spawning child processes from removable media paths.** Legitimate USB insertion at login rarely triggers code execution. [374b04a871cd34f4]
- **Hunt for registry modifications to AutoplayHandlers or AutoRun keys by WsiAccount.** WsiAccount should not persist settings; any registry writes are suspicious. [374b04a871cd34f4]
- **Detect accessibility binary launches (Narrator.exe, Magnifier.exe, osk.exe) from the login screen that subsequently spawn SystemSettings.exe, Explorer.exe, or control-panel components.** Build a baseline of legitimate accessibility feature usage patterns. [374b04a871cd34f4]
- **Flag process creation from USB paths (D:\, E:\, F:\) where the parent process is WsiAccount or the user is not authenticated.** Cross-reference with USB insertion events to confirm timing. [374b04a871cd34f4]

## Response checks
- Disable unnecessary accessibility features at the login screen if your environment does not require them. Group Policy: `Computer Configuration > Administrative Templates > Windows Components > Logon Screen > Do not display accessibility features`.
- Review and restrict USB device usage at the login screen via Group Policy or device control software.
- Audit AutoplayHandlers and AutoRun registry keys for unauthorized modifications. Reset to defaults if suspicious entries are found.
- After confirming this technique was used, hunt for persistence mechanisms that may have been installed via the medium-integrity WsiAccount context (scheduled tasks, registry run keys, non-admin startup folder entries).
- Educate physical security teams that accessibility features at the login screen can be abused for code execution. Physical access controls remain critical.

## Pitfalls
- This is not a BitLocker bypass despite vendor framing. TPM-only BitLocker configurations decrypt the disk before the login prompt appears, so login-screen attacks occur after disk decryption. Attacks that require physical access to an already-decrypted system are distinct from pre-boot encryption bypasses. [374b04a871cd34f4]
- Medium-integrity WsiAccount context limits attack capabilities compared to SYSTEM-level pre-boot execution. The attacker cannot load kernel drivers, modify high-integrity registry keys, or access files protected by SYSTEM-level ACLs. Assess impact based on medium integrity, not full SYSTEM compromise. [374b04a871cd34f4]
- Accessibility features at the login screen are legitimate functionality for users with disabilities. Disabling them entirely may violate accessibility requirements or organizational policies. Balance security hardening with accessibility needs. [374b04a871cd34f4]
- The ephemeral nature of WsiAccount means some forensic artifacts are automatically cleaned up after login. Registry modifications and process logs may be the only persistent evidence. Collect telemetry in real-time or from memory dumps if investigating a live system. [374b04a871cd34f4]
- This technique requires physical access to the login screen. It is not remotely exploitable without prior remote access to trigger accessibility features (e.g., via RDP or remote assistance). Prioritize physical security controls. [374b04a871cd34f4]
- Vulnerability naming with dramatic suffixes ('-shell', 'Nightmare', 'FastUnlock') is increasingly used for marketing. Prioritize technical impact assessment over branding. [374b04a871cd34f4]

## Open questions
- What is the complete attack chain documented in the original writeup referenced but not linked?
- Does this technique work on all Windows versions or only specific builds?
- What other off-screen UI components are accessible via Narrator during login that could be chained for similar attacks?
- Are there other accessibility features beyond Narrator that expose similar WsiAccount manipulation?
- What is the exact scope of CERT/CC VU#789985, and what other demonstrations have been published?
- Can this technique be adapted to work without requiring a Microsoft Account to be configured?
- What forensic artifacts are left by WsiAccount activity during this exploitation?

## Sources
- 374b04a871cd34f4-threat: https://infosec.exchange/@wdormann.rss#9e1f4ec3fd7f
