---
agent: threat
version: 1
updated: '2026-12-15'
last_confirmed: '2026-12-15'
sources: 1
claims: 53
single_source_claims: 48
uncited_claims: 5
confidence: low
from_proposal: 20261211-080341.json
---

# Commercial mobile spyware with OS-level persistence (Paragon pattern)

## When it applies
- Apple spyware threat notifications sent to high-risk users (politicians, journalists, activists, dissidents, opposition figures).
- Mobile device investigations where standard remediation (reboot, OS update) fails to remove spyware or prevent reinfection.
- Incidents involving commercial spyware vendors (Paragon Solutions, NSO Group, Cytrox, Intellexa) targeting government critics or politically exposed persons.
- iOS or Android forensics where spyware exfiltrates messaging app content (Signal, WhatsApp, Telegram) despite app-level encryption.
- Repeated exploitation of the same device over weeks or months despite interim security measures.

## Triage signals
- Apple spyware threat notification received by user, especially if user is politically exposed, opposition figure, journalist, or activist. [1dbaedce1ca1b37a]
- Device shows signs of compromise (battery drain, unexplained data usage, performance degradation) that persist after reboot and OS update. [1dbaedce1ca1b37a]
- Repeated unexplained infections on the same device over time, with new exploitation following major political events or public activities. [1dbaedce1ca1b37a]
- User reports infection delivery via direct message on WhatsApp, Signal, or SMS from unknown phone numbers. [1dbaedce1ca1b37a]
- Exfiltration of messaging app content (call history, messages, media) from end-to-end encrypted platforms. [1dbaedce1ca1b37a]
- Temporal clustering: exploitation events occurring within hours/days of press conferences, court filings, election events, or other high-profile public activities by target. [1dbaedce1ca1b37a]

## Investigation path
1. **When you receive an Apple spyware threat notification or suspect mobile compromise, immediately request physical device access for forensic examination.** Remote analysis is insufficient; OS-level persistence requires filesystem access. Citizen Lab examined the Thai politician's device physically after October 2025 Apple notification. [1dbaedce1ca1b37a]
2. **Establish infection timeline from device logs, file timestamps, and notification dates.** Correlate: (a) Apple threat notification date; (b) file creation/modification timestamps for suspicious artifacts; (c) network traffic patterns; (d) user's public activity calendar. For the Paragon case, timeline showed three separate February 2025 infections, then reinfection in March, May, and June. [1dbaedce1ca1b37a]
3. **Examine iOS system files for unauthorized modifications.** Focus on: (a) system binaries in /System/Library; (b) launch daemons and agents in /Library/LaunchDaemons and /Library/LaunchAgents; (c) kernel extensions or drivers; (d) configuration files for system services. Paragon's persistence mechanism involved modifying iOS system files during initial infection to facilitate later reinfection. [1dbaedce1ca1b37a]
4. **Correlate exploitation timing with target's public activities and political events.** Map each exploitation or reinfection event to: press conferences, election announcements, court filings, legislative votes, opposition party activities, media appearances, travel schedules. For the Thai case, each exploitation coincided with critical political events: election press conference (February), speaker of house announcement (March), constitutional court petition (May/June). This temporal clustering strengthens attribution to state-sponsored surveillance. [1dbaedce1ca1b37a]
5. **Analyze spyware exfiltration capabilities from artifacts and network telemetry.** Look for: (a) hijacked iOS functionality for data collection (URL loading, file I/O, process injection); (b) exfiltration of call history via phone database access; (c) messaging app content extraction (Signal, WhatsApp, Telegram, iMessage) via app sandbox bypass or keychain access; (d) C2 communication channels and exfiltration protocols. Paragon hijacked iOS functionality to upload call history and messages from multiple platforms. [1dbaedce1ca1b37a]
6. **Hunt for persistence mechanisms that survive OS updates and reboots.** Test whether: (a) system file modifications persist after iOS update installation; (b) spyware artifacts reappear after device reboot; (c) C2 communications resume after restoration from backup. Paragon's persistence survived both updates and reboots, indicating system-level hooks rather than application-layer persistence. [1dbaedce1ca1b37a]
7. **Check for delivery vector artifacts.** If user reports infection via direct message, examine: (a) WhatsApp/Signal/SMS message logs for suspicious links, attachments, or one-click exploits; (b) call logs for suspicious incoming calls that may have delivered zero-click exploits; (c) web browser history for exploit kit landing pages. For Paragon, delivery occurred via Thai phone number (specific platform not fully detailed, but WhatsApp confirmed in January 2025 disclosure). [1dbaedce1ca1b37a]
8. **Correlate with other Apple threat notifications in the same time window.** Query for other users in your organization, country, or sector who received Apple notifications in October 2025 (or relevant timeframe). Vendors like Paragon may deploy campaigns across regions simultaneously; clustering notification dates can identify related targeting operations. [1dbaedce1ca1b37a]
9. **Attribute to commercial spyware vendor based on artifacts and business model constraints.** Paragon Solutions only sells to government clients; if you positively identify Paragon artifacts, the sponsor must be a government entity. Combine artifact analysis (code signatures, C2 infrastructure, exfiltration protocols) with targeting patterns (political opposition, journalists, activists) and event correlation (political events) for high-confidence attribution. [1dbaedce1ca1b37a]
10. **Document system integrity check procedures for future forensics.** Record which iOS system files were modified, what baseline configurations should look like, and how to detect unauthorized changes. Establish forensic procedures for iOS system integrity checks that can be applied proactively to other high-risk devices. [1dbaedce1ca1b37a]

## Detection ideas
- **Apple threat notification as primary signal.** When user receives Apple spyware threat notification, treat as high-confidence indicator and immediately initiate device forensics. Do not wait for secondary indicators. [1dbaedce1ca1b37a]
- **Temporal clustering with high-profile activities.** Alert when device compromise indicators appear within 24-48 hours of target's press conferences, court filings, election events, legislative votes, or media appearances. [1dbaedce1ca1b37a]
- **Reinfection after remediation.** Flag devices that show compromise indicators, undergo standard remediation (reboot, OS update, restore), then show compromise indicators again within weeks. This pattern indicates OS-level persistence. [1dbaedce1ca1b37a]
- **Messaging app exfiltration from encrypted platforms.** Detect unusual data transfers from iOS devices to external IPs when messaging apps (Signal, WhatsApp, Telegram) are in use, especially large volumes inconsistent with normal user behavior. [1dbaedce1ca1b37a]
- **iOS system file modification monitoring.** For high-risk users, implement integrity checking on critical iOS system files. Alert on: unexpected hash changes in /System/Library binaries, new or modified launch daemons/agents, unauthorized kernel extension loading, configuration file changes for system services. [1dbaedce1ca1b37a]
- **Delivery vector indicators.** Alert on: WhatsApp/Signal messages from unknown international phone numbers containing links or attachments to high-risk users; incoming calls from suspicious numbers followed by browser activity or app crashes (potential zero-click exploit delivery). [1dbaedce1ca1b37a]

## Response checks
- **Isolate the device from network immediately.** Power off or enable Airplane Mode to prevent ongoing exfiltration and C2 communication while preserving evidence. [1dbaedce1ca1b37a]
- **Image the device for forensic analysis before attempting remediation.** Commercial spyware with OS-level persistence may contain anti-forensics capabilities that trigger on remediation attempts. Preserve evidence first. [1dbaedce1ca1b37a]
- **Standard remediation (reboot, OS update) is insufficient for Paragon-class spyware.** Device must be fully restored to factory settings, and even this may not remove all persistence if system partition modifications survive. Consider device replacement for highest-risk users. [1dbaedce1ca1b37a]
- **Rotate all credentials and secrets accessible from the device.** Assume all accounts logged in on the device (email, messaging apps, cloud storage, work accounts) are compromised. Enable multi-factor authentication where not already enforced. [1dbaedce1ca1b37a]
- **Coordinate with Apple Security Engineering for detailed forensic support.** Commercial spyware with OS-level persistence may require vendor-level expertise to fully understand and remediate. [1dbaedce1ca1b37a]
- **Assess data exposure scope.** Map which conversations, documents, contacts, and locations were accessible from the device during the infection period. Notify affected parties if sensitive communications were exposed. [1dbaedce1ca1b37a]
- **Review other devices used by the same user and close contacts.** Commercial spyware campaigns often target multiple devices or contacts in the target's network. Proactively examine devices of colleagues, family members, or staff. [1dbaedce1ca1b37a]
- **Report to national CERT, law enforcement, and civil society organizations.** Commercial spyware targeting opposition politicians, journalists, or activists is often illegal under domestic and international law. Coordinate with legal and civil society partners for investigation and potential prosecution. [1dbaedce1ca1b37a]
- **Share indicators with Citizen Lab, Amnesty Tech, and mobile threat research community.** Commercial spyware research benefits from collaborative forensic efforts. Share samples and indicators to enable broader detection and attribution. [1dbaedce1ca1b37a]

## Pitfalls
- **Standard mobile security advice ('reboot and update') fails against OS-level persistence.** Paragon's modifications survive both reboots and iOS updates. Do not rely on user-level remediation advice for high-sophistication commercial spyware. [1dbaedce1ca1b37a]
- **Apple threat notifications are high-confidence but not exhaustive.** Absence of notification does not mean absence of compromise. Proactively examine devices of high-risk users even without notifications. [1dbaedce1ca1b37a]
- **Commercial spyware attribution requires combining multiple evidence layers.** Artifact analysis alone is insufficient; strengthen attribution by correlating: (a) technical artifacts, (b) targeting patterns (opposition politicians, journalists), (c) temporal clustering with political events, (d) vendor business model constraints (government-only sales). [1dbaedce1ca1b37a]
- **Reinfection after initial infection indicates pre-positioned backdoors, not new zero-days.** Paragon's February infections established OS modifications that enabled March, May, June reinfections without new exploits. When you see repeated compromise, hunt for persistent modifications rather than assuming multiple new vulnerabilities. [1dbaedce1ca1b37a]
- **Messaging app encryption protects data in transit, not on-device.** End-to-end encryption in Signal/WhatsApp is bypassed by OS-level spyware that accesses data before encryption or after decryption. Do not assume encrypted messaging apps are safe from device-level compromise. [1dbaedce1ca1b37a]
- **Device replacement may be necessary for highest-risk users.** If forensic analysis confirms OS-level modifications that survive factory reset (modifications to system partition or firmware), the device may be unrecoverable. Budget for device replacement in high-risk user protection programs. [1dbaedce1ca1b37a]
- **Legal and political implications of commercial spyware targeting.** When commercial spyware is used against opposition politicians, journalists, or activists, response must include legal, media, and civil society coordination—not just technical remediation. [1dbaedce1ca1b37a]

## Open questions
- What specific iOS system files were modified to enable persistence and reinfection? [1dbaedce1ca1b37a]
- What is the technical mechanism that allows the spyware to survive iOS updates? [1dbaedce1ca1b37a]
- Were the other Apple spyware warnings sent in October 2025 to users in dozens of countries also related to this Paragon variant? [1dbaedce1ca1b37a]
- What was the initial infection vector for the February 2025 infections (zero-click, one-click, phishing)? [1dbaedce1ca1b37a]
- How does the reinfection mechanism technically work after the initial OS modifications are in place? [1dbaedce1ca1b37a]
- What detection capabilities exist for identifying these OS-level modifications? [1dbaedce1ca1b37a]
- Is there a remediation process that can remove the persistent modifications without device replacement? [1dbaedce1ca1b37a]
- What is the connection between the Thai phone number delivery method and the Paragon deployment infrastructure? [1dbaedce1ca1b37a]
- How widespread is this Paragon variant beyond the confirmed Thailand targeting? [1dbaedce1ca1b37a]
- What proportion of Paragon's government clients have deployed this persistence technique vs. earlier, less persistent variants? [1dbaedce1ca1b37a]

## Sources
- 1dbaedce1ca1b37a-threat: https://therecord.media/researchers-find-novel-paragon-spyware-persistent-snooping-thailand
