---
agent: threat
version: 1
updated: '2026-12-15'
last_confirmed: '2026-12-15'
sources: 2
claims: 36
single_source_claims: 32
uncited_claims: 0
confidence: medium
from_proposal: 20261206-082533.json
---

# Mobile spyware and Android RATs: Accessibility/ADB self-pairing abuse, and attributing store-distributed spyware to vendors

## When it applies
- An Android RAT or banker that asks for Accessibility and then changes system settings itself (Developer options, wireless debugging, Play Protect). [27ff0906a62db977, 019464d259975207]
- Malware that bundles screen-mirroring or debugging tools (scrcpy, ADB) or streams the screen without the normal consent prompt. [27ff0906a62db977]
- An iOS App Store or Android app with a "helpful utility" cover (network diagnostics, duplicate cleaner) that asks for microphone, location, photos and contacts. Applies when you suspect a commercial or lawful-intercept vendor is behind it. [019464d259975207]

## Triage signals
- Accessibility granted, then Developer options turned on, then Wireless debugging turned on, all within minutes, often behind a fake loading or update screen. [27ff0906a62db977]
- A localhost ADB pairing (the device paired with itself), then scrcpy started over that session. This bypasses Android's screen-capture consent and recording indicator. [27ff0906a62db977]
- A silent audio track looped so the OS treats the app as a foreground media player and does not kill it. Seen in TZRat (Android) and UltraMob (iOS, which stopped recording when the phone was unlocked). [27ff0906a62db977, 019464d259975207]
- An app posing as Chrome or a system app: check the signer certificate, not just the package name. A Chrome variant with a non-Google signer is the signal (hunter note). [27ff0906a62db977]
- Device-admin rights taken to block removal; lock-screen PIN or pattern captured for replay; keylogging that recognises password fields in many languages. [27ff0906a62db977]
- Play Protect disabled, battery optimisation bypassed and alerts silenced. Permission grants land within seconds of each other while a fake waiting screen is shown. [019464d259975207]
- The app needs an activation "Pro code" sent by phone or SMS with a pretext (e.g. a mobile-internet outage). On iOS it also needs an iOS Shortcut to be installed. [019464d259975207]
- iOS binaries with messenger-export classes (e.g. WAExporter/WADatabaseReader), hardcoded `/var/mobile/Containers/Shared/AppGroup/` paths and JSON export file names. Reading another app's container needs a sandbox-escape bug. [019464d259975207]

## Investigation path
### Android RAT (TZRat pattern)
1. **Static APK triage before detonation.** Read the manifest SDK range and look for UI-navigation code that branches per Android version (TZRat supported 12). List embedded language resources and phrasebooks (TZRat had 38 languages; keylogger field recognition covered 25). Grep the decompiled code for non-English strings (Chinese in TZRat). Check assets/ and lib/ for bundled scrcpy or ADB binaries. If strings are encrypted, look for scrcpy native libraries in the DEX/lib folders instead (hunter note). [27ff0906a62db977]
2. **Read those resource signals as a business model.** Wide language and OS-version coverage suggests a kit or MaaS sold to several operators, not a one-campaign build. Check underground markets for the panel or builder. This is a lead from one source. [27ff0906a62db977]
3. **Detonate and record the Accessibility automation flow.** Capture each tap through Developer options and Wireless debugging, the Settings.Global DEVELOPMENT_SETTINGS_ENABLED/ADB_ENABLED changes made in the same session the permission was granted (hunter note), the localhost ADB pairing, and the scrcpy launch. [27ff0906a62db977]
4. **Fingerprint the panel and C2 logic.** Note the panel language (Chinese for TZRat) and any server-side fallback, e.g. the bot asking the server what to do when navigation fails. ESET suspected AI-driven answers but had no evidence. [27ff0906a62db977]
5. **Record what the app opens right after install.** TZRat opened a Romanian crypto-purchase site in English, which points to financial motive (screen streaming plus credential theft suggests real-time account takeover). [27ff0906a62db977]
6. **Cluster carefully.** Self-pairing over wireless debugging is shared by RatHat, ToxicPanda 2.0, THost9 and RedHook, so a shared technique is not a shared operator. A claimed server overlap with the DarkSword iOS chain was unproven. Get the primary vendor report (ESET) for IOCs; the news write-up dropped them. [27ff0906a62db977]

### App Store / commercial spyware (UltraMob pattern)
7. **Bundle ID → store listing → developer account.** Search the store by bundle ID and by bundle prefix (e.g. a `com.<vendor>.*` prefix) to find sibling apps. Use app-intelligence estimates (Sensor Tower) for scale: fewer than 5,000 installs over about six months suggests targeted use. [019464d259975207]
8. **Reverse the binary for collection logic.** Look for messenger database paths and export classes. If it reads another app's container, find the sandbox-escape CVE and the vulnerable OS version range. That range bounds the hunt and dates the build. [019464d259975207]
9. **Developer entity → national business registry.** This was the decisive pivot. Look up the developer of record (Italy: Registro Imprese / certified-email PEC records). Compare registered addresses and administrators across companies: Mkv Srls shared an address and administrator with Robco SpA and Makrovision Srl. Treat a privacy-policy company that does not exist, with a free-mail contact, as a cover. [019464d259975207]
10. **Infrastructure naming.** Check C2 and web hostnames for the parent vendor's name. Several UltraMob addresses contained "Robco". [019464d259975207]
11. **Find the sibling platform build.** The Android UltraMob was not on Google Play. It spread through fake sites impersonating Italian mobile operators, a Bologna health clinic's medical-records portal and a lottery (Amazon gift card). On Android it also read Telegram and Messenger through Accessibility (hunter note). [019464d259975207]
12. **Learn what the vendor sells legally.** Search public procurement records and hearing transcripts. Makrovision bid in a 2019 Sicilian wiretapping-technology tender alongside Area, Movia, Lutech and SIO, which places the group in the lawful-intercept market. [019464d259975207]
13. **Model the delivery chain.** Activation codes sent with telco-style pretexts suggest possible cooperation from operators under judicial authority. This is the analyst's inference, not proven. [019464d259975207]

## Detection ideas
- Android MDM/EDR: Accessibility enabled, then Developer options, then Wireless debugging, then a localhost ADB connection, then an scrcpy process, within 5 minutes. [27ff0906a62db977]
- An app looping silent or zero-volume audio while holding Accessibility, Device Admin or microphone permission. [27ff0906a62db977, 019464d259975207]
- Play Protect disabled or battery optimisation exempted right after an Accessibility grant, with several permission grants clustered within seconds. [019464d259975207]
- iOS: Shortcuts that were not user-created (MDM ShortcutSource = Unknown, hunter note) installed around the same time as a new utility app; apps with known spyware bundle prefixes or developer names. [019464d259975207]
- Static: APKs bundling scrcpy/ADB; iOS binaries referencing other apps' shared AppGroup paths for messenger databases. [27ff0906a62db977, 019464d259975207]

## Pitfalls
- Chinese strings and a Chinese-language panel are weak attribution (ESET: medium confidence). Require infrastructure or operational overlap before clustering. See attribution-evidence-grading.md. [27ff0906a62db977]
- TZRat's distribution vector was never found (it was not on Google Play). Do not assume the store; hunt sideload lures. [27ff0906a62db977]
- Researchers found no confirmed UltraMob victims. Not finding victims does not mean no infections. [019464d259975207]
- **Conflict:** the UltraMob card gives the container-escape window as iOS 26.0-26.6.1 and iOS 27.0 beta 4 (patched Aug 2026). The hunter note says iOS 16.0-16.6.1 and 17.0 beta 4. Check the Apple advisory before scoping. [019464d259975207]
- Spyware that needs social engineering and permission abuse (no exploit) still gets through store review. A store listing is not evidence of safety. [019464d259975207]

## Open questions
- TZRat delivery vector, full set of 100+ commands, and whether the DarkSword overlap is real. [27ff0906a62db977]
- UltraMob C2 domains and protocol, Shortcut contents, the container-escape CVE number, and other apps from the same developer account. [019464d259975207]

## Sources
- 27ff0906a62db977-threat: https://www.infosecurity-magazine.com/news/tzrat-android-malware-screen/
- 019464d259975207-threat: https://securityaffairs.com/204381/malware/ultramob-italian-spyware-that-got-onto-apples-app-store.html
