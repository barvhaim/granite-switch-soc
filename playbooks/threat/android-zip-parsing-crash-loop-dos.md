---
agent: threat
version: 1
updated: '2026-12-15'
last_confirmed: '2026-12-15'
sources: 2
claims: 42
single_source_claims: 21
uncited_claims: 5
confidence: medium
from_proposal: 20261119-030808.json
---

# Android persistent crash-loop DoS via ZIP parsing library mismatches (GhostMap)

## When it applies
- Android analysis tooling or emulators crash consistently on specific APK files.
- Reports of Android devices stuck in persistent boot loops after app installation.
- Investigations of Android malware that evades analysis through resource parsing crashes.
- Denial-of-service or extortion campaigns targeting Android devices requiring factory resets.
- Mobile security app or sandbox crashes when inspecting particular APK files.

## Triage signals
- APK files that crash Android emulators or analysis tools during resource loading. [47b777b03dbdf4fa, acb97fdd6b827dc7]
- SIGBUS signal triggered when Android system_server or other processes attempt to read APK resources. [47b777b03dbdf4fa, acb97fdd6b827dc7]
- Crash loop that persists through reboots and safe mode, requiring factory reset to resolve. [47b777b03dbdf4fa, acb97fdd6b827dc7]
- APK with zero executable code and zero permissions that triggers crashes post-installation. [acb97fdd6b827dc7]
- System_server crash 1 second after APK installation with 100+ repeated crash iterations. [acb97fdd6b827dc7]
- Malformed ZIP entries in APK files with corrupted compression method and declared uncompressed length fields. [47b777b03dbdf4fa]

## Investigation path
1. **When Android analysis tooling crashes on an APK, examine ZIP entry structure before assuming sophisticated anti-analysis.** Static APK inspection can reveal malformed ZIP entries (compression method + uncompressed length mismatches) without execution. Look for ZIP entries where declared uncompressed length causes memory mapping beyond allocated space. [47b777b03dbdf4fa, acb97fdd6b827dc7]

2. **Trace the crash mechanism through memory mapping.** The vulnerability exploits interpretation differences between Android ZIP-handling libraries. One library validates the ZIP entry and accepts it; another library interprets compression method differently, causing memory mapping across unallocated space when accessing the resource. When system_server attempts to read the resource, SIGBUS signal is triggered. [47b777b03dbdf4fa, acb97fdd6b827dc7]

3. **Test crash persistence across reboot scenarios.** The crash loop persists after reboot and continues in safe mode because system_server automatically reads app resources on boot. On physical device testing (Pixel 10, Android 17, August 5 security patch), crash initiated 1 second after installation and repeated 110 times in normal mode, 72 times in safe mode. [acb97fdd6b827dc7]

4. **Identify which Android libraries have ZIP compression interpretation mismatch.** Two Android libraries interpret ZIP compression methods differently, allowing malformed APK to bypass size checks. The specific libraries are not named in available reporting, but static analysis of Android library source code and APK parsing logic can identify candidates. [acb97fdd6b827dc7]

5. **Examine resource files in APK structure.** Resources (especially icons and layouts) can be weaponized for persistence, anti-removal, or extortion. Check for ZIP structure anomalies in these files. [47b777b03dbdf4fa]

6. **For incident response, determine recovery options.** Factory reset is required to resolve crash loop. ADB (Android Debug Bridge) may work if enabled before crash, but timing window is narrow (1 second between installation and system_server crash). Document ADB timing windows before system_server crash for incident response procedures. [acb97fdd6b827dc7]

7. **Check for intentional weaponization versus accidental corruption.** Bitdefender's initial discovery came from a banking trojan that crashed emulators. Determine whether the malformed ZIP entry was intentional exploit or accidental artifact. Query the sample's distribution method, targeting, and whether other samples from same campaign show similar structure. [47b777b03dbdf4fa, acb97fdd6b827dc7]

8. **Correlate with vendor disclosure timeline.** Bitdefender notified Google on August 20, 2026. Google closed report as 'not reproducible' and declined to patch. Track this as unpatched OS bug and persistent abuse vector. [47b777b03dbdf4fa, acb97fdd6b827dc7]

## Detection ideas
- **Static APK inspection at installation time:** Flag APK files where ZIP entry declared size exceeds actual compressed data size, specifically where compression method interpretation differs between Android ZIP libraries. Detection must occur before installation completes, as post-installation the boot loop prevents intervention. [47b777b03dbdf4fa, acb97fdd6b827dc7]
- **Monitor for APK resources automatically accessed by system_server:** Alert on APK installations containing resources that would be read by system_server during boot sequence, especially when combined with ZIP structure anomalies. [acb97fdd6b827dc7]
- **Crash pattern detection:** Alert on system_server or launcher crashes with SIGBUS signals related to resource parsing, especially when crashes recur in rapid succession (100+ iterations). [47b777b03dbdf4fa]
- **Third-party security app integration:** Bitdefender detects as Android.Riskware.Ghostmap.rA; integrate similar signatures into mobile security products. [47b777b03dbdf4fa]

## Response checks
- For affected devices, factory reset is the only recovery option. Ensure users understand data loss implications before proceeding. [47b777b03dbdf4fa, acb97fdd6b827dc7]
- If ADB was enabled before crash, attempt recovery via ADB uninstall within the 1-second window after boot, though this is operationally challenging. [acb97fdd6b827dc7]
- Document and share malformed APK samples with mobile security vendors for signature updates. [47b777b03dbdf4fa]
- Track Google's 'Won't Fix' response as indication that this remains exploitable in wild; implement compensating controls at organization level (MDM policies restricting sideloading, pre-installation scanning). [47b777b03dbdf4fa, acb97fdd6b827dc7]
- When reporting Android vulnerabilities to vendors, include specific device model, Android version, and security patch level to improve reproduction success. [acb97fdd6b827dc7]

## Pitfalls
- Google classified this as 'not reproducible' despite Bitdefender providing PoC that worked on Pixel 10/Android 17/August 5 patch. Vendor 'Won't Fix' responses may indicate reproduction environment gaps rather than invalid findings. Document reproduction environment precisely when disclosing. [acb97fdd6b827dc7]
- Boot loop DoS bypasses safe mode because it is triggered by system_server resource reads, not by app execution. Safe mode does not prevent system_server from parsing installed app resources. [acb97fdd6b827dc7]
- Zero-permission requirement means standard Android permission models do not protect against this attack. Detection must occur at APK structure validation stage, not permission review. [acb97fdd6b827dc7]
- Crash during analysis may be dismissed as anti-emulation technique. Always investigate resource structure when tools crash consistently on specific samples—it may reveal exploitable OS bugs rather than just evasion. [47b777b03dbdf4fa, acb97fdd6b827dc7]
- The original banking trojan sample that triggered discovery is not named, so prevalence in wild is unclear. Do not assume this is purely theoretical; Bitdefender discovered it from real malware in their collection. [47b777b03dbdf4fa, acb97fdd6b827dc7]

## Open questions
- What specific banking trojan initially triggered this discovery, and was GhostMap intentional or accidental in that sample? [47b777b03dbdf4fa, acb97fdd6b827dc7]
- Which two Android libraries specifically have the ZIP compression interpretation mismatch? [acb97fdd6b827dc7]
- What are the exact ZIP compression method values or header fields that trigger the size check bypass? [47b777b03dbdf4fa, acb97fdd6b827dc7]
- Can this technique be adapted to crash other system processes beyond system_server? [acb97fdd6b827dc7]
- Are there file integrity or signature checks during APK installation that could detect the malformed ZIP structure? [acb97fdd6b827dc7]
- How prevalent is this technique in the wild—was it known to malware authors before Bitdefender's disclosure? [47b777b03dbdf4fa, acb97fdd6b827dc7]
- What is Google's technical justification for 'not reproducible' classification when Bitdefender provided working PoC? [47b777b03dbdf4fa, acb97fdd6b827dc7]
- Can this be triggered remotely via content providers or intent handlers without installing an app? [47b777b03dbdf4fa]
- What is the minimum privilege level needed to trigger the crash? [47b777b03dbdf4fa]

## Sources
- 47b777b03dbdf4fa-threat: https://www.infosecurity-magazine.com/news/ghostmap-bug-android-phones-stuck/
- acb97fdd6b827dc7-threat: https://www.bleepingcomputer.com/news/security/ghostmap-android-flaw-lets-malicious-app-trigger-persistent-boot-loop/
