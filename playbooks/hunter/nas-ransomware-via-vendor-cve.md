---
agent: hunter
version: 1
updated: '2026-11-04'
last_confirmed: '2026-11-04'
sources: 1
claims: 29
single_source_claims: 19
uncited_claims: 10
confidence: low
from_proposal: 20261104-102309.json
---

# NAS device ransomware campaigns exploiting vendor CVEs (Synology, QNAP)

## When it applies
- Ransomware targeting internet-exposed NAS devices (Synology DSM, QNAP QTS) via unpatched vendor flaws. Example: C3RB3R ransomware (.L0CK3D extension) exploiting a Synology DSM flaw from the November 2024 advisory, likely CVE-2024-10441 (CVSS 9.8, RCE in system plugin daemon) [9c59a38943c4d0ce].
- Files encrypted with vendor-specific extensions, ransom notes on shared folders.

## Triage signals
- Customer reports of files encrypted with extensions such as .L0CK3D (C3RB3R), or historical patterns: .eCh0raix, .StealthWorker [9c59a38943c4d0ce].
- NAS devices running outdated DSM or QTS builds below the patched versions listed in vendor advisories [9c59a38943c4d0ce].
- Internet-reachable NAS web ports (5000, 5001, 8080, 443) with no VPN or IP allowlist [9c59a38943c4d0ce].

## Investigation path
1. Investigate affected devices to correlate activity with known vulnerability [9c59a38943c4d0ce].
2. Map exploited flaw to prior vendor security advisory. For Synology: November 2024 advisory listing CVE-2024-10441 (CVSS 9.8, RCE in system plugin daemon), CVE-2024-50629 (limited file read in webapi), CVE-2024-10445 (limited file write in update functionality). Vendor did not name which one is exploited; the RCE is the most plausible entry point for ransomware [9c59a38943c4d0ce].
3. Identify fixed build numbers per DSM branch for remediation: 6.2.4-25556-8, 7.1.1-42962-7, 7.2-64570-4, 7.2.1-69057-6, 7.2.2-72806-1 or later [9c59a38943c4d0ce].
4. Compare with earlier NAS ransomware campaigns (QNAP 2019, StealthWorker 2021, eCh0raix variant 2021) to understand attack patterns: brute-force credential attacks and CVE-based exploitation have both been used, so credential hygiene and exposure checks matter alongside patching [9c59a38943c4d0ce].
5. Check DSM/QTS web or plugin service spawning shells or download tools (wget, curl, nc, busybox) [9c59a38943c4d0ce].
6. Audit for unexpected admin logins, new accounts, or silent package installs [9c59a38943c4d0ce].

## Detection ideas
- File event (Sigma): encrypted file extension on Linux NAS. Catches .L0CK3D extension only if file-event telemetry exists (auditd, Sysmon for Linux, EDR agent). Stock DSM rarely ships this. Easy to evade by changing the extension; use as a tripwire, not the sole control [9c59a38943c4d0ce].
```sigma
title: C3RB3R Ransomware Encrypted File Extension on Linux NAS
logsource:
  category: file_event
  product: linux
detection:
  selection:
    TargetFilename|endswith: '.L0CK3D'
  condition: selection
level: high
```
- Process lineage (Sigma): DSM web or plugin service spawning shell or download utility. Process names are reconstruction from DSM's web and plugin stack; verify on a test NAS before deploying. Behavioural lineage catches RCE-to-shell regardless of which CVE. Possible FP from legitimate DSM package scripts and scheduled tasks; tune by parent command line and time window [9c59a38943c4d0ce].
```sigma
title: DSM Web or Plugin Service Spawning Shell or Download Utility
logsource:
  category: process_creation
  product: linux
detection:
  selection_parent:
    ParentImage|endswith:
      - '/nginx'
      - '/synoscgi'
      - '/synology-plugind'
  selection_child:
    Image|endswith:
      - '/sh'
      - '/bash'
      - '/wget'
      - '/curl'
      - '/nc'
      - '/busybox'
  condition: selection_parent and selection_child
level: critical
```
- Asset sweep: flag every Synology device whose DSM build is below the fixed versions (6.2.4-25556-8, 7.1.1-42962-7, 7.2-64570-4, 7.2.1-69057-6, 7.2.2-72806-1), prioritise those reachable from the internet (open DSM web ports, port forwards, UPnP), and check for recent unexpected admin logins or new accounts [9c59a38943c4d0ce].

## Pitfalls
- When a vendor says a patched CVE is exploited but does not name it, enumerate the candidate CVEs from the linked advisory and state that the mapping is inference. Do not assert one as confirmed [9c59a38943c4d0ce].
- For NAS and appliance ransomware, start with asset exposure and version inventory (build number below the fixed branch build) before endpoint detections, since most of these devices have no EDR [9c59a38943c4d0ce].
- Ransomware extension strings such as .L0CK3D are cheap tripwires for file-event telemetry, but they are easily changed. Pair them with behavioural rules: a web or plugin service spawning shells or download tools [9c59a38943c4d0ce].
- On Linux-based NAS devices, verify which telemetry actually exists (auditd, syslog, EDR agent) before writing a detection, and say which rules need an agent that is not default [9c59a38943c4d0ce].
- Check whether a post contains any hashes or IPs before writing an IOC list. If there are none, put the effort into behavioural and version-based hunts rather than inventing indicators [9c59a38943c4d0ce].
- Recurring pattern across NAS ransomware (QNAPCrypt 2019, StealthWorker 2021, eCh0raix 2021, C3RB3R 2026): internet exposure plus either an unpatched flaw or weak admin credentials. Hunts should cover both [9c59a38943c4d0ce].

## Sources
- 9c59a38943c4d0ce-hunter: https://thehackernews.com/2026/11/synology-nas-devices-targeted-in.html