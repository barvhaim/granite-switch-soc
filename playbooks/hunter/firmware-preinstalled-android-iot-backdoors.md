---
agent: hunter
version: 3
updated: '2026-11-05'
last_confirmed: '2026-11-05'
sources: 6
claims: 45
single_source_claims: 24
uncited_claims: 4
confidence: medium
from_proposal: 20261105-095805.json
---

# Firmware-preinstalled backdoors on Android TV boxes and IoT (supply chain, residential proxy and ad-fraud monetisation)

## When it applies
- Cheap Android TV/set-top boxes, karaoke machines, signage or telehealth devices with system-privileged preloaded packages. Example: XCPE (x.cpe / com.oemservice → com.abc.nexus loader), attributed with high confidence to OEM Videostrong, about 1.3M devices [89baec80fcfc3a70][540fcda8052543e0][ee5bbf6202dad163][7a8b5fe3b630ce05][c8647446e5ece432][0a545d76244e09bb].
- Devices show up as residential proxy exit nodes or ad-fraud sources.

## Triage signals
- A package in /oem or /system that reinstalls itself after uninstall or reboot [89baec80fcfc3a70][540fcda8052543e0][7a8b5fe3b630ce05][c8647446e5ece432].
- At boot, an HTTP config fetch (location/network info, MQTT credentials), then a long-lived MQTT session to one shared broker. The config holds per-module resource limits, per-CPU download links, priority weights and timezone pools [89baec80fcfc3a70][540fcda8052543e0][c8647446e5ece432].
- Module downloads from operator GitHub Releases/Pages, file-sharing sites and operator servers [89baec80fcfc3a70][c8647446e5ece432].
- Play Protect disabled. Silent app installs. Residential-proxy SDKs (Linkfog, AppSalt/Honeygain, GaGaNode, BWM, Traffmonetizer, EarnFM, NetNut) and ad-fraud modules (Fission, HiddenView) [89baec80fcfc3a70][540fcda8052543e0][c8647446e5ece432].
- MQTT on ports 3885-3887; HTTP bootstrap to /router/config/mqtt, /acs, /app with AES-encrypted JSON [c8647446e5ece432].
- Screen capture via hidden SurfaceControl, keystroke injection via Instrumentation, reverse shell capability [c8647446e5ece432].
- Boot receiver that reinstalls from /oem/ partition; libseccomp_guard.so anti-analysis library [c8647446e5ece432].

## Investigation path
1. Buy or isolate a retail unit and dump its firmware. This proves factory-image versus later infection, which changes the response [540fcda8052543e0][ee5bbf6202dad163][0a545d76244e09bb].
2. Check the /oem and /system packages against the vendor baseline [89baec80fcfc3a70][7a8b5fe3b630ce05].
3. Capture traffic from boot: config fetch → MQTT broker, then the module download commands [c8647446e5ece432].
4. Reverse the bootstrap routine: content-provider lookup, ro.mecool.device property check, hostname generation algorithm (stb[AndroidVersion][Type].domain) [c8647446e5ece432].
5. Static analysis of telemetry endpoints and AES-encrypted JSON structure (/router/config/mqtt, /acs, /app) [c8647446e5ece432].
6. Detailed code review of action handlers (shell, screen capture, keystroke injection, recon) [c8647446e5ece432].
7. Analysis of libseccomp_guard.so anti-analysis library [c8647446e5ece432].
8. Infrastructure pivots for attribution: open directories on the C2/file server, the company's domain co-hosted on the C2 IP (passive DNS), corporate emails in binary signatures or signing metadata [540fcda8052543e0][c8647446e5ece432].
9. Track proxy provider telemetry and observe that proxy SDKs on set-top boxes were the monetization path leading to patches that fragmented the botnet [ee5bbf6202dad163].
10. Conduct malware/firmware analysis with industry partners to attribute the backdoor to Videostrong as manufacturer [ee5bbf6202dad163][0a545d76244e09bb].
11. Compare MECOOL/Skyworth boxes against Videostrong malware and find the same backdoor plus AppSalt/Honeygain proxy components [ee5bbf6202dad163].
12. Scope by firmware base across brands and models (siblings), not device by device [540fcda8052543e0].
13. **Identify multi-tenant monetization architecture**: analyze how Videostrong sold backdoor access to criminal affiliates and loaded affiliate-specific malware modules on the same infrastructure; three-stage modular architecture supports multiple paying customers [0a545d76244e09bb].
14. **Coordinate legal takedown action**: domain seizures via court orders against C2 infrastructure; banning manufacturer from Android ecosystem; disruption may reach additional 10M devices beyond Android [0a545d76244e09bb].
15. After a takedown, keep tracking. C2 disruption doesn't clean devices, and they reinstall from /oem. Remediation is clean firmware or removal [540fcda8052543e0][0a545d76244e09bb].

## Detection ideas
- DNS: match on the apex domain, because subdomains rotate by Android version and device type. Domains are in the expiring IOC store [540fcda8052543e0][c8647446e5ece432].
- MDM inventory: system-UID packages not in the vendor-approved hash list. Play Protect state changing from enabled to disabled [540fcda8052543e0][c8647446e5ece432].
- Network enrichment: outbound 1883/8883 from consumer/STB VLANs shortly after boot. It's noisy alone, so combine with DNS or package hits. Misses MQTT over 443/WebSocket [89baec80fcfc3a70][540fcda8052543e0].
- MQTT on non-standard ports: Suricata alert tcp $HOME_NET any -> [broker IPs] [3885:3887] with flow:to_server,established [c8647446e5ece432].
- Proxy: `/releases/download/` or `*.github.io` fetches scoped to STB asset groups [89baec80fcfc3a70][c8647446e5ece432].
- Residential-proxy SDK traffic or package names on TV fleets. Opt-in calls with no consent UI.
- Settings.Global write of package_verifier_user_consent = -1 followed by silent APK installs [c8647446e5ece432].
- Hunt for TV/IoT egress with many distinct external peers in 24h (proxy-SDK behaviour): > 200 distinct remote IPs or > 5000 connections per device per hour [ee5bbf6202dad163].
- Flag unsolicited inbound connections to Android TV/IoT devices from external IPs (InboundConnectionAccepted with no prior outbound session) [ee5bbf6202dad163].
- Alert on any new file matching /system/etc/permissions/privapp-permissions-*.xml that grants android.permission.INSTALL_PACKAGES and android.permission.REBOOT, or on a new directory under /system/priv-app/ created after boot by a non-OTA process [c8647446e5ece432].
- Alert on libexploit.so loaded by a package installed under /data/app/ and on adbd restarts followed by an adb root shell with a remount of /system read-write [c8647446e5ece432].

## Pitfalls
- Certification tests are evaded by loading code after first boot, so hunt post-boot behaviour [89baec80fcfc3a70][540fcda8052543e0][c8647446e5ece432].
- Consumer boxes rarely have EDR. Rely on the resolver, firewall and NetFlow.
- Legitimate OEM packages share /oem. Allowlist per model.
- Encrypted proxy traffic defeats content inspection; volume and fan-out are the signal, not payload [ee5bbf6202dad163].
- Expect operators to pivot to new loaders and SDKs after takedowns. Hunt for behaviour (Play Protect disablement, system-app persistence, residential proxy egress) rather than only domain names [7a8b5fe3b630ce05][c8647446e5ece432].
- Post-takedown reach estimates (e.g. 10M+ devices) are vendor and researcher estimates; record them as estimates, not confirmed infections [ee5bbf6202dad163][7a8b5fe3b630ce05][0a545d76244e09bb].
- Treat supply-chain firmware implants as a separate class from user-installed malware. A hunt should start with device model and firmware inventory, not only endpoint process or file telemetry [ee5bbf6202dad163].
- When a post names a botnet by a code component (here XCPE), use that as a pivot to other vendors and models [ee5bbf6202dad163].
- Expect proxy SDKs from many brands on one infected fleet; attribution by SDK name alone can mislead [ee5bbf6202dad163].
- **Geographic scope quantification matters for prioritization**: When reports mention scale (1.3M+ devices, 200+ countries), use these as threat-model inputs for risk ranking, but always treat as estimates until independently confirmed [0a545d76244e09bb].

## Sources
- 89baec80fcfc3a70-hunter: https://securityaffairs.com/202323/malware/inside-xcpe-the-botnet-that-turned-1-3m-set-top-boxes-into-proxy-servers.html
- 540fcda8052543e0-hunter: https://www.bleepingcomputer.com/news/security/google-disrupts-million-device-xcpe-android-malware-botnet-bans-tv-box-maker/
- ee5bbf6202dad163-hunter: https://krebsonsecurity.com/2026/11/tech-firms-dismantle-botnet-that-turned-1-3m-tv-boxes-into-proxies/
- 7a8b5fe3b630ce05-hunter: https://thehackernews.com/2026/11/google-disrupts-13-million-device.html
- c8647446e5ece432-hunter: https://cloud.google.com/blog/topics/threat-intelligence/shutting-the-door-on-the-xcpe-botnet/
- 0a545d76244e09bb-hunter: https://therecord.media/google-dismantles-botnet-hidden-android-tv-boxes
