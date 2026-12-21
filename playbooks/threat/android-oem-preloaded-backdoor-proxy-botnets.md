---
agent: threat
version: 4
updated: '2026-12-15'
last_confirmed: '2026-12-15'
sources: 8
claims: 41
single_source_claims: 14
uncited_claims: 8
confidence: high
from_proposal: 20261206-030152.json
---

# OEM/ODM-preloaded Android backdoors monetised via residential-proxy & ad-fraud affiliates

## When it applies
- Android TV boxes, set-top boxes, karaoke machines, telehealth devices, digital signage, and other cheap Android/AOSP IoT devices that show proxy-exit or ad-fraud traffic.
- A system-UID package that you cannot remove, or that comes back after a reboot.
- Takedown or news reports that name a device maker as the malware source. Lineage: BadBox / BadBox 2.0, Kimwolf, Popa/NetNut, Superbox/Grass, XCPE, GreedyRat. [b6dcf4536bc0a74f]
- Boxes sold pre-infected by a storefront, or infected through an automatic firmware update. [b6dcf4536bc0a74f]

## Triage signals
- A non-AOSP package running at `android.uid.system` that reinstalls from `/oem/` or `/system` at boot. In XCPE this is the `x.cpe` file, also packaged as `com.oemservice`. [c8647446e5ece432, a95fed584aeb7510, c0b4539fdaaed851]
- Malicious code loads after first boot. XCPE used this to pass certification tests, so being Google-certified does not mean the device is clean. [7a8b5fe3b630ce05, 89baec80fcfc3a70, c0b4539fdaaed851]
- Play Protect verification is disabled: the Settings.Global `package_verifier_user_consent` value is set to -1 by a system-UID caller. [c8647446e5ece432, c0b4539fdaaed851]
- A persistent MQTT session (1883/8883 or custom ports) follows an AES-encrypted JSON HTTP POST that carries the serial number, MAC, model and firmware. [c8647446e5ece432]
- Several residential-proxy SDKs on one device. XCPE ran up to three per device; GreedyRat ran 6–8 at once (15 SDKs across the fleet) under system-like process names with auto-restart. [89baec80fcfc3a70, b6dcf4536bc0a74f]
- Packages named like Android system apps (`com.android.system.*`, `com.android.sso.*`) installed into `/system/priv-app`, with privapp-permissions XML that grants INSTALL_PACKAGES and REBOOT. [c8647446e5ece432]

## Investigation path
1. **Get the firmware image, not just the APK.** Diff the `/oem` and `/system` partitions against a clean vendor build for the same model. Check whether the package is signed with the platform key; a preload signed with the maker's key points to the OEM. Search XDA-type forums for "<model> firmware update" reports; one user report gave GreedyRat researchers an OTA image that contained the implant. [c8647446e5ece432, 7a8b5fe3b630ce05, c0b4539fdaaed851, b6dcf4536bc0a74f]
2. **Reverse the bootstrap host selection.** XCPE took its bootstrap host from a ContentProvider value, then from a vendor system property (`ro.<brand>.device`), and otherwise built a templated hostname: `stb<AndroidVer><Type>.<domain>:8000`. Expand that naming template into the whole sibling-domain family. [c8647446e5ece432, 540fcda8052543e0]
3. **Decrypt the bootstrap traffic.** Recover the AES key from the DEX or native libraries and decrypt the config/ACS/app endpoints. The responses give broker credentials, the topic scheme (`/device/{model}/{chipId}/{action}`), STUN and geo-IP endpoints, the upload URL, and module flags. [c8647446e5ece432]
4. **Map C2 actions.** Expect silent APK installs, Play Protect disablement, root shell, scripts, screenshots, keystroke injection, reverse shell and recon. GreedyRat had 24 commands, including DDoS, app install/remove and enabling ADB. [c8647446e5ece432, 89baec80fcfc3a70, c0b4539fdaaed851, b6dcf4536bc0a74f]
5. **Parse ext/lib/config payloads.** They list module name, per-architecture GitHub release URL plus md5, CPU and memory caps, enable flags and timezone-based server pools (six in XCPE). Pivot on the md5s, release paths and GitHub accounts. Modules also came from Filemail and operator servers. [c8647446e5ece432, 89baec80fcfc3a70, 7a8b5fe3b630ce05]
6. **Use broker netflow to split bot ports from operator administration.** Look for the EMQX console (18083), REST API (8082) and WebSocket (8083) being reached from IPs outside the bot population. [c8647446e5ece432, 89baec80fcfc3a70]
7. **Fingerprint the monetisation modules.** Identify each one by package, class and native-library names (`io.popanet.*`, `com.gaganode.sdk`, `libfleetshare.so`, `getAppsaltKey`). Map each SDK to its corporate owner and any rebrand (AppSalt→Honeygain→Oxylabs→Source; NetNut→Alarum). The SDK seller is usually not the loader operator. [c8647446e5ece432, ee5bbf6202dad163, 89baec80fcfc3a70, c0b4539fdaaed851]
8. **Pull bandwidth-platform accounts out of samples and watch them.** Account IDs embedded for Pawns.app/Honeygain/Repocket expose earnings and node counts (one GreedyRat account: ~1.15 BTC in 8 months; 450k+ active nodes, 97.9% residential). That measures fleet size and revenue without touching any device. [b6dcf4536bc0a74f]
9. **Cluster devices by MAC OUI and model.** 83.4% of 660k GreedyRat MACs fell under four OUIs, which points to supply-chain or vendor relationships. Use model names (T95MAX, MXQ PRO, A95X F3, etc.) for marketplace and forum searches. [b6dcf4536bc0a74f]
10. **Compare geography of traffic with revenue.** Brazil led DNS volume (19.4%); the US had 4.2% of requests but produced the most revenue, because platforms pay more per region. Expect operators to follow those payouts. [b6dcf4536bc0a74f]
11. **Follow the cash-out on-chain.** GreedyRat's 7 linked wallets held ~3 BTC; related accounts earned 2M+ RMB, mostly withdrawn as BTC. [b6dcf4536bc0a74f]
12. **Find the storefront.** Search for Chinese-language selling slogans ("boxes that earn money"); that search turned up a shop selling pre-infected GreedyRat boxes. [b6dcf4536bc0a74f]
13. **Check for cloud-phone rental.** GreedyRat also rented hijacked boxes as cloud phones with spoofed MAC/IMEI/GPS. Treat identity-spoofed device rental as a second revenue stream next to bandwidth. [b6dcf4536bc0a74f]
14. **Track how the loader changes.** XCPE went from embedded modules, to the `com.abc.nexus` loader (late 2024), to small ADB-root droppers disguised as system apps (Aug 2026) controlled through `persist.networkstack.*` properties. Hunt on behaviour, not on one package name. [c8647446e5ece432, 540fcda8052543e0]
15. **Build the case against the OEM.** Evidence, strongest first: (a) staging-server open directory with vendor staff documents; (b) vendor corporate domain resolving to the C2/panel IP; (c) vendor email addresses in signing metadata; (d) config handed to the vendor's own apps; (e) vendor-named GitHub account; (f) presence across many models over years. For GreedyRat it is undetermined whether the update server was compromised or the vendor is complicit. [540fcda8052543e0, 7a8b5fe3b630ce05, 89baec80fcfc3a70, c0b4539fdaaed851, b6dcf4536bc0a74f]
16. **Look beyond the named brand.** Check rebrands and white-label SKUs against Synthient-style model lists; confirm by buying and inspecting a device. [ee5bbf6202dad163, 7a8b5fe3b630ce05]
17. **Compare against prior TV-box proxy ecosystems** (BadBox, Kimwolf, Popa, Superbox, GreedyRat) before calling the infrastructure new. Overlap at the ecosystem level does not prove the operators are the same. [ee5bbf6202dad163, c8647446e5ece432, b6dcf4536bc0a74f]
18. **After a sinkhole, note the time of the last C2 command** (GreedyRat: commands Aug 21–Oct 20, sinkholed Nov 9) and watch the firmware-update channel, which is the operator's way back in. [b6dcf4536bc0a74f]

## Detection ideas
- A system-UID package that is not in the OEM manifest, makes network calls and reappears after uninstall plus reboot.
- `package_verifier_user_consent` set to -1, or Play Protect toggled off by a non-user process while installs are happening. [c0b4539fdaaed851]
- Writes to `persist.networkstack.*` properties from a shell or from a non-system package.
- TV/IoT segments opening MQTT sessions to brokers outside the vendor's inventory, or fetching GitHub-release/Filemail downloads followed by package installs.
- A device running more than one known proxy SDK is one compromise, not several incidents. 6+ concurrent SDKs means industrial fraud; normal users run 0–1. [c0b4539fdaaed851, b6dcf4536bc0a74f]
- Proxy SDK starting within minutes of first boot with no user install.

## Pitfalls
- Uninstalling or (probably) factory-resetting does not remove a firmware implant. **Conflict:** Plume recommends a factory reset; other sources say only a reflash works. GreedyRat's reinfection through OTA updates is another reason to doubt that resets work. [7a8b5fe3b630ce05, 540fcda8052543e0, c0b4539fdaaed851, b6dcf4536bc0a74f]
- Scale numbers mean different things (Google 1.3M; TrendAI ~1.47M across 206 models; Synthient 182 model names; "10M+" extrapolated; GreedyRat 450k nodes vs 660k MACs). Keep counted and estimated figures separate. [7a8b5fe3b630ce05, ee5bbf6202dad163, a95fed584aeb7510, c0b4539fdaaed851, b6dcf4536bc0a74f]
- Disputed brand links need caution: Synthient asserts Grass distribution through Videostrong, which Grass denies. GreedyRat's A95X firmware question also leaves the vendor's role open. [ee5bbf6202dad163, b6dcf4536bc0a74f]
- News write-ups leave out most indicators. Pull them from GTIG, Synthient, Plume, Black Lotus Labs, TrendAI, XLab. [ee5bbf6202dad163, a95fed584aeb7510, b6dcf4536bc0a74f]
- Operators switch loaders and SDKs quickly after a takedown. Track vendor and firmware build, not only C2 domains. [a95fed584aeb7510]

## Open questions
- How does libexploit.so get ADB root? What is the full timezone-to-pool map? The complete brand list?
- What are GreedyRat's other 11 SDKs and its fallback C2 domains, and where are its cloud-phone rentals marketed?

## Sources
- c8647446e5ece432-threat: https://cloud.google.com/blog/topics/threat-intelligence/shutting-the-door-on-the-xcpe-botnet/
- 89baec80fcfc3a70-threat: https://securityaffairs.com/202323/malware/inside-xcpe-the-botnet-that-turned-1-3m-set-top-boxes-into-proxy-servers.html
- 540fcda8052543e0-threat: https://www.bleepingcomputer.com/news/security/google-disrupts-million-device-xcpe-android-malware-botnet-bans-tv-box-maker/
- ee5bbf6202dad163-threat: https://krebsonsecurity.com/2026/11/tech-firms-dismantle-botnet-that-turned-1-3m-tv-boxes-into-proxies/
- 7a8b5fe3b630ce05-threat: https://thehackernews.com/2026/11/google-disrupts-13-million-device.html
- a95fed584aeb7510-threat: https://www.infosecurity-magazine.com/news/police-tech-firms-team-up-to/
- c0b4539fdaaed851-threat: https://www.malwarebytes.com/blog/mobile/2026/11/a-hidden-backdoor-put-1-3-million-tv-boxes-to-work-for-criminals
- b6dcf4536bc0a74f-threat: https://thehackernews.com/2026/11/greedyrat-botnet-turns-hijacked-android.html
