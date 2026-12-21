---
agent: browser
version: 1
updated: '2026-11-04'
last_confirmed: '2026-11-04'
sources: 2
claims: 30
single_source_claims: 12
uncited_claims: 12
confidence: medium
from_proposal: 20261103-160823.json
---

# OEM-preinstalled backdoors and residential-proxy botnets (fraud-side view)

## When this applies
- Account-takeover (ATO), card-testing or session-replay traffic is coming from residential IPs that look clean. You suspect the exit nodes are compromised consumer devices (Android TV boxes, set-top boxes, signage, karaoke or telehealth devices).
- A consumer-device botnet is reported (the BadBox 2.0 / XCPE pattern) and you need to judge exposure: employees' home networks, customer IPs, or ad-fraud traffic hitting your properties.
- Hidden-browser ad-fraud modules are reported. They simulate clicks and scrolls in invisible browser windows, so treat them like bot or cloaking traffic. [89baec80fcfc3a70-browser]

## Triage signals
- The suspicious component is a **system app in firmware**, not something the user installed. On XCPE devices it reinstalls from the `/oem/` partition after reboot, so uninstalling it does not last. [89baec80fcfc3a70-browser]
- Google Play Protect verification is disabled on a managed or otherwise certified device. The backdoor turns it off before installing modules silently. [7a8b5fe3b630ce05-browser][89baec80fcfc3a70-browser]
- The device fetches settings over HTTP and then holds a persistent MQTT session to a single server (broker). [89baec80fcfc3a70-browser]
- Several proxyware or bandwidth-sharing SDKs run on one device (up to three were seen), with no consent UI. [89baec80fcfc3a70-browser]
- "Google Certified" marketing is **not** a clean signal. The code was obfuscated and loaded after first boot, which let it pass Google's certification tests. [7a8b5fe3b630ce05-browser][89baec80fcfc3a70-browser]

## Architecture to expect (XCPE example)
- Stage 1: firmware backdoor running with system privileges. It reports to C2 and supports screenshots, keylogging, a reverse shell, app listing and network mapping.
- Stage 2: a loader with its own anti-analysis.
- Stage 3: monetization modules from affiliates. These are residential-proxy kits and hidden-browser ad-fraud modules, either built in, bundled into the loader, or downloaded later.
- Payloads are hosted on operator GitHub Pages or releases, on Filemail and on a few operator servers. MQTT config sets per-module bandwidth and CPU caps, per-architecture download links and timezone-based device pools. [7a8b5fe3b630ce05-browser][89baec80fcfc3a70-browser]

## Investigation path (ordered)
1. **Get the published indicators first.** News posts usually leave out domains and hashes. Pull them from Google's report and Synthient's indicator and model lists. Treat a model name as a hunting lead, not proof of infection. [7a8b5fe3b630ce05-browser][89baec80fcfc3a70-browser]
2. **MQTT server as the main pivot.** All XCPE samples shared one MQTT server. Pull its host out of the HTTP config fetches, then hunt for every device, model and config host that talks to it. Operators managed the server from an EMQX web console and connected from IPs outside the infected-device network. Those operator IPs are infrastructure worth chasing. [89baec80fcfc3a70-browser]
3. **Attribution pivots that tied the botnet to the device maker:**
   - open directories on C2 servers (a signed internal document revealed a staff role);
   - the vendor's corporate web domain sharing an IP with the operator control panel;
   - GitHub account names that contain the vendor name and host the packages;
   - vendor apps (e.g. a streaming player) that receive settings supplied by C2.

   [7a8b5fe3b630ce05-browser]
4. **Cross-brand footprint.** One backdoor appeared across many brands and models (MECOOL among others; 206 models in TrendAI telemetry). Search for shared C2, firmware signing keys and OEM or reseller relationships to find sibling brands. Buying a device and inspecting its firmware confirmed the infection (Synthient). [7a8b5fe3b630ce05-browser]
5. **Fraud-side mapping.** Match your login, ATO and card-testing source IPs against proxy-exit intelligence for the named proxyware kits (Linkfog, AppSalt/Honeygain SDK, GaGaNode, BWM, Traffmonetizer, EarnFM, NetNut). Ad-fraud families named: Fission and HiddenView. [89baec80fcfc3a70-browser]
6. **After a takedown, keep monitoring.** Operators are expected to switch tools quickly, and other infection vectors reportedly reach about 10M more devices. Published counts are a floor. [7a8b5fe3b630ce05-browser][89baec80fcfc3a70-browser]

## Detection ideas (reconstructed heuristics; validate before use)
- MDM/fleet inventory: system-UID packages under `/oem/` or `/system` matching known backdoor or loader package names from the vendor report. Also flag TV or set-top devices with Play Protect verification disabled. Check firmware images, not only runtime packages. [7a8b5fe3b630ce05-browser][89baec80fcfc3a70-browser]
- Network: an HTTP config fetch followed within a short window by MQTT on 1883/8883, or MQTT over WebSocket, from TV or set-top segments. Escalate when many unrelated device models reach the same server. The ports are typical MQTT defaults; the report does not confirm them. [89baec80fcfc3a70-browser]
- Network: TV or set-top devices downloading executables or scripts from github.io, GitHub release assets or Filemail shortly after MQTT activity. [89baec80fcfc3a70-browser]
- Fraud: add residential-proxy exit reputation to ATO scoring. Weight sessions where the device fingerprint is inconsistent with the IP's usual device mix.

## Pitfalls
- A factory reset may not remove the backdoor (Plume's view; Google's report does not answer it). Remediation usually means vendor action or replacing the device, so route the case to procurement or supply chain. [7a8b5fe3b630ce05-browser]
- A clean first-boot image is not enough evidence. Malicious code loads after first boot, so test after reboots and updates. [89baec80fcfc3a70-browser]
- GitHub and Filemail are also used legitimately. Combine these signals with device class and process lineage.
- The vendor-as-operator attribution rests on Google's summarised assessment. The full evidence chain is not public. [89baec80fcfc3a70-browser]

## Sources
- 7a8b5fe3b630ce05-browser: https://thehackernews.com/2026/11/google-disrupts-13-million-device.html
- 89baec80fcfc3a70-browser: https://securityaffairs.com/202323/malware/inside-xcpe-the-botnet-that-turned-1-3m-set-top-boxes-into-proxy-servers.html
