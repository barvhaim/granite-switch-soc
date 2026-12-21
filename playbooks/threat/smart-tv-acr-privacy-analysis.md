---
agent: threat
version: 1
updated: '2026-12-15'
last_confirmed: '2026-12-15'
sources: 1
claims: 41
single_source_claims: 37
uncited_claims: 4
confidence: low
from_proposal: 20261210-175509.json
---

# Smart TV ACR (Automatic Content Recognition) privacy investigation and reverse engineering

## When it applies
- Consumer IoT privacy investigations where smart TVs, set-top boxes, or streaming devices exhibit unexplained network traffic despite privacy settings being disabled.
- Cases where user-facing privacy toggles (e.g., 'Personalized Ads') do not map to actual data collection behavior.
- ACR tracking systems that analyze audio from all sources including HDMI inputs, gaming consoles, and cable boxes—not just streaming apps.
- Situations requiring validation of vendor privacy claims through technical reverse engineering rather than relying on UI labels.

## Triage signals
- High-frequency periodic beacons (every 2-3 seconds) to advertising or analytics domains from smart TVs or streaming devices where users believe tracking is disabled. [002248d24d5a7378]
- DNS queries or network traffic to known ACR vendor domains (Nexxen/Unruly, Samba TV, Inscape/Vizio) from devices with privacy settings enabled. [002248d24d5a7378]
- System-level tracker services (e.g., HamService on VIDAA OS) running despite user opt-out of ad personalization. [002248d24d5a7378]
- Setup wizards with 'Select All' defaults bundling ACR tracking consent with necessary agreements, or separating ad personalization toggles from data collection controls. [002248d24d5a7378]
- Persistent device IDs transmitted with audio fingerprints or content metadata, enabling cross-session tracking. [002248d24d5a7378]

## Investigation path
1. **When a user reports unexplained TV network traffic, gain full system access to the device OS** (via local system analysis on owned device, not production victim device). For smart TVs this may require developer mode, ADB access, or root shell depending on platform (Android TV, VIDAA, Tizen, webOS). Document the access method for reproducibility. [002248d24d5a7378]
2. **Identify the ACR tracker process or service** by enumerating running services, background daemons, and persistent processes. For VIDAA OS, the tracker was HamService. Use `ps`, `top`, or platform-specific process inspection tools. Check if the service runs despite privacy settings being disabled. [002248d24d5a7378]
3. **Reverse-engineer the audio fingerprinting algorithm** (via system-level code/binary analysis). Extract the binary or library implementing audio analysis. For HamService, the algorithm sampled 1s of audio every 0.25s, split into 72 frequency bands, and created binary fingerprints by comparing each band to lower bands. Document sampling rate, frequency band count, comparison method, and fingerprint structure. [002248d24d5a7378]
4. **Capture and analyze network traffic** from the tracker service. Monitor outbound connections and payload contents using tcpdump, Wireshark, or platform packet capture tools. For Hisense/Nexxen, traffic went to `acr.unruly.co` every 2.7 seconds carrying device ID, timestamp, input source, app name, and audio fingerprints. Document beacon frequency, endpoint URLs, payload structure, and metadata fields. [002248d24d5a7378]
5. **Validate the fingerprinting algorithm** by playing known test content (movies, music) and comparing self-generated fingerprints to transmitted data. For HamService, researcher achieved 88% bit-match by implementing the same 72-band frequency comparison. This confirms transmission contents and distinguishes content fingerprints from other telemetry. [002248d24d5a7378]
6. **Test ACR behavior across different input sources** (HDMI, gaming consoles, Blu-ray players, cable boxes, streaming apps). Document whether tracking is limited to streaming apps or captures all audio routed to TV speakers. For HamService, all sources were fingerprinted—not limited to apps. [002248d24d5a7378]
7. **Map the privacy settings menu structure** and document which toggles control which behaviors. For Hisense, 'Personalised Ads' and 'Enhanced Viewing Service' were separate settings; only the latter stopped network transmission. Test each setting individually with before/after network captures. [002248d24d5a7378]
8. **After disabling the data collection setting, monitor for extended periods** (not just immediate post-toggle checks) to verify local analysis stops and no transmission resumes. For HamService, the researcher monitored for one minute after disabling 'Enhanced Viewing Service'; local audio analysis continued but no data left the device. Note: one-minute monitoring is insufficient to confirm persistent opt-out—require prolonged observation or multiple reboots. [002248d24d5a7378]
9. **Check if the ACR service resumes transmission after reboot, software update, or factory reset.** Document whether opt-out persists across these events. This was not tested in the Hisense case. [002248d24d5a7378]
10. **Document dark pattern UI design** in setup wizards and settings menus. Look for 'Select All' defaults, bundling of ACR consent with necessary agreements, or misleading toggle labels (e.g., 'Personalized Ads' that don't stop data collection). [002248d24d5a7378]

## Detection ideas
- DNS or network traffic queries to known ACR vendor domains (acr.unruly.co, Nexxen, Samba TV, Inscape/Vizio endpoints) from smart TV or streaming device IP addresses, especially at regular intervals (2-3 seconds). [002248d24d5a7378]
- High-frequency periodic beacons (every 2-3 seconds) to advertising or analytics domains from IoT devices where users believe tracking is disabled. The gap between UI state and actual behavior is the detection trigger. [002248d24d5a7378]
- Persistent device IDs in outbound traffic from smart TVs or streaming devices, combined with content metadata or fingerprint-like payloads (long strings of binary or base64-encoded data). [002248d24d5a7378]
- For customers defending their networks: DNS filtering or router-level blocking of ACR vendor domains. For Hisense, block `acr.unruly.co`. [002248d24d5a7378]
- Correlate DNS queries to known ACR vendor domains against asset inventory of TV models to scope which devices need testing; baseline expected query rates per vendor before escalating. [002248d24d5a7378]

## Response checks
- When investigating IoT privacy violations, test each user-facing privacy toggle individually with before/after network captures. Do not assume toggle names map to actual data collection behavior. [002248d24d5a7378]
- Validate fingerprinting implementations by reproducing the algorithm using known test content. This confirms what is being transmitted and whether vendor claims about de-identification are accurate. [002248d24d5a7378]
- Document persistent device IDs and correlate with IP addresses in outbound traffic. Even if content fingerprints are 'anonymized', device ID + IP pairs enable durable tracking and contradict de-identification claims. [002248d24d5a7378]
- When assessing IoT onboarding flows, document which options are pre-selected in setup wizards and whether necessary agreements are bundled with optional tracking consent. 'Select All' defaults are a consent dark pattern. [002248d24d5a7378]
- Full disablement verification requires prolonged monitoring (days, not minutes), multiple reboots, and checking for transmission resumption after software updates or factory resets. [002248d24d5a7378]

## Pitfalls
- The user-facing toggle name may not map to actual data collection behavior. Hisense separated 'Personalised Ads' from 'Enhanced Viewing Service'; only the latter stopped transmission. Always verify network behavior after toggling each setting individually. [002248d24d5a7378]
- Local analysis continuing after network opt-out suggests the tracking component remains active and could resume transmission via software update or setting reset. Full disablement verification requires prolonged monitoring, not just immediate post-toggle checks. The Hisense one-minute monitoring window is insufficient. [002248d24d5a7378]
- Persistent device IDs in ACR beacons enable durable tracking even if content fingerprints are 'anonymized'. Look for device ID + IP address combinations in outbound traffic; these pairs link viewing sessions over time. [002248d24d5a7378]
- Smart TV ACR systems often hook audio output pipelines rather than microphones, capturing everything routed to speakers including HDMI inputs. This expands attack surface beyond streaming apps to gaming consoles, Blu-ray players, and cable boxes. Scope testing accordingly. [002248d24d5a7378]
- Setup wizards with 'Select All' defaults are a consent dark pattern. When assessing IoT onboarding flows, document which options are pre-selected and whether necessary agreements are bundled with optional tracking consent. [002248d24d5a7378]

## Open questions
- What is the full content and structure of the payload sent to acr.unruly.co? The report describes metadata fields but doesn't provide packet captures or JSON/protobuf schema. [002248d24d5a7378]
- Does HamService resume transmission after a reboot, software update, or factory reset? The one-minute post-disable monitoring window is insufficient to confirm persistent opt-out. [002248d24d5a7378]
- Are there other Nexxen endpoints beyond acr.unruly.co, or fallback domains if that endpoint is blocked? [002248d24d5a7378]
- Which other Hisense models and firmware versions exhibit the same behavior? The test covered one UK model (55U65QEVS) running VIDAA; US and other regional variants may differ. [002248d24d5a7378]
- What happens to locally stored fingerprints after opting out? Does the TV retain a buffer that could be exfiltrated later or via diagnostic uploads? [002248d24d5a7378]
- How does the Texas restraining order affect Hisense's ACR behavior in practice—geofencing by IP, firmware changes, or compliance gaps? [002248d24d5a7378]
- What is Nexxen's retention policy and data-sharing arrangements for received fingerprints and device IDs? [002248d24d5a7378]

## Sources
- 002248d24d5a7378-threat: https://www.malwarebytes.com/blog/privacy/2026/12/check-this-setting-to-stop-your-hisense-tv-from-sharing-viewing-data
