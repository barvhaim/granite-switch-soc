---
agent: hunter
version: 1
updated: '2026-12-15'
last_confirmed: '2026-12-15'
sources: 2
claims: 40
single_source_claims: 31
uncited_claims: 6
confidence: medium
from_proposal: 20261206-032612.json
---

# Reading vendor quarterly threat-statistics reports (PC/IoT and mobile) and turning them into hunts

## When it applies
- Kaspersky, Securelist and similar quarterly reports built from consenting-user telemetry, honeypots and leak sites. These aren't incidents. The author aggregated counts, then highlighted a few new families or techniques [f56d98a318b2500b, bdc9be94e5caf91c].
- Don't plan deep malware forensics or IR. Reproduce the author's aggregation steps, extract the few novel behaviours, and write hunts for them [f56d98a318b2500b, bdc9be94e5caf91c].

## What the author did (mirror it)
1. **Telemetry totals:**
   - Q3 2026 PC: 311M web attacks blocked, 23.7M malicious files, 81,556 ransomware users, 217k miner users, 4,470 new ransomware variants [f56d98a318b2500b].
   - Q3 2026 mobile: 1.66M attacks blocked; Trojan-Banker was 31.63% of threats; 378K malicious packages, 119,688 of them banking Trojans [bdc9be94e5caf91c].
2. **Ransomware DLS share:** count victim listings per group on public leak sites and compute % share. Qilin 15.39%, The Gentlemen 7.89%, newcomer Deadlock 4.46%. A new group reaching the top 10 is a cue to hunt its precursor TTPs early [f56d98a318b2500b].
3. **KEV cross-reference:** match the CVEs ransomware actually exploited against CISA KEV and vendor reports. Then run exposure hunts on those appliances: Palo Alto CVE-2026-0257 auth bypass (Qilin), SonicWall SMA1000 CVE-2026-15409/15410 (INC Ransom), SharePoint, Windows LPE CVE-2025-60710, vCenter, WatchGuard CVE-2025-14733, TeamCity [f56d98a318b2500b].
4. **IoT honeypots:**
   - Geolocate source IPs and split by protocol. SSH grew to 18.42% of attacks [f56d98a318b2500b].
   - Bulgaria's SSH share rose fourfold to 20.05%; Pakistan made up 47.73% of Telnet attacks [f56d98a318b2500b].
   - Mirai is declining as other botnet families grow [f56d98a318b2500b].
5. **Third-party families noted:**
   - macOS: PamStealer verifies stolen admin passwords through PAM; Overlord backdoor ships as a fake Zoom installer [f56d98a318b2500b].
   - Package supply chain: npm, PyPI and Cargo compromises delivering Rust/Go stealers [f56d98a318b2500b].
   - Ngrok is a top macOS detection [f56d98a318b2500b].
6. **Mobile novel techniques (from reverse engineering and dynamic analysis):**
   - A fake Play Protect app (Brazil) used on-device DistilBERT to interpret natural-language C2 commands, possibly LLM-generated server-side [bdc9be94e5caf91c].
   - A banker that classifies gallery screenshots on-device to pull card data and CVVs, with an updatable model [bdc9be94e5caf91c].
   - Subscriber.bh (Thailand): hidden WebView subscriptions plus SMS interception [bdc9be94e5caf91c].
   - 13 Packagist packages injecting casino links and iOS hidden iframes that load the DarkSword exploit kit [bdc9be94e5caf91c].
   - Mamont and Creduz increasingly arrive via droppers (droppers + bankers are now >50% of detected malicious apps) [bdc9be94e5caf91c].
   - Vo1d.b, delivered by preinstalled Trojans, turns devices into VPN exit nodes [bdc9be94e5caf91c].

## Hunts worth running (cheap, one data source)
- **Appliance auth bypass:** network or admin sessions with *no* matching authentication record, rather than failed logins. CVE-2026-0257 skipped auth entirely [f56d98a318b2500b].
- **Package installs:** an npm/pip/cargo install followed within 5 minutes by a network connection or a credential-store read. When one compromised package is found, check all three registries for the same time window [f56d98a318b2500b].
- **macOS:**
  - Writes to /etc/pam.d/ by non-system processes [f56d98a318b2500b].
  - Zoom/Teams-named apps whose signer isn't the real vendor [f56d98a318b2500b].
  - ngrok runs outside the allowlist [f56d98a318b2500b].
- **Miners:** stratum+tcp, --algo or --donate-level processes running more than 1 hour [f56d98a318b2500b].
- **IoT SSH:** brute force against IoT/OT segments from the ASNs that are surging. Treat geography as a lead, not attribution [f56d98a318b2500b].
- **Mobile (MDM/app telemetry):**
  - NLP/ML model assets combined with accessibility service and network access [bdc9be94e5caf91c].
  - Batch reads of DCIM/Screenshots followed by small uploads [bdc9be94e5caf91c].
  - Hidden WebView loading billing URLs plus reads of short-code SMS within 30 seconds [bdc9be94e5caf91c].
  - VpnService started without UI [bdc9be94e5caf91c].
  - Ad-hoc/enterprise provisioning profiles shared across unrelated apps (the Telegram cert-sale scheme) [bdc9be94e5caf91c].
- **Web logs:** hidden iframes served to iOS user agents from sites using the affected PHP packages [bdc9be94e5caf91c].

## Pitfalls
- Several of the cards' reconstructed rules are unusable. These include the Palo Alto Sigma that just matches an empty username, the TeamCity KQL that matches the CVE ID against TargetUserName, and the YARA run on SSH logs. Rewrite them from behaviour [f56d98a318b2500b].
- Statistics come from one vendor's consenting users, so geographic shares reflect the customer base. Don't treat them as global prevalence [f56d98a318b2500b, bdc9be94e5caf91c].
- Mobile ML heuristics are noisy (keyboards, photo apps). Require several indicators together [bdc9be94e5caf91c].

## Sources
- f56d98a318b2500b-hunter: https://securelist.com/malware-report-q3-2026-pc-iot-statistics/121843/
- bdc9be94e5caf91c-hunter: https://securelist.com/malware-report-q3-2026-mobile-statistics/121844/
