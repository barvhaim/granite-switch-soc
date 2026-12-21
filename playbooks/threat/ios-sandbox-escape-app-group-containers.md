---
agent: threat
version: 1
updated: '2026-12-15'
last_confirmed: '2026-12-15'
sources: 1
claims: 45
single_source_claims: 32
uncited_claims: 13
confidence: low
from_proposal: 20261121-003927.json
---

# iOS sandbox escape via App Group container abuse: targeting crypto wallet seed phrases and credentials

## When it applies
- iOS security investigations where sideloaded applications are suspected of accessing data outside their sandbox.
- Cryptocurrency wallet theft incidents on iOS devices without jailbreak or physical access.
- Enterprise iOS deployments where mobile device management (MDM) detects sideloaded apps with unusual entitlements.
- Threat hunting for PoC exploits weaponized into functional malware on non-jailbroken iOS devices.

## Triage signals
- Sideloaded iOS applications installed via AltStore, SideStore, or manual signing that request App Group entitlements. [d195f153eca00984]
- PoC code released on GitHub (worse_query) followed by derivative implementations (WQ Files, Erosion) within days. [d195f153eca00984]
- iOS file management apps with capabilities to read, edit, and delete files across multiple application bundle identifiers. [d195f153eca00984]
- Security researcher disclosure claiming Apple was "stalling on response" leading to early public release. [d195f153eca00984]
- Apple security bulletins that do not mention sandbox escape fixes despite public PoC code affecting current iOS versions. [d195f153eca00984]
- Confirmed functionality on iOS 26 and iOS 27, including latest point releases (27.2.1). [d195f153eca00984]

## Investigation path
1. **When worse_query PoC code is released publicly, immediately track derivative implementations.** Monitor GitHub, developer forums, and iOS jailbreak communities for apps built on the exploit. Within days of the Sunday release, WQ Files (by Christoph Kolbicz) and Erosion incorporated worse_query functionality. [d195f153eca00984]
2. **Identify sideloading tool usage on enterprise iOS devices.** Query MDM telemetry for: (a) AltStore installation, (b) SideStore installation, (c) Apps signed with non-enterprise developer certificates, (d) Apps with App Group entitlements. Sideloading tools automatically create required App Group containers when used with an Apple ID. [d195f153eca00984]
3. **Analyze App Group container configuration patterns.** Pull entitlements from suspected apps using `codesign -d --entitlements - /path/to/app`. Look for group identifiers that don't match the app's normal function (e.g., file manager with container access to wallet apps). [d195f153eca00984]
4. **Map cross-app file access patterns.** If you have iOS telemetry or forensic access: (a) Identify file reads/writes spanning multiple application bundle IDs, (b) Check for access to data containers outside the app's own sandbox, (c) Focus on cryptocurrency wallet data directories and keychain-accessible files. [d195f153eca00984]
5. **Correlate with Apple security bulletin timelines.** Check security notes for iOS 27.2.1 and iOS 26.7.3 (released without mention of worse_query). If a public exploit affects current versions but vendor updates don't mention it, assume no fix exists and hunt for exploitation in the wild. [d195f153eca00984]
6. **Review researcher disclosure timeline.** Researcher forcequit claimed Apple was stalling on response and others were "larping" with the technique. Early public release after vendor stalling means wider exploitation window before patches. Track researcher's X/Twitter for follow-up disclosures or technical details. [d195f153eca00984]
7. **Enumerate affected wallet apps and storage mechanisms.** Not all wallets are equally vulnerable. Map which cryptocurrency wallet apps store seed phrases in accessible data containers versus secure enclave or hardware-backed keystores. Apps storing secrets in UserDefaults, SQLite, or plaintext files are high risk. [d195f153eca00984]
8. **Test for App Store distribution viability.** Determine whether App Store review catches App Group container abuse patterns. If App Store apps can leverage worse_query, threat model expands beyond sideloaded apps to supply-chain compromises of legitimate App Store applications. [d195f153eca00984]
9. **Hunt for secondary payloads.** Once sandbox escape is achieved, look for: (a) Credential exfiltration to remote servers, (b) Keychain access attempts, (c) Screenshots or screen recordings, (d) Network traffic containing wallet seeds or private keys. [d195f153eca00984]

## Detection ideas
- **Sideloading detection (MDM/enterprise):** Alert on iOS applications installed via AltStore or SideStore, or apps signed with non-enterprise developer certificates that request App Group entitlements. [d195f153eca00984]
- **App Group entitlement anomaly detection:** Flag applications with App Group entitlements where the group identifier does not match expected patterns for the app's stated functionality (e.g., game with financial app group access). [d195f153eca00984]
- **Cross-app file access pattern (requires iOS telemetry or forensic access):** Detect file system access patterns where one app reads data containers belonging to other bundle IDs, especially cryptocurrency wallets, banking apps, or password managers. [d195f153eca00984]
- **Network exfiltration after sandbox escape:** Monitor for iOS apps making network connections immediately after accessing files outside their sandbox, especially when destination is not the app's documented API endpoint. [d195f153eca00984]
- **GitHub PoC monitoring:** Track repositories for iOS sandbox escape code releases and monitor for stars, forks, and issues indicating active weaponization. worse_query was released by forcequit and 0xjohnny; watch these researcher handles for related work. [d195f153eca00984]

## Response checks
- Immediately audit iOS devices in enterprise environment for sideloaded applications. Remove AltStore, SideStore, and any apps signed with non-enterprise certificates. [d195f153eca00984]
- Rotate credentials and secrets accessible from iOS devices where sideloaded apps were detected. Assume sandbox escape occurred and credentials were exfiltrated. [d195f153eca00984]
- For cryptocurrency holdings on iOS: migrate funds from wallets on affected devices to new wallets on clean devices or hardware wallets. Seed phrases stored on compromised devices should be considered burned. [d195f153eca00984]
- Enforce iOS configuration profiles blocking sideloading on enterprise devices. Use MDM to restrict app installation to App Store and enterprise-signed apps only. [d195f153eca00984]
- Monitor for Apple security updates mentioning sandbox escape, App Group container fixes, or CVE assignments related to worse_query. Until patch confirmation, assume iOS 26 and 27 remain vulnerable. [d195f153eca00984]
- Review cryptocurrency wallet app selection: prefer wallets that store secrets in secure enclave or hardware-backed keystores rather than filesystem-based storage. [d195f153eca00984]

## Pitfalls
- **PoC code described as "not useful by itself" weaponizes rapidly.** Researchers released worse_query as educational; within days, WQ Files and Erosion turned it into functional file managers exploiting the sandbox escape. Never assume PoC stays academic. [d195f153eca00984]
- **Apple security bulletins without sandbox escape mentions ≠ vulnerability is patched.** iOS 27.2.1 and iOS 26.7.3 were released without mentioning worse_query fixes; Erosion developers added 27.2.1 support, suggesting vulnerability persists post-patch. Hunt based on behavior, not patch notes. [d195f153eca00984]
- **Sideloading is not always malicious in enterprise contexts.** Developers use AltStore/SideStore for testing; detection must correlate sideloading with suspicious App Group configurations and cross-app file access, not flag all sideloaded apps. [d195f153eca00984]
- **Researcher disclosure dynamics affect exploitation windows.** forcequit's claim that Apple was stalling and others were "larping" suggests the technique was already circulating privately. Early public release may have forced exploitation to go overt, or increased victim population—context matters for timeline reconstruction. [d195f153eca00984]
- **App Store review effectiveness is unknown.** No public testing confirms whether App Store-distributed apps can leverage worse_query. If review catches App Group container abuse, threat is limited to sideloaded apps; if not, supply chain risk increases significantly. [d195f153eca00984]
- **Secure enclave vs. filesystem storage is critical distinction.** Not all iOS crypto wallets are equally vulnerable. Apps using secure enclave or hardware-backed keystores may resist this attack; those storing seeds in UserDefaults or SQLite are fully exposed. Map storage architecture before estimating impact. [d195f153eca00984]

## Open questions
- Can an App Store-distributed app leverage worse_query, or does Apple's review process catch App Group container abuse patterns?
- What specific App Group configuration or API calls enable the sandbox escape—logic flaw, memory corruption, or entitlements validation bypass?
- Have any malicious apps in the wild incorporated worse_query since Sunday's release?
- Which specific cryptocurrency wallet apps store seed phrases in accessible data containers versus secure enclave/keychain?
- Does the exploit work on iPadOS versions corresponding to iOS 26/27?
- What is the exact technical mechanism—abuse of shared container permissions, entitlements validation, or kernel interface?
- Why did Apple allegedly stall on the researcher's disclosure—was there prior communication and what was the timeline?
- Are there system-level iOS logs or kernel traces that detect App Group traversal outside intended boundaries?
- What percentage of iOS crypto wallet users actually created wallets via sideloaded apps versus App Store apps?

## Sources
- d195f153eca00984-threat: https://thehackernews.com/2026/11/binance-warns-of-ios-sandbox-escape.html
