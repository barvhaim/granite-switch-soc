---
agent: threat
version: 1
updated: '2026-12-15'
last_confirmed: '2026-12-15'
sources: 3
claims: 34
single_source_claims: 18
uncited_claims: 3
confidence: medium
from_proposal: 20261206-030152.json
---

# Exposed operator workspaces and open directories (MaaS kits, crimeware crews)

## When it applies
- You find (or a vendor reports) an open directory or exposed dev folder holding malware source, builders, panels, target lists, loot or logs. [2502c02a60597818, f050259bd330d896, 1cbff2986413ea35]
- Telegram-sold Android banking/RAT kits (Flying Eagle lineage: Godfather Tech, Octopus Goes Overseas, Galaxy V6, Fisher, Panda V7, Mighty Eagle 2.0, Ink Shadow V2, China Dragon C2). [f050259bd330d896, 2502c02a60597818]
- Opportunistic crews whose exposed servers hold exploit kits, credential dumps and C2 configs (Hunt.io US hospital / law-firm crew). [1cbff2986413ea35]

## Triage signals
- Large file counts with builder/panel/template folders, numbered packs and file-hash inventories (one case: 149k files, ~11.8k Android RAT related). [2502c02a60597818]
- The same contact handle repeated in panel titles, download-page templates and code comments. [2502c02a60597818]
- Maintenance notes or setup utilities containing hidden admin accounts or file-collection/upload strings. [f050259bd330d896, 2502c02a60597818]
- Scripts aimed at rival panels, which show other actors and their infrastructure. [f050259bd330d896, 2502c02a60597818]

## Investigation path (ordered by value per minute)
1. **Mirror and catalogue before anything changes.** Hash everything and dedupe (Hunt.io: 2,115 files, 1,981 unique hashes). Check other IPs in the same /24 for mirrors; the Godfather workspace sat on two IPs in one subnet. Do static and metadata analysis; you do not need to run the binaries. [2502c02a60597818, 1cbff2986413ea35]
2. **Extract seller attribution markers.** A Telegram handle that appears in all 102 download templates and in the panel title ties the whole workspace to one seller. Treat a handle seen consistently across 100+ artifacts as operator-artifact grade evidence. [2502c02a60597818]
3. **Profile the seller channel.** Record subscriber count over time, message volume, the product timeline (Flying Eagle setup, then Panda V6/V7 source, then Mighty Eagle resale) and services offered (escrow, after-sales support, gambling sites, fake trading platforms). Subscriber growth and posting volume track operation scale better than wallet balance does. [f050259bd330d896, 2502c02a60597818]
4. **Track linked wallets on-chain** (TON here). A balance near zero means the wallet is not the cash-out path. Look in seller posts for the real payment rail, such as escrow, other coins or bank transfers. [2502c02a60597818]
5. **Reverse the builder and the setup tools, not just the APKs.** The builder shows configurable fields and the target catalogue (182 banks, 38 crypto apps, 56 countries). The setup tool and notes showed the seller backdoors buyers (hidden admin account, file upload). Find that upload endpoint, because it may lead to other buyers' infrastructure. [f050259bd330d896, 2502c02a60597818]
6. **Classify the APK set.** Godfather had 8 types: full RAT, light RAT, loaders, a modified legitimate app, the panel component, config shells and a rival cloning agent. Note loader tricks: permission flooding (sensitive permissions hidden among ~77 requests) and a ~56 MB encrypted second stage that breaks some unzip tools but still installs. Unpack with several tools. [2502c02a60597818]
7. **Map family lineage from code names.** Original Flying Eagle code names inside panel components confirm lineage through rebrands. The source code was stolen in early 2026, which spawned many Telegram variants. Kit names are sold in Chinese (飞鹰, 夜龙, 雄鹰), so monitor channels with those terms. [f050259bd330d896, 2502c02a60597818]
8. **Catalogue capability shifts.** Godfather has: an LLM wealth score built from SMS content, OCR of photos for cards and IDs, liveness-video capture to replay against bank face checks, fake PIN screens for 14 payment providers, black/fake-update screens, transfer of devices between C2 servers, and remote erase. [f050259bd330d896, 2502c02a60597818]
9. **Catalogue lures from templates.** Themes were adult, dating, streaming and gambling, plus fake Chrome/Google Play/UnionPay/TradingView pages served from numbered subdomains. Some pages tell victims to install in airplane mode, to stop Play Protect reputation checks. [f050259bd330d896, 2502c02a60597818]
10. **Pivot from configs to live C2.** Cert hashes in configs led Hunt.io to a live Mythic panel and its callback domain. Always pull cert hashes from configs and query CT and scan data for sibling servers. [1cbff2986413ea35]
11. **Reverse unusual implants.** One crew used a fake Microsoft SQL JDBC driver that runs code when a Java app loads it. One variant decoded an Apollo (Mythic) implant; another polled every 25–35 s with certificate checks disabled. A Poseidon Linux implant and wrapped commercial employee-monitoring software over a custom port were also present. Read PCAPs and keylog/web-log stores for what was collected. [1cbff2986413ea35]
12. **Separate targeted from compromised.** Target lists (563 law firms, 9,195 probed REDCap/portal hosts with 96 web hits) are intent, not compromise. Scripts can falsely report success. Confirm with VPN/session logs, egress or exfil timestamps before calling a victim breached, and share target lists as early warning. [1cbff2986413ea35]
13. **Profile the operators from metadata.** Code language, log timezone and sector focus support a motivation assessment (Chinese-speaking, UTC+7, Russian-written toolkit, core business gambling/spam). Development and AI-assistant logs show capability gaps and refused requests. Hunt.io's crew also hunted for Claude/Codex credential files on victims. [1cbff2986413ea35, 2502c02a60597818]
14. **Coordinate victim notification** (e.g. CISA) before publishing. [1cbff2986413ea35]

## Detection ideas
- Android: Accessibility + Device Admin + Notification access + SMS in one app; icon hiding; vendor-specific autostart/battery guidance for Xiaomi/Huawei/Honor/OPPO/vivo/Samsung/Transsion. [f050259bd330d896, 2502c02a60597818]
- Android: SMS content sent to an external LLM API; MediaStore image reads with an OCR library and text exfiltration. [f050259bd330d896]
- Android: 70+ permission requests; encrypted payload of 50 MB or more unpacked at runtime. [2502c02a60597818]
- Detection should target the installed-app list being sent to C2 (overlay targets are chosen afterwards), not only overlay rendering. [2502c02a60597818]
- Windows/Java: unfamiliar JDBC driver JARs outside vendor paths; Java processes with TLS validation disabled; 25–35 s polling from server processes. [1cbff2986413ea35]
- Bursts of NetScaler error 4009 (password spray against Citrix); bulk Azure blob listing (>10k objects) with no downloads. [1cbff2986413ea35]

## Pitfalls
- Godfather Tech is unrelated to the older Godfather Android banker apart from the name. [2502c02a60597818]
- **Timeline conflict:** the THN card dates the Flying Eagle setup ad to Sept 2026, while Security Affairs counts channel messages from Sept 2025. Check against CloudSEK's primary report. [f050259bd330d896, 2502c02a60597818]
- Having a tool or exploit in the kit is not capability. Hunt.io logs show most attempts failed. [1cbff2986413ea35]
- Claims that pages were AI-made are unverified. [2502c02a60597818]

## Open questions
- Which LLM endpoint does the Godfather SMS wealth scoring use? Where does the seller's backdoor upload buyer files?
- What is the real Godfather cash-out rail and price list?
- How did the Hunt.io crew get into the Bangladeshi university, and did the Swiss tax office data leave the network?

## Sources
- f050259bd330d896-threat: https://thehackernews.com/2026/11/android-malware-targets-182-banks-and.html
- 2502c02a60597818-threat: https://securityaffairs.com/204320/malware/godfather-tech-one-android-toolkit-182-banks-on-the-menu.html
- 1cbff2986413ea35-threat: https://securityaffairs.com/204278/cyber-crime/open-directories-expose-a-crew-targeting-us-hospitals-and-law-firms.html
