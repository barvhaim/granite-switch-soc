---
agent: browser
version: 1
updated: '2026-12-15'
last_confirmed: '2026-12-15'
sources: 4
claims: 19
single_source_claims: 19
uncited_claims: 0
confidence: medium
from_proposal: 20261206-091001.json
---

# Browser-side lure delivery: push-notification abuse, ClickFix on trusted platforms, traffer landing pages

## When this applies
- Users report scary "virus", "arrest warrant" or "missed payment" alerts, but malware scans are clean. [2aaa0ab5dd31e3b9]
- A "download X" page sits on a trusted SaaS or AI domain (user-generated share or artifact pages) and tells the user to paste a Terminal or PowerShell command. [c5b36932c183d588]
- An Android banker or NFC-relay sample arrived through a web landing page (adult or IPTV lure). [a62d155be7f6dd73]

## A. Push-notification permission abuse
1. **Clean scans with ongoing alerts: ask for screenshots first.** Malwarebytes support found the alerts were browser push notifications, not malware. Check the browser's notification permissions per site. [2aaa0ab5dd31e3b9]
2. **Trace back to the permission flow.** Quiz and clickbait sites place fake "Click Allow to continue" text over the real permission prompt, so granting it looks required. A quiz or video that asks for notifications is a red flag. [2aaa0ab5dd31e3b9]
3. **Content after the grant:** fake security alerts, financial alerts, arrest warrants, and "missed call from Mom" impersonation. [2aaa0ab5dd31e3b9]
4. **Scale and distribution:** Pushpaganda pushed AI-generated clickbait into Google Discover. HUMAN measured it through ad bid-request volume, about 240M per week at peak. Use ad-network telemetry and user-report classification (e.g. Scam Guard) to track campaigns and post-disclosure dips or rebuilds. [2aaa0ab5dd31e3b9]
- Detection: notification sources whose domain doesn't match the claimed sender, combined with scareware keywords. Newly registered domains collecting many notification grants. Overlay text near permission prompts. [2aaa0ab5dd31e3b9]

## B. ClickFix hosted on trusted platforms via malvertising
1. **URL first.** Pages were `claude.ai/share/...` and `claude.ai/artifact/...` with Google Ads parameters (`gclid`, `gad_campaignid`), meaning paid malvertising on a vendor domain that domain-reputation checks pass. Record the platform's warning text. Correlate ad parameters across captures to cluster pages. [c5b36932c183d588]
2. **The pasted command is the key artifact.** Decode the encoded blob to get the loader URL. On macOS it led to a second-stage script and then AppleScript AMOS. On Windows a Win+R PowerShell one-liner pulled an encrypted .NET RAT from github.io while showing "Challenge in progress". [c5b36932c183d588]
3. **AMOS browser-relevant behaviour:** a fake password or Full Disk Access prompt, Chromium/Gecko credentials and cookies decrypted with Keychain keys, wallet extensions, ZIP exfiltration, and a shell-rc persistence line. [c5b36932c183d588]
4. **Wallet-app trojanization:** if Ledger Live/Wallet or Trezor Suite is present, AMOS replaces it with a fake that phishes the seed phrase. That uses separate infrastructure for app download and seed collection. Chase all three hosts (stealer C2, app server, seed collector). [c5b36932c183d588]
5. **Pivot from github.io staging to the repo owner** and look for sibling repos. [c5b36932c183d588]
- Detection: share/artifact URLs on AI platforms carrying ad-click parameters. explorer.exe → PowerShell with a long command, iex and github.io. macOS Terminal commands over 200 chars with base64 and curl. Wallet app binaries replaced. [c5b36932c183d588]

## C. Traffer landing pages → Android droppers (hand off to mobile)
- Bazuka's traffers used adult and IPTV landing pages. The VT original filename showed the lure and a "Dropper" build. The dropper requests minimal permissions so it can pass Play review, and installs a stager via PackageManager sessions. [a62d155be7f6dd73]
- Triage before handoff: check VT metadata, find InMemoryDexClassLoader module loading, extract C2 hosts and run pDNS on them. Probe exposed panels, because Bazuka's panel frontend was readable without auth and leaked a builder, traffer accounts and LLM victim-triage prompts. [a62d155be7f6dd73]
- Browser-relevant modules: clipboard address swap for BTC/ETH/TRC20/SOL, HTML phishing overlays, keylogger regexes for cards and wallets, and UI strings in RU/EN/ZH/JA, which shows broad regional targeting. [a62d155be7f6dd73]

## Analyst sandbox opsec (TDS and cloaking sites)
- A VM plus VPN does not hide you. Canvas, WebGL, audio, font set, locale mismatches (IP region vs keyboard and date format), hardware profile and behaviour stayed stable across one researcher's VM and host (one narrative source). When you visit cloaking kits, use a generic hardware and font profile, keep the locale story consistent, and use a separate VM per persona. Expect kits to fingerprint you. [0f283339c0c9d207]
- The same vectors work as a weak attribution pivot when actors reuse one VM template, and as a source of sandbox-detection logic in kits. [0f283339c0c9d207]

## Sources
- 2aaa0ab5dd31e3b9: https://www.malwarebytes.com/blog/mobile/2026/11/why-scammers-want-you-to-allow-notifications
- c5b36932c183d588: https://www.gendigital.com/blog/insights/research/claude-content-sharing-malware
- a62d155be7f6dd73: https://www.threatfabric.com/blogs/bazuka-the-fraud-framework-that-can-do-it-all
- 0f283339c0c9d207: https://osintteam.blog/your-fingerprint-survived-my-vpn-my-vm-and-my-paranoia-693e341bfb63
