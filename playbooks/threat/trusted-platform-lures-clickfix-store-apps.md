---
agent: threat
version: 1
updated: '2026-12-15'
last_confirmed: '2026-12-15'
sources: 2
claims: 33
single_source_claims: 32
uncited_claims: 0
confidence: medium
from_proposal: 20261206-082533.json
---

# Lures hosted on trusted platforms (Hugging Face Spaces, GitHub, Microsoft Store) delivering stealers and backdoors

## When it applies
- Game-cheat, cracked-tool or AI-tool lures hosted on Hugging Face Spaces or GitHub that lead to a download or a ClickFix prompt. [b852217eb127e542]
- Store-distributed apps (Microsoft Store MSIX/Electron) in security-sensitive categories (authenticators, AI upscalers) that rank high through malvertising or SEO. [897b564d6f1604b6]
- An infostealer with no hardcoded C2, which suggests a dead-drop resolver such as EtherHiding or Telegram. [b852217eb127e542, 897b564d6f1604b6]

## Triage signals
- Many Spaces per account (about 20 across about 175 accounts, some hijacked) using cheat/script/GUI keywords. [b852217eb127e542]
- GitHub repos created in bursts (about 2 per minute for 11 hours) by accounts registered in the same window, with stars traded among them (about 340k, roughly 200 per repo). [b852217eb127e542]
- An external "verified Windows download" page offering a Win+R ClickFix command, plus an alternate password-protected ZIP. Fake trust signals: a matching checksum and a "0/72 Clean" AV badge with no scan report behind it. [b852217eb127e542]
- Store app manifests that declare `runFullTrust` (escapes AppContainer), oversized Electron `resources\app.asar` files (182 MB seen), and individual-developer signers on a security app. [897b564d6f1604b6]
- An app that calls Telegram during normal use, or checks in to C2 when the user takes a normal action (generating a 2FA code). [897b564d6f1604b6]

## Investigation path
### Code-hosting / AI-hosting lures
1. **Enumerate and cluster the hosting accounts.** Search Spaces and repos by lure keywords. Group them by account, creation date and template. Flag accounts that look hijacked (old account, sudden lure content). [b852217eb127e542]
2. **Follow the links outward.** Go from the Space to the GitHub repo to the external release page. The decisive infrastructure was the off-platform release page, not the platform itself. [b852217eb127e542]
3. **Measure how fast accounts and repos were made, and whether stars were traded.** Account-registration windows, repo creation rate and star graphs among accounts in the same cohort cluster the network and expose the account-creation service behind it. [b852217eb127e542]
4. **Take both delivery branches.** Analyse the ClickFix PowerShell statically (deobfuscate first). Also unpack the ZIP installer. The researchers did not detonate the command branch, so its second stage is unknown. [b852217eb127e542]
5. **Unpack Go packers in memory.** The Go installer decoded a native PE and ran it in memory, so take a memory dump or emulate. Static strings will not show the payload. [b852217eb127e542]
6. **When there is no hardcoded C2, look for a dead-drop resolver.** EtherHiding reads the C2 domain from an Ethereum contract through a public gateway (`eth_call`). Pull the contract's transaction history: each update is an infrastructure rotation (14 changes seen). If the blockchain lookup is gone, check DNS TXT, Pastebin-style URLs and other dynamic config sources (hunter note). [b852217eb127e542]
7. **Sort domains by role:** C2, fake release page, delivery/profiling. Rotating C2 alone misses the release and profiling hosts. [b852217eb127e542]

### Store-distributed apps
8. **Reconstruct how users found the app.** Search the store category and check ads and SEO results that point to store URLs. [897b564d6f1604b6]
9. **Check signers.** Store-packaged apps can carry Microsoft signatures (3 of 4 here), so verify the publisher identity. An individual or third-party signer (e.g. a packaging-tool vendor) on a first-wave Win32 build is a pivot. [897b564d6f1604b6]
10. **Open the MSIX manifest** for `runFullTrust` and other restricted capabilities. [897b564d6f1604b6]
11. **Extract `resources\app.asar`** (asar extract) and review the JS. Size padding is there to defeat automated analysis. [897b564d6f1604b6]
12. **Reverse the C2 discovery.** Here the C2 was found through Telegram content with XOR markers. Look for C2 check-ins tied to user actions. [897b564d6f1604b6]
13. **Detonate under several AV configurations.** The malware held back when third-party AV was present. On Defender-only hosts it asked for UAC to exclude C: from scanning. A single sandbox run under-reports behaviour. [897b564d6f1604b6]
14. **List persistence.** Scheduled tasks and Run keys posed as Boost Note or GitHub Desktop, with a backup implant posing as Fileside. Compare paths with real installs. PowerShell fetched further payloads from GitHub or attacker servers. [897b564d6f1604b6]

## Detection ideas
- explorer.exe → powershell.exe whose command line contains iex/Invoke-Expression/DownloadString/DownloadFile/Net.WebClient (ClickFix Win+R pattern). [b852217eb127e542]
- Non-browser processes making Ethereum JSON-RPC `eth_call` requests to public gateways, followed by connections to a newly resolved domain. [b852217eb127e542]
- Platform-side heuristics: more than 15 lure-keyword Spaces per account; repos with more than 100 stars mostly from accounts registered in the same window; sustained repo creation faster than 1 per minute. [b852217eb127e542]
- Store apps with runFullTrust plus app.asar over 100 MB plus Telegram connections. Join Electron process events with network events to t.me/api.telegram.org (hunter note). [897b564d6f1604b6]
- Defender exclusion changes for whole drives requested by MSIX/Electron apps; Run keys or tasks pointing to Boost Note, GitHub Desktop or Fileside outside their real install paths. [897b564d6f1604b6]

## Pitfalls
- Checksums prove integrity, not safety, and AV badges are images. Always look for the scan report behind a badge. [b852217eb127e542]
- A Microsoft signature on a Store package does not vouch for the code. [897b564d6f1604b6]
- Domain blocks expire quickly with EtherHiding. Watch the contract, not just the domains. [b852217eb127e542]
- The stealer is unattributed and not matched to a known family. Do not label it Lumma/Vidar without a code match. [b852217eb127e542]

## Response checks
- After a ClickFix infection, revoke Roblox/Steam and browser sessions and reset passwords from a clean device. The stealer took cookies, autofill, clipboard and screenshots. [b852217eb127e542]
- For authenticator-app victims, assume the 2FA seeds are exposed and re-enrol MFA. What was exfiltrated is not public. [897b564d6f1604b6]

## Sources
- b852217eb127e542-threat: https://thehackernews.com/2026/12/hackers-flood-hugging-face-and-github.html
- 897b564d6f1604b6-threat: https://www.bleepingcomputer.com/news/security/fake-2fa-and-ai-apps-on-microsoft-store-hide-backdoors/
