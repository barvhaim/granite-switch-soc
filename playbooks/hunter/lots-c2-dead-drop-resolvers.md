---
agent: hunter
version: 1
updated: '2026-12-15'
last_confirmed: '2026-12-15'
sources: 5
claims: 28
single_source_claims: 16
uncited_claims: 2
confidence: medium
from_proposal: 20261129-125015.json
---

# Living-off-trusted-sites C2 and dead-drop resolvers (GitHub API/Issues, Pastebin, Nostr, Telegram, DoH TXT, webhook services)

## When it applies
- Implants that get commands, keys or C2 addresses from trusted SaaS endpoints instead of their own domains.
  - Shelby family (DarkBlinders / CL-STA-1178): GitHub repository contents for victim metadata and decryption keys. ShelbyLoader V2 adds a GitHub Issues Search fallback [a9d090b35948ec32][7669d3486c54769a].
  - ROOFDECK (TraderTraitor): a layered chain of local config → RSA-signed Pastebin dead drop → Nostr profile metadata. FLATROOF uses Telegram Bot API, GitHub polling or an HTTP webhook [4c0d8dd5bca4bc79].
  - YobaLoader: a Telegram-hosted image carries a steganographic DGA seed, and the payload comes back in DNS TXT via Google DoH [6ab3b5b1da6dbd85].
  - Agent frameworks call webhook.site-style services to confirm execution [9c6356c2fcb98f65].

## Triage signals
- A non-browser, non-developer process calling `api.github.com/repos/*/contents/*` with periodic reads and writes. Per-host paths look like `/{machineId}/Inf.txt` or `/{machineId}/Lic.txt` [7669d3486c54769a][a9d090b35948ec32].
- GitHub Issues Search queries with date-formatted terms (yyyymmdd), with AES-encrypted configs hidden in HTML comments. Repeated 401/403 responses (revoked PAT) followed by issue searches is the fallback path [7669d3486c54769a].
- Hard-coded `github_pat_` tokens in binaries. Beacons at fixed intervals (63 s for C2, 120 s for persistence in ShelbyLoader V2) [7669d3486c54769a].
- Non-browser processes fetching pastebin raw URLs, talking to Nostr relays (WebSocket) or api.telegram.org, then making a new outbound connection [4c0d8dd5bca4bc79].
- Non-browser processes running from ProgramData or spawned by installers that repeatedly query `dns.google` (DoH), especially with long random labels [6ab3b5b1da6dbd85].
- curl/wget/PowerShell on production servers contacting webhook.site / requestbin / hookbin [9c6356c2fcb98f65].
- Payload-download fallbacks across dynamic DNS, GitHub and Vercel in one loader [4c0d8dd5bca4bc79].

## Investigation path (ordered)
1. **Attribute the traffic to a process.** TLS hides the path, so you need EDR network events, Sysmon EID 22 (DNS with process) or proxy TLS inspection. The process is what separates abuse from developer use [a9d090b35948ec32][6ab3b5b1da6dbd85].
2. **Reverse the sample for its resolver logic** (not just the domains): tokens, repo or paste paths, date formats, key derivation (e.g., machineId-derived AES keys, or a SHA-256 of fetched license content as the decryption key), beacon intervals and fallback order. These generalise better than infrastructure [7669d3486c54769a][4c0d8dd5bca4bc79].
3. **Extract signing material**: ROOFDECK checks an RSA signature, so a third party can't redirect it. Pull the public key from samples as a clustering pivot [4c0d8dd5bca4bc79].
4. **Enumerate operator accounts' history** (repos, issues, profile metadata). Unit 42 found a test issue months before the operational one, and fake dashboard data [7669d3486c54769a].
5. **Report the token or account** to GitHub, Pastebin or Telegram for takedown. Don't use recovered tokens yourself.
6. **Infrastructure pivots for the non-SaaS side**: hosting provider (DarkBlinders used Stark Industries bulletproof hosting), nameserver patterns, themed naming, and passive DNS on tunnelling IPs that links to parallel phishing [a9d090b35948ec32][7669d3486c54769a].
7. **Track TTP churn over time**: Group-IB scored DarkBlinders' TTP evolution 8/10 in under two years, enough to retire earlier signatures. When a rule stops firing on a known cluster, treat that as a variant signal and hunt for the next version [a9d090b35948ec32].

## Detection ideas
- **GitHub API from unexpected processes (KQL, reconstructed)**. Baseline git, IDEs, gh, CI agents and browsers first. Generic, so it doesn't rely on repo names [a9d090b35948ec32][7669d3486c54769a].
```kql
DeviceNetworkEvents
| where RemoteUrl has "api.github.com"
| where InitiatingProcessFileName !in~ ("git.exe","gh.exe","code.exe","devenv.exe","chrome.exe","msedge.exe","firefox.exe","GitHubDesktop.exe")
| where InitiatingProcessFolderPath has_any (@"\AppData\", @"\ProgramData\", @"\Temp\")
| summarize Conns=count(), First=min(Timestamp), Last=max(Timestamp) by DeviceName, InitiatingProcessFileName, InitiatingProcessFolderPath
```
- **Embedded PAT + contents API (YARA, reconstructed)**. FP: legitimate GitHub clients and updaters, so review hits in context [7669d3486c54769a][a9d090b35948ec32].
```yara
rule PE_Embedded_GitHub_PAT_Contents_API {
  strings:
    $pat = /github_pat_[A-Za-z0-9_]{20,}/ ascii wide
    $ghp = /ghp_[A-Za-z0-9]{30,}/ ascii wide
    $api = "api.github.com/repos/" ascii wide
    $c = "/contents/" ascii wide
    $iss = "search/issues" ascii wide
  condition:
    uint16(0) == 0x5A4D and ($pat or $ghp) and $api and ($c or $iss)
}
```
- **Dead-drop / Telegram / Nostr from non-browsers (KQL, from card)** [4c0d8dd5bca4bc79]:
```kql
DeviceNetworkEvents
| where RemoteUrl has "pastebin.com/raw/" or RemoteUrl has "api.telegram.org" or (RemoteUrl has "nostr" or RemoteUrl has "relay")
| where InitiatingProcessFileName !in~ ("chrome.exe","firefox.exe","msedge.exe","safari")
| summarize ConnectionCount=count(), DistinctUrls=dcount(RemoteUrl) by DeviceName, InitiatingProcessFileName, bin(Timestamp, 1h)
```
- **DoH from non-browsers (KQL, from card)**. Some enterprise software uses DoH APIs, so baseline it. Add interval regularity to catch slow beacons [6ab3b5b1da6dbd85].
```kql
DeviceNetworkEvents
| where RemoteUrl has_any ("dns.google","cloudflare-dns.com","dns.quad9.net") and RemotePort == 443
| where InitiatingProcessFileName !in~ ("chrome.exe","firefox.exe","msedge.exe","opera.exe","brave.exe")
| summarize QueryCount=count() by bin(Timestamp, 5m), DeviceName, InitiatingProcessFileName, InitiatingProcessFolderPath
| where QueryCount > 10
```
- **Webhook callbacks from servers (KQL, from card)**. Low FP when the source isn't a developer box [9c6356c2fcb98f65].
```kql
DeviceNetworkEvents
| where RemoteUrl has_any ("webhook.site","webhook.cool","hookbin.com","requestbin.com")
| where InitiatingProcessFileName in~ ("curl","wget","powershell.exe","cmd.exe","bash","sh")
```

## Pitfalls
- Repo, account and profile names rotate. Detect the access pattern and the process context, not names. Themed naming (Peaky Blinders / Shelby) helps cluster across vendors but is not a detection [a9d090b35948ec32][7669d3486c54769a].
- **Conflict on the Shelby cluster**: Group-IB (DarkBlinders) attributes Iran-nexus with low confidence and says the activity has ceased [a9d090b35948ec32]. Unit 42 (CL-STA-1178) calls the actor Iranian state-aligned and documents V2 tooling in March–June 2026 [7669d3486c54769a]. Keep both cluster names, and don't assume the actor is dormant.
- Signed dead drops mean sinkholing a paste won't redirect the implant. Plan disruption around takedown, not hijack [4c0d8dd5bca4bc79].
- DNS-based key retrieval (DarkBlinders) and DoH payloads bypass proxy URL logs. You need resolver or endpoint DNS telemetry [a9d090b35948ec32][6ab3b5b1da6dbd85].

## Sources
- a9d090b35948ec32-hunter: https://www.group-ib.com/masked-actors/darkblinders/
- 7669d3486c54769a-hunter: https://unit42.paloaltonetworks.com/blinder-tunnel-targets-critical-infrastructure/
- 4c0d8dd5bca4bc79-hunter: https://www.zscaler.com/blogs/security-research/suspected-tradertraitor-group-uses-trojanized-terraform-provider-deliver
- 6ab3b5b1da6dbd85-hunter: https://www.infosecurity-magazine.com/news/attackers-hide-malware-behind/
- 9c6356c2fcb98f65-hunter: https://cloud.google.com/blog/topics/threat-intelligence/artex-and-friends-enter-agentic-offensive-frameworks
