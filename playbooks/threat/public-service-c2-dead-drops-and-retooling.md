---
agent: threat
version: 1
updated: '2026-12-15'
last_confirmed: '2026-12-15'
sources: 4
claims: 47
single_source_claims: 33
uncited_claims: 9
confidence: medium
from_proposal: 20261129-123852.json
---

# C2 over legitimate public services (GitHub dead drops, Graph API/SharePoint, CDN fronting) and tracking retooling after disclosure

## When it applies
- An implant pulls its C2 address or config from a public repository, or talks only to Microsoft 365, GitHub or CDN domains. [de501a4fe68d3b07, 8c32d8b4df6033a4]
- Ransomware that presents itself as a "pentest" or "paid security audit" (AuditTeam's "Audit & Consulting fee"). This is financially motivated and hits many sectors in at least 14 countries. [de501a4fe68d3b07]
- A family you track was just publicly disclosed and you expect rebuilt variants. [16d1e418da7ea1b7]

## Triage signals
- A tool in customer telemetry that looks like a pentest utility but runs worker-thread jobs, link/pivot subsystems and named-pipe shellcode delivery into msiexec.exe/notepad.exe. [de501a4fe68d3b07]
- Base64 blobs wrapped in fixed begin/end markers (OpsAgent: GetConfig/EndConfig) inside a public GitHub page. [de501a4fe68d3b07]
- C2 hosts that are CloudFront subdomains, so IP blocking does not work. [de501a4fe68d3b07]
- A signed but abused AV driver being loaded, followed by mass termination of security, backup, monitoring and RMM processes (OpsAgent kills about 220 products through the Jiangmin driver's filter port). [de501a4fe68d3b07]
- A non-Office process making an OAuth `client_credentials` token request to login.microsoftonline.com, followed by Graph PUTs of `.js.map` files and GETs of `.ts` files from SharePoint. [8c32d8b4df6033a4]
- Named pipes `\\pipe\p<digits>`, API resolution by DJB2 hash, and API calls made indirectly through a vectored exception handler. [8c32d8b4df6033a4]
- After disclosure: a known chain (DLL sideloading → loader → reflective loader → agent) whose new builds swap the cipher, protocol or CA, or that open a listening port instead of beaconing. [16d1e418da7ea1b7]

## Investigation path
1. **Start from the customer telemetry hit and work out what the tool really is.** AuditTeam was first seen on 10 March 2026 at a Hong Kong organisation, as activity that looked like a pentest framework. Watching longer revealed more countries. [de501a4fe68d3b07]
2. **Detonate every loader generation and note how each one injects.** OpsAgent went from a C loader (CreateRemoteThread into msiexec, April) to .NET (NtQueueApcThread, June) to Rust (in-process, September), all OLLVM-flattened. All three generations parse an MZ header and jump to its entry point; pivot on that across variants. Plaintext WinAPI names left in before hashing are an artifact that survives the obfuscation (Kaspersky reads it as a sign of LLM-assisted development, which is an inference). [de501a4fe68d3b07]
3. **Decrypt the dead-drop config and record the scheme for each version.** C++ OpsAgent used AES-CBC with a SHA-256-derived key. Rust used AES-GCM with keys derived by double HMAC-SHA256 from embedded string constants. Try both schemes on new samples. Keep the actual constants in the IOC store. [de501a4fe68d3b07]
4. **Use the repository's commit history as the campaign timeline.** The first commit gives a start date (47 days before the first leak-site victim). Commits that add or remove C2 domains give the churn cadence, so you can match them against passive DNS "first seen" dates. Snapshot the repo now: it was deleted in November 2026. [de501a4fe68d3b07]
5. **Do not stop when the dead drop disappears.** The latest Rust builds have the GitHub feature turned off and carry the C2 embedded in the binary, so pivot on CDN subdomains and samples instead. [de501a4fe68d3b07]
6. **Map the C2 protocol.** OpsAgent-rs starts with HTTP POST and upgrades to a WebSocket over TLS. Commands changed from text names to numeric IDs. Frame types cover SOCKS (0x40–0x44), chunked upload (0x30–0x33) and forwarding to child agents (0x52). The Rust version also dropped the pivot commands, which tells you what the operator now cares about. [de501a4fe68d3b07]
7. **Analyse the impact modules separately.** For the EDR killer, check the driver's signature, its filter port and its kill list. For the cryptor: AES-CBC or ChaCha20 chosen by a flag; per-file keys wrapped through X25519 with a static embedded public key; it deletes shadow copies, empties the recycle bin and overwrites files before deleting them. Recovering ephemeral keys from memory is the only realistic way to decrypt. [de501a4fe68d3b07]
8. **Attribute ransomware with operator artifacts.** The ransom-note wording and the leak site that frames payment as a consulting fee are tier-1 or tier-2 links to AuditTeam. Use open-source mentions (forum digests, leak trackers) to date the first public activity. [de501a4fe68d3b07]
9. **For Graph/SharePoint C2, decrypt the strings to get the tenant ID, client ID and client secret.** Then [8c32d8b4df6033a4]:
   - Tell app-only auth (client_credentials, which means an app registration the attacker owns or compromised) apart from delegated auth.
   - Ask the tenant owner, or Microsoft, for the app's consent and registration history. The answer shows whether the attacker registered the app or hijacked one.
   - Map the drive/list IDs to their roles: victim upload (`main.<victim>.js.map`), plugin lists (`scr/pr/kl.ts`) and the command polling list (OData `$filter=startswith(...)`).
10. **Pull plugins apart at marker bytes.** GraphDoor plugins are a loader stub plus a COFF object, separated by a fixed marker sequence. Extract the COFF and analyse it on its own. Modified open-source proxies (frp-derived, an Ably/Pusher SOCKS5) leave developer paths and shared-memory config names you can use in YARA or retrohunts. [8c32d8b4df6033a4]
11. **Use timelines of co-resident implants for clustering, at low weight.** GraphDoor/GitDoor shared staging directories with FamousSparrow and CopperTurtle implants within one day. That is a weak (tier-4) overlap, not proof of the same operator. [8c32d8b4df6033a4]
12. **After any public disclosure, set up collection for rebuilt samples covering the next 2–4 weeks.** EggStreme came back within two weeks with [16d1e418da7ea1b7]:
   - changed config protection in the profiler
   - loader crypto moving RC4 → RC5 → a custom cipher by the end of October
   - new agent commands (AD recon, WMI, TCP forwarding, PowerShell/.NET/PE execution) and the keylogger removed
   - a passive variant that listens for the operator instead of beaconing
   - a move from one CA to per-campaign CAs to break certificate clustering
   - lateral movement staged from an unmanaged internal host, using VBScript over SMB
   Keep tracking the behaviours that stayed constant (sideloading, file-share staging, in-memory execution) rather than the protocol.
13. **When the initial access vector is unknown, check file-share access logs and auth events in that order.** EggStreme's first case began with a logon script on a share, and valid credentials showed up later. [16d1e418da7ea1b7]

## Detection ideas
- msiexec.exe/notepad.exe started without a normal parent and receiving data over a named pipe, then CloudFront connections within 60s. [de501a4fe68d3b07]
- The Jiangmin `kvcore.sys` driver loaded on hosts with no Jiangmin product installed; mass termination of EDR/Sysmon/Splunk/Wazuh/Veeam/Acronis processes. [de501a4fe68d3b07]
- YARA on the config marker pair and on the Rust KDF constant strings (values in the IOC store). [de501a4fe68d3b07]
- vssadmin/wmic shadow deletion together with database service stops (sqlservr, mysqld, mongod, redis-server). [de501a4fe68d3b07]
- Non-M365 processes requesting `/oauth2/v2.0/token` and then calling Graph `sites/.../drives/...` with `.js.map` uploads; Entra sign-in logs with grant_type client_credentials for unknown client IDs. [8c32d8b4df6033a4]
- Pipe names matching `\\pipe\p[0-9]+$`; CreateFileMapping on `Local\pc<PID>`-style names by proxy plugins. [8c32d8b4df6033a4]
- Endpoints opening unexpected TCP listeners from processes that show sideloading indicators (passive implants). [16d1e418da7ea1b7]
- wscript.exe making SMB connections, followed by DLLs named like system libraries being loaded from writable paths. [16d1e418da7ea1b7]
- Canary credentials (fake API keys, password.txt, session tokens, NTLM hashes), unique per host, placed where implants dump or harvest credentials (mimikatz, make_token, pass-the-hash in OpsAgent). Alert on any use. Watch failed attempts (4625/4768/4769/4776, Entra 50126) as well as successes, and treat 4776 as a pass-the-hash signal. This comes from one low-novelty card. [f0c73ee1ba44123a, de501a4fe68d3b07]

## Pitfalls
- A "pentest tool" label in telemetry can hide ransomware. Do not dismiss tooling that looks like an audit framework. [de501a4fe68d3b07]
- Taking down the GitHub repo did not end the campaign, because the embedded C2 fallback kept it running. [de501a4fe68d3b07]
- Blocking CloudFront or SharePoint IPs is impractical. Detect on process, auth flow and URL structure instead. [de501a4fe68d3b07, 8c32d8b4df6033a4]
- Shared staging directories and tool reuse across Chinese-aligned clusters (CL-STA-1048 shares tools with Mustang Panda, Earth Alux and others) are weak attribution evidence. See attribution-evidence-grading.md. [8c32d8b4df6033a4, 16d1e418da7ea1b7]
- A one-off static analysis misses retooling. Re-collect after disclosure, or your signatures will go stale within weeks. [16d1e418da7ea1b7]
- The initial access vector is unknown for both OpsAgent and EggStreme. Log it as a gap. [de501a4fe68d3b07, 16d1e418da7ea1b7]

## Sources
- de501a4fe68d3b07-threat: https://securelist.com/auditteam-opsagent-forced-audit/122031/
- 8c32d8b4df6033a4-threat: https://securelist.com/operation-shadowcloud-graphdoor/122005/
- 16d1e418da7ea1b7-threat: https://thehackernews.com/2026/11/eggstreme-hackers-rebuild-malware-with.html
- f0c73ee1ba44123a-threat: https://infosec.exchange/@malwaretech.rss#0caf6655c003
