---
agent: cloud
version: 1
updated: '2026-12-15'
last_confirmed: '2026-12-15'
sources: 3
claims: 18
single_source_claims: 7
uncited_claims: 3
confidence: medium
from_proposal: 20261206-085756.json
---

# Legitimate cloud/SaaS services as C2 (GitHub API, Microsoft Graph/SharePoint, Ably, Ethereum dead drops)

## When it applies
- An endpoint implant (often DLL side-loading) talks only to api.github.com, graph.microsoft.com, login.microsoftonline.com, rest.ably.io / main.pusher.ably.net, or public Ethereum RPC endpoints. [861f7a3d002fb555, 8c32d8b4df6033a4, 8b8b08c9c58b8e2a]
- Operation ShadowCloud (Chinese-speaking, against government targets in Asia, Africa and Taiwan): GitDoor (GitHub plus Ably) and GraphDoor (Graph plus SharePoint), deployed after a MeshCentral agent install. GraphDoor was found next to FamousSparrow and CopperTurtle/PLEAD implants in shared staging folders, deployed within a day of each other. [861f7a3d002fb555, 8c32d8b4df6033a4]
- Hosting on GitHub, SharePoint or Ably is not evidence of benign traffic.

## Key insight: the cloud credentials are in the binary
These implants carry their C2 credentials: a GitHub PAT, an Ably API key, or an Azure AD client_id and client_secret. The investigation therefore starts with **reversing the sample to pull out the config**. Those credentials, repo names, tenant ID, site and list GUIDs then become your pivots in the provider's logs. [861f7a3d002fb555, 8c32d8b4df6033a4]

## Investigation path
1. **Endpoint first**: find the side-loading pair. A legitimate binary (Sandboxie start.exe, javaw.exe, pythonw.exe, zoomit.exe, PDF24, excint.exe) loads a malicious DLL (sbiedll.dll, jli.dll, python39/311.dll, WINMM.dll, libcef.dll) next to an encrypted config.ini. Search every endpoint for the same host binary in unusual paths. [861f7a3d002fb555, 8c32d8b4df6033a4]
2. **Reverse the loader chain**: Type 1 is custom Base64 + RC4 + XOR, with MAC-address obfuscation via RtlEthernetAddressToStringA; Type 2 is Base64 + XOR. GraphDoor AES-decrypts its UUID, client_id and client_secret. Write down the exact transform order so you can build decryptors. [861f7a3d002fb555, 8c32d8b4df6033a4]
3. **GitHub C2 (GitDoor)**: it uses one repo for commands and another for results. It opens issues with the victim ID in the body and toggles the `bug` label as a state flag in a polling loop. Files move via Contents API GET and PUT, named `main.<victim_id>.<rand>.js.<ext>`; the extension gives the command type (kmap = keylogger, pmap = proxy, apmap = Ably proxy, swp/tmp = file manager, none = shellcode). It sends a Chrome UA and a random X-CSRF-TOKEN. With the PAT, use GitHub to scope the repos and the attacker's activity. [861f7a3d002fb555]
4. **Graph/SharePoint C2 (GraphDoor)**: it POSTs to `/<tenant>/oauth2/v2.0/token` with grant_type=client_credentials and scope `https://graph.microsoft.com/.default`, so no user is involved. It PUTs victim data as `main.<victim_code>.js.map` into a SharePoint drive, fetches plug-ins (scr.ts, pr.ts, kl.ts) from one list with `$filter=startswith(fields/Title,'<name>.ts')`, and polls a second list for `main.<victim_code>` commands. The tenant and site may belong to the attacker. If so, your own Entra logs will not show the app sign-in; you will see only network traffic or, if the tenant is yours, `MicrosoftGraphActivityLogs`. [8c32d8b4df6033a4]
5. **Ably**: it POSTs encrypted data to `rest.ably.io` channels named like `data:main.<victim_id>.js.map`. ab2channel tunnels SOCKS5 over `wss://main.pusher.ably.net` on `private-socks5-*-request/response` channels. **Base64-decode the Ably key to get App ID, Key ID and secret**, then pivot to other victims using the same app. [861f7a3d002fb555, 8c32d8b4df6033a4]
6. **Plug-ins and host artifacts**: COFF loaders (entry `go`), named pipe `\\.\pipe\p<PID>`, shared memory `Local\pc<PID>` (Erfrp proxy config) and `Local\pcs<PID>` (Ably config); dump these, they hold proxy addresses and tokens. Also `%APPDATA%\log.lock` (keylogger activation flag), GraphDoor keylog output at `%APPDATA%\Microsoft\SystemCertificates\Cache\logs.dat`, and staging in `C:\ProgramData\Intel_Log\{GUID}`. [861f7a3d002fb555, 8c32d8b4df6033a4]
7. **Ethereum dead-drop resolver (netns, from the SANSAR intrusion)**: it sends HTTPS JSON-RPC `eth_call` to public RPC endpoints against a fixed contract and selector, decodes an IPv4 from the result, then opens plain TCP to port 8080 and accepts unauthenticated `SHELL <host> <port>` commands. The contract and selector are the anchor; the TCP connection seconds after the eth_call is the real C2. [8b8b08c9c58b8e2a]

## Detection ideas
- GitHub: POSTs to `/repos/*/issues` with a templated title and body plus `labels:["bug"]`; Contents API PUT/GET of `main.*` files from non-developer hosts; label add/remove churn on a single issue. [861f7a3d002fb555]
- Entra/Graph (when the app is in your tenant): client_credentials sign-ins to Microsoft Graph from a recently registered app, especially when the first use comes within about an hour of `Add application`/`Add service principal`; Graph PUT/GET on `/sites/*/drives|lists/` for .js.map, .ts, .swp or .tmp, or with OData `startswith(fields/Title,'main.')`. [8c32d8b4df6033a4]
- Network: non-browser processes reaching login.microsoftonline.com plus graph.microsoft.com with a hard-coded Chrome 122 UA; rest.ably.io or pusher.ably.net from hosts with no Ably-using application. [8c32d8b4df6033a4, 861f7a3d002fb555]
- Ethereum: outbound eth_call from servers that have no blockchain role, followed by a raw TCP connection. [8b8b08c9c58b8e2a]

## Pitfalls
- Do not judge the traffic by its domain. Look at which process makes it, the UA, headers (random X-CSRF-TOKEN), naming patterns and polling cadence. [861f7a3d002fb555, 8c32d8b4df6033a4]
- If the Azure app lives in the attacker's tenant, an empty result in your SigninLogs proves nothing.
- Leave the attacker's repo or SharePoint content in place until you have captured it with lawful process; it is evidence of commands and plug-ins.
- Several actors share the same staging folders. Do not attribute a folder to one family without checking hashes and timestamps. [8c32d8b4df6033a4]

## Sources
- 861f7a3d002fb555: https://securelist.com/operation-shadowcloud-gitdoor/122004/
- 8c32d8b4df6033a4: https://securelist.com/operation-shadowcloud-graphdoor/122005/
- 8b8b08c9c58b8e2a: https://www.elastic.co/security-labs/threat-command/sansar-linux-cryptomining-malware
