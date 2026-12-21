---
agent: hunter
version: 1
updated: '2026-12-15'
last_confirmed: '2026-12-15'
sources: 3
claims: 31
single_source_claims: 25
uncited_claims: 0
confidence: medium
from_proposal: 20261205-220428.json
---

# Passive backdoors and server-resident implants (WinDivert port rewriting, Exchange path listeners, transport hooks, Linux rootkits)

## When it applies
- Implants with no outbound C2 that hide in legitimate traffic on internet-facing servers. Examples: SparrowDoor/SparrowShell from CopperDragon's Sparrow ecosystem (SilentDelivery, OceanGate and DarkWire clusters) [f020d812e8ed826c][1bb925d8c67eb529]; Turla's Cereal toolset on Exchange in Kazakhstan and Romania [fd8e71e9ac5398de].

## How these were found
- Turla Cereal: ESET telemetry flagged components that looked unrelated but turned out to be one undocumented toolset. Tuning detections on those component patterns then found the same toolset at a second government victim. Lesson: after the first find, write a detection for the component pattern and retro-hunt [fd8e71e9ac5398de].
- Sparrow: a year of telemetry across regions, then pivots on shared TLS certificates, server layout and exposed services, then code comparison linked the three clusters. Reused certs, including expired default "Internet Widgits Pty Ltd" self-signed ones, were the pivot [1bb925d8c67eb529].

## Triage signals
- WinDivert driver loaded outside VPN or packet-tool software. SparrowDoor intercepts packets from a chosen source IP to 443, rewrites the destination to an internal port (49628), and rewrites replies back to 443 [1bb925d8c67eb529][f020d812e8ed826c].
- Linux: Reptile-derived rootkit (SparrowShell, related to Mélofée) loaded via `init_module`, with ioctl 0x0e0e0e0e. Also trojanized ssh/sshd that log credentials, a Go WebSocket backdoor (AnnobinDoor: shell, SOCKS, SSH tunnels), and FRPC/Chisel/SoftEther renamed to vmtoolsd.exe or csrss.exe [1bb925d8c67eb529][f020d812e8ed826c].
- Linux → Windows pivot: credentials harvested on Linux, then RDP password attempts across many Windows hosts until an admin works. After that, CopperAdu creates a hidden `admin$` account and sets LocalAccountTokenFilterPolicy=1. CopperLsa adds a custom LSA security package; CopperLogger is a Raw Input keylogger [1bb925d8c67eb529][f020d812e8ed826c].
- DarkWire: DLL sideloading via uncommon executables, a reflective loader, tools placed in existing system paths, DNS tunnelling over MX queries, and C2 hosted in the victim's own country [f020d812e8ed826c].
- Exchange (Cereal): CerealNeuron listens on fake Exchange paths `owa/sdds/`, `autodiscover/proxyservice/`, `microsoft-server-activesync/integrated/api/` (case-insensitive). DLLs named ncobjapi.dll and wbemcomn.dll sit in `System32\wbem\` for WMI to load via search-order hijack. A malicious `Microsoft.Exchange.Search.Mdb.ni.dll` in the .NET native image cache runs and then falls back to the genuine one. CerealBox, injected into EdgeTransport.exe (chain CerealSprinter → CerealIron → CerealBox), hooks existing transport agents in memory without registering one [fd8e71e9ac5398de].

## Investigation path
1. Baseline the HTTP handlers and URL paths the server answers. On Exchange, pull IIS logs for the three Cereal paths and any non-standard subpaths under owa/autodiscover/activesync that return 200 [fd8e71e9ac5398de].
2. Check loaded drivers (WinDivert*.sys) and compare 443 sessions in flow data with host sockets on high ports [1bb925d8c67eb529].
3. Check DLL loads in EdgeTransport.exe, w3wp.exe and WmiPrvSE/winmgmt from outside Exchange, System32 or .NET paths, and unsigned loads in wbem\ [fd8e71e9ac5398de].
4. Check the native image cache: any .ni.dll not written by ngen or mscorsvw, verified against the genuine assembly [fd8e71e9ac5398de].
5. Extract configuration. CerealBox's filters named NATO and EU institutional addresses and .doc/.docx/.pdf attachments, which reveals targeting. Stage dumps through the transport temp folders [fd8e71e9ac5398de].
6. For .NET samples that look empty in a decompiler, parse VTable Fixups and the native entry point; the code runs before the CLR starts [fd8e71e9ac5398de].
7. Many CerealRunner samples share identical structure but carry different encrypted command assemblies. Reverse the shared scaffolding (builder) rather than each command [fd8e71e9ac5398de].
8. Linux: compare ssh/sshd hashes and mtimes with the package DB (`rpm -V` / `debsums`), check `lsmod` and hidden modules, and look for LD_PRELOAD [1bb925d8c67eb529].
9. Pivot on infrastructure: TLS cert SHA-1 and subject reuse in crt.sh and scan data [1bb925d8c67eb529].
10. Operator traffic stays inside the victim's own server, so perimeter logs won't show it. Build the timeline from the filesystem, process ancestry and memory [fd8e71e9ac5398de].

## Detection ideas
- driver_load where ImageLoaded contains WinDivert. FP: VPNs, packet tools, game anti-cheat; allowlist by signer and parent product [f020d812e8ed826c].
- image_load: `\System32\wbem\(ncobjapi|wbemcomn).dll` not validly signed (high, very low FP) [fd8e71e9ac5398de].
- file_event: `\assembly\NativeImages_*\*.ni.dll` written by anything other than ngen.exe or mscorsvw.exe (medium; FP during .NET servicing) [fd8e71e9ac5398de].
- IIS: requests to the three Cereal paths (case-insensitive). Legitimate Exchange has no such endpoints, so any 200 response is worth triage [fd8e71e9ac5398de].
- RDP spray then success: more than 5 4625 events (LogonType 10) then a 4624 from the same IP within 30 minutes, followed by new local admin creation or LocalAccountTokenFilterPolicy changes [f020d812e8ed826c][1bb925d8c67eb529].
- Registry: new values under `HKLM\SYSTEM\CurrentControlSet\Control\Lsa` Security Packages (custom LSA package) [1bb925d8c67eb529].
- DNS: per-host MX query volume from non-mail servers. Baseline it, because most endpoints never send MX queries [f020d812e8ed826c].
- Prevalence: executables in system paths seen on fewer than 5% of hosts and first seen in the last 30 days that load unsigned DLLs from their own directory [f020d812e8ed826c].

## Pitfalls
- The card's VTable Fixup YARA (`{05 00 00 00}` + BSJB) will flag almost every .NET file. Parse the COR20 header VTableFixups directory instead, and expect FPs from C++/CLI [fd8e71e9ac5398de].
- The card's CopperDNS Suricata rule (content "MX") is not valid syntax; use `dns.query.type` or a Zeek qtype filter with thresholds [f020d812e8ed826c].
- The port-mismatch KQL in f020d812 is a placeholder ("legitimate_service.exe"); the real signal needs flow data next to host sockets [f020d812e8ed826c].
- Initial access for Cereal and OceanGate is unknown. Don't let a missing initial-access vector block you from scoping [fd8e71e9ac5398de][1bb925d8c67eb529].
- The CopperDragon–Salt Typhoon relationship is unclear per the source; keep cluster names separate [1bb925d8c67eb529].

## Sources
- fd8e71e9ac5398de-hunter: https://www.welivesecurity.com/en/eset-research/exchange-for-breakfast-turlas-cereal-tricks-are-not-for-kids/
- f020d812e8ed826c-hunter: https://thehackernews.com/2026/11/three-china-nexus-espionage-campaigns.html
- 1bb925d8c67eb529-hunter: https://research.checkpoint.com/2026/not-all-that-glitters-is-gold-tracking-copperdragons-sparrow-framework-around-the-globe/
