---
agent: cloud
version: 1
updated: '2026-12-15'
last_confirmed: '2026-12-15'
sources: 1
claims: 58
single_source_claims: 36
uncited_claims: 22
confidence: low
from_proposal: 20261212-084917.json
---

# IPFS-based C2 infrastructure via Pinata API (KuboShell pattern)

## When it applies
- Investigating backdoor communications where traditional DNS, HTTP, or encrypted channel indicators are absent but cloud storage API calls are present.
- Malware analysis identifies IPFS (InterPlanetary File System) API endpoints, Pinata service references, or gateway.pinata.cloud domains in network traffic.
- C2 victim identification patterns using MAC addresses instead of UUIDs or hostnames.
- Threat intelligence or incident response involving Iranian-nexus actors (Volant Manticore, former MuddyWater operators) targeting Cyprus, Saudi Arabia, or similar regions.

## Core concepts
- **IPFS (InterPlanetary File System)**: Distributed content-addressed file system where files are identified by cryptographic hashes (CIDs) rather than locations. Content can be "pinned" to ensure persistence.
- **Pinata**: Commercial IPFS pinning service providing API access to upload, retrieve, and manage IPFS content. Attackers use Pinata's infrastructure to host C2 command/response files.
- **KuboShell pattern**: Backdoor registers victims by MAC address, polls Pinata-hosted IPFS files for commands every 60 seconds, writes command output back to IPFS. Hard-coded Pinata access token enables retrospective enumeration of all victims and historical commands.
- **Victim identification via MAC address**: Files named `<MAC>.txt` for commands and `<MAC>re.txt` for responses. MAC address vendor prefixes reveal VM environments (VirtualBox, VMware) versus production victims.

## Triage signals
- Outbound HTTPS connections to `api.pinata.cloud/pinning/pinFileToIPFS` or `gateway.pinata.cloud/ipfs/` from unexpected hosts. [8c4868b1c6fb7b0a-cloud]
- API request patterns with 60-second periodicity from same source. [8c4868b1c6fb7b0a-cloud]
- Processes reading MAC address (GetAdaptersInfo, NetworkInterface.GetAllNetworkInterfaces, /sys/class/net) followed by network activity to Pinata domains. [8c4868b1c6fb7b0a-cloud]
- PowerShell execution with `-WindowStyle hidden` parameter combined with Pinata API calls. [8c4868b1c6fb7b0a-cloud]
- Binaries with embedded strings "api.pinata.cloud", "gateway.pinata.cloud", "C:\\Users\\Public\\", and "hi" (beacon pattern). [8c4868b1c6fb7b0a-cloud]
- PDB paths in malware samples matching pattern `C:\Users\code\source\repos\...` (developer path seen in both KuboShell and RMM tools from same actor). [8c4868b1c6fb7b0a-cloud]

## Investigation path

### Phase 1: Identify IPFS/Pinata C2 activity
1. **Proxy or firewall logs show api.pinata.cloud or gateway.pinata.cloud traffic** → Extract source hosts, timestamps, request URIs, and HTTP headers (Authorization: Bearer tokens if visible). [8c4868b1c6fb7b0a-cloud]
2. **Endpoint telemetry shows process making Pinata API calls** → Collect binary, command line, parent process, and user context. Check for PowerShell with `-WindowStyle hidden`. [8c4868b1c6fb7b0a-cloud]
3. **Binary collected from endpoint** → Reverse-engineer for hard-coded Pinata access token, polling interval, file naming patterns, and beacon strings. [8c4868b1c6fb7b0a-cloud]

### Phase 2: Enumerate victims and commands via Pinata API
4. **Hard-coded Pinata access token extracted from malware** → Use Pinata API to enumerate all pinned files associated with the token. Query `api.pinata.cloud/data/pinList` with the Authorization header. [8c4868b1c6fb7b0a-cloud]
5. **Pinned file list retrieved** → Filter for files matching `<MAC>.txt` (commands) and `<MAC>re.txt` (responses). Extract MAC addresses to identify victims. [8c4868b1c6fb7b0a-cloud]
6. **MAC addresses identified** → Correlate with internal asset inventory to identify production victims versus testing VMs. VirtualBox MAC prefix: `08:00:27:xx:xx:xx`; VMware: `00:0c:29:xx:xx:xx`, `00:50:56:xx:xx:xx`, `00:05:69:xx:xx:xx`. [8c4868b1c6fb7b0a-cloud]
7. **For each victim MAC** → Download command and response files from IPFS using `gateway.pinata.cloud/ipfs/<CID>`. Reconstruct command history and operator activity timeline. [8c4868b1c6fb7b0a-cloud]
8. **Command outputs analyzed** → Look for reconnaissance (whoami, ipconfig, quser, net group, nslookup), multi-stage payload URLs, credential harvesting attempts, and lateral movement indicators. [8c4868b1c6fb7b0a-cloud]

### Phase 3: Extract and analyze next-stage payloads
9. **Command outputs contain URLs** → Extract all HTTP/HTTPS URLs referencing next-stage payloads. Prioritize IPs on ports 8000, 25498, 4444 (common in this campaign). [8c4868b1c6fb7b0a-cloud]
10. **Payload URLs retrieved** → Download and analyze next-stage frameworks (e.g., Homa Framework: three-stage PowerShell → XOR-decoded JScript → JavaScript backdoor). Check for URI patterns like `/H{32chars}` or `/X{5chars}`. [8c4868b1c6fb7b0a-cloud]
11. **Multi-stage payloads reconstructed** → Map full attack chain from initial access (KuboShell) through post-exploitation frameworks. Identify persistence mechanisms, credential access, and exfiltration activity. [8c4868b1c6fb7b0a-cloud]

### Phase 4: Identify testing environments and operational infrastructure
12. **MAC addresses and system profiling from command outputs** → Analyze installed software lists (Fortinet SSL VPN, IVPN, Kaspersky AV), network adapter details, VM platform indicators (VirtualBox Guest Additions, VMware Tools). [8c4868b1c6fb7b0a-cloud]
13. **Azure-associated configurations found** → Identify testing VMs used for Active Directory attack development. Separate from production victim infrastructure. [8c4868b1c6fb7b0a-cloud]
14. **Accidental framework commands in logs** → Look for operator errors where commands meant for higher-tier frameworks (like `list`, `payload`, `persist`) were sent to basic backdoors, revealing existence of layered C2 architecture. [8c4868b1c6fb7b0a-cloud]

### Phase 5: Pivot on infrastructure and attribution
15. **Payload hosting IPs identified** → Enumerate adjacent IP ranges and check passive DNS for other domains. Correlate with open directories, historical malware samples, and document lures. [8c4868b1c6fb7b0a-cloud]
16. **PDB paths from multiple samples** → Pivot in VirusTotal on developer path patterns to discover related malware families and RMM tool abuse. [8c4868b1c6fb7b0a-cloud]
17. **Domain infrastructure cluster identified** → Analyze registration patterns, subdomain purposes (RMM management vs. credential harvesting), and geographic targeting shifts. [8c4868b1c6fb7b0a-cloud]

## Detection ideas

### Network-based detection
**Pinata API C2 communication pattern:**
```sigma
title: KuboShell IPFS-based C2 Communication via Pinata
status: experimental
logsource:
  category: proxy
detection:
  selection:
    c-uri|contains:
      - 'api.pinata.cloud/pinning/pinFileToIPFS'
      - 'gateway.pinata.cloud/ipfs/'
  timeframe: 60s
  condition: selection | count() > 10
falsepositives:
  - Legitimate IPFS usage via Pinata service
level: medium
```
[8c4868b1c6fb7b0a-cloud]

**Periodic polling pattern:**
```heuristic
Alert when single source IP makes requests to gateway.pinata.cloud/ipfs/ with 55-65 second intervals over >10 iterations. Baseline: Legitimate IPFS usage is typically bursty or interactive, not metronomic.
```
[8c4868b1c6fb7b0a-cloud]

### Endpoint-based detection
**KuboShell binary indicators:**
```yara
rule KuboShell_PinataBased_C2 {
  strings:
    $pinata_api1 = "api.pinata.cloud" ascii
    $pinata_api2 = "gateway.pinata.cloud" ascii
    $mac_format = "C:\\Users\\Public\\" ascii
    $beacon = "hi" ascii
    $ps_hidden = "-WindowStyle hidden" ascii
  condition:
    uint16(0) == 0x5A4D and
    2 of ($pinata_api*) and
    $mac_format and $beacon and $ps_hidden
}
```
[8c4868b1c6fb7b0a-cloud]

**MAC address enumeration followed by Pinata access:**
```heuristic
Alert when process reads MAC address (via GetAdaptersInfo API, /sys/class/net, or NetworkInterface.GetAllNetworkInterfaces) followed by HTTPS POST to api.pinata.cloud within 60 seconds.
```
[8c4868b1c6fb7b0a-cloud]

### Cloud API detection
**Homa Framework C2 URI pattern:**
```kql
DeviceNetworkEvents
| where RemoteUrl matches regex @"http://[0-9.]+:[0-9]+/[HX][a-zA-Z0-9]{5,32}"
| where RemotePort in (8000, 25498, 4444)
| project Timestamp, DeviceName, RemoteIP, RemoteUrl, RemotePort, InitiatingProcessFileName
```
[8c4868b1c6fb7b0a-cloud]

## Exploitation of Pinata-based C2

### Advantages for attackers
- **Retrospective enumeration**: Hard-coded API token grants read access to entire victim population and historical command/response data. Single malware sample reveals months of operational history. [8c4868b1c6fb7b0a-cloud]
- **Resilient infrastructure**: IPFS content remains accessible even if original upload node goes offline. Pinata ensures persistence. [8c4868b1c6fb7b0a-cloud]
- **Bypasses traditional C2 detection**: No custom domain registration or dedicated C2 servers. Traffic blends with legitimate cloud API usage.
- **Low operational cost**: Free or low-cost Pinata tiers sufficient for small-to-medium campaigns.

### Weaknesses
- **Single point of failure**: One exposed API token compromises entire victim base. Defenders with the token can enumerate all victims and read all commands/responses. [8c4868b1c6fb7b0a-cloud]
- **Metronomic polling**: 60-second intervals create distinctive pattern in network traffic. [8c4868b1c6fb7b0a-cloud]
- **Public infrastructure**: Pinata API can be monitored by defenders, threat intelligence services, and researchers. Account abuse can be reported and suspended.
- **Static victim identifiers**: MAC addresses don't rotate, enabling long-term tracking and correlation.

## Pitfalls
- **Don't dismiss IPFS traffic as benign**: Legitimate IPFS usage is growing, but metronomic polling patterns and MAC-address-based file naming are strong malicious indicators. Baseline your environment's normal IPFS activity before tuning detections. [8c4868b1c6fb7b0a-cloud]
- **API token is not a secret in retrospective analysis**: If you recover a Pinata token from malware, immediately enumerate all pinned content—it's a live log of operator activity. The window to do this is until the attacker notices and rotates the token. [8c4868b1c6fb7b0a-cloud]
- **VM artifacts in C2 data don't mean the threat is non-operational**: Testing VMs with Fortinet VPN clients indicate the operators have enterprise VPN access to victim networks. Kaspersky AV installations suggest AV evasion testing. These are preparation signals, not false positives. [8c4868b1c6fb7b0a-cloud]
- **Accidental framework commands reveal C2 architecture**: When you see commands like `list`, `payload`, `persist` that the malware doesn't implement, the operator is using a layered framework and mixed up which stage they were interacting with. This tells you to hunt for next-stage payloads. [8c4868b1c6fb7b0a-cloud]
- **PDB paths are attribution pivots**: Developer path patterns (like `C:\Users\code\source\repos\`) link disparate malware families. Pivot in VirusTotal to discover the full toolkit. [8c4868b1c6fb7b0a-cloud]

## Volant Manticore campaign context
KuboShell was used by Volant Manticore (Iranian-nexus, former MuddyWater operators) targeting Cyprus and Saudi Arabia from May-October 2026. The group:
- Delivered KuboShell via phishing with fake CVs and recruitment lures. [8c4868b1c6fb7b0a-cloud]
- Used KuboShell as Stage 1 to deploy Homa Framework (JavaScript reimplementation of MuddyC2Go). [8c4868b1c6fb7b0a-cloud]
- Operated dual-purpose infrastructure: RMM tools (NetLock, MeshCentral, N-able) for access and credential harvesting pages (OWA, Exchange, ADFS impersonation) for phishing. [8c4868b1c6fb7b0a-cloud]
- Shifted targeting from Cyprus (June-September) to Saudi Arabia (September-October) with rushed operational tempo and OPSEC failures (exposed open directories, debug strings). [8c4868b1c6fb7b0a-cloud]

## Open questions
- What is the Pinata account usage limit and how many victim MAC addresses can a single token support before hitting rate limits?
- Are there other commercial IPFS pinning services (Infura, Filebase, etc.) being used for similar C2 patterns?
- What specific Pinata API endpoints show up in cloud provider flow logs, and can they distinguish upload (pinFileToIPFS) from retrieval (gateway.pinata.cloud) traffic?
- Do any SIEM or NDR platforms natively parse Pinata API traffic or would custom log parsing be required?
- What is the typical lifespan of a Pinata API token used for malicious purposes before the account is suspended?
- How many other malware families beyond KuboShell use IPFS-based C2, and do they share the same MAC-address-based victim identification pattern?
- Can Pinata's abuse reporting process lead to rapid takedown, or is the distributed nature of IPFS sufficient to maintain access even after account suspension?

## Sources
- 8c4868b1c6fb7b0a-cloud: https://research.checkpoint.com/2026/volant-manticore-flying-under-the-radar/ (primary)