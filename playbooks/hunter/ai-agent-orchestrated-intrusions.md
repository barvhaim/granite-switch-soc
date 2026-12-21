---
agent: hunter
version: 5
updated: '2026-12-15'
last_confirmed: '2026-12-15'
sources: 4
claims: 97
single_source_claims: 55
uncited_claims: 30
confidence: medium
from_proposal: 20261210-010406.json
---

# AI-agent-orchestrated intrusions (multi-agent offensive frameworks: ARTEX, CyberStrikeAI)

## When it applies
- Reporting or telemetry suggests that LLM agents (planner + workers) are running recon, exploitation and lateral movement, sometimes several intrusions at once under one human operator. Examples: VAPOR PANDA using ARTEX with DeepSeek plus a second, unconfirmed LLM [0bb7b569ed42d77c][6c6aea21f91dfc2c]; CyberStrikeAI server-side orchestrator with traditional C2 agent [2d4c06c5e27ca294]; Chinese state-backed actors using ARTEX framework for multi-target operations [637417af94c9052c].
- Very fast or very noisy intrusions: DIVD went from initial access to root in 12 min, with 450k+ requests and about 2,500 scripts [6c6aea21f91dfc2c]. CyberStrikeAI moved from SQL Server compromise through persistence, domain recon, and lateral movement in hours, full domain compromise in 3–4 days [2d4c06c5e27ca294]. ARTEX-attributed intrusions progress from initial targeting to privileged access in under three hours [637417af94c9052c].
- Rapid-sequence automation: persistence, LDAP queries, credential dumps, and lateral movement all within 5 minutes to 1 hour, indicating orchestrated post-exploitation [2d4c06c5e27ca294].
- Internet-wide scanning detecting exposed ARTEX console instances (1,600+ publicly exposed according to Censys) [637417af94c9052c].

## Triage signals
- Parallel attack paths with quick fallback when one fails. Many short, varied bursts across SAML forgery, XXE→IMDS, LAPS reads, RBCD, mail-server token forgery, and VPN configs found in sent mail [0bb7b569ed42d77c].
- Security-software coverage recon: bursts of `tasklist` plus folder listings looking for EDR vendor dirs/services, used to pick unprotected hosts [0bb7b569ed42d77c][6c6aea21f91dfc2c].
- Stale secrets reused: forged admin token / mailbox reads using keys from a years-old directory export [0bb7b569ed42d77c][6c6aea21f91dfc2c].
- Framework markers in command lines, staging dirs, or binary metadata: artx/artex strings, ProgramData staging folder [0bb7b569ed42d77c]; CyberStrikeAI in Go build paths, VCS metadata with vcs.modified=true, self-signed TLS certificates with framework name in issuer/subject [2d4c06c5e27ca294].
- Follow-on implants such as BLOODALCHEMY via a renamed GameHook binary named svchost.exe that sideloads graphics-hook-filter64.dll, which decrypts a .bin config [0bb7b569ed42d77c].
- Tunnelling and proxying: Chisel, SoftEther, Tor/SOCKS, compromised relays [0bb7b569ed42d77c].
- SQL Server compromise: sqlservr.exe spawning PowerShell, cmd, net, whoami, nltest, ipconfig, systeminfo—especially with Base64-encoded arguments [2d4c06c5e27ca294].
- Scheduled task persistence with names like 'SystemUpdate', running payloads from temp directories or ProgramData with SYSTEM privileges [2d4c06c5e27ca294].
- LSASS dump via comsvcs.dll MiniDump with PID instead of 'lsass' string to evade static detection [2d4c06c5e27ca294].
- Chinese-language comments in scripts, use of Chinese services (dnslog[.]cn for external IP checks), and UTC+8 operational hours (low-confidence cultural attribution when tool is open-source) [2d4c06c5e27ca294].
- **Machine-speed progression through attack phases**: complete intrusion chains (reconnaissance → initial access → privilege escalation → data exfiltration) compressed into 3-hour windows or less [637417af94c9052c].
- **High-volume multi-target operations**: simultaneous authentication attempts or reconnaissance activity across 10+ systems within 15-minute windows [637417af94c9052c].
- **Targeting of low-security-attention systems**: unusual authentication or reconnaissance activity against partner portals, supplier access points, mobile API backends, legacy services, third-party SaaS integrations [637417af94c9052c].
- **Self-sustaining credential operations**: stolen API keys used to access LLM/AI services, followed by further credential hunting or enumeration from same source within tight time windows [637417af94c9052c].

## Investigation path
1. If the adversary's controller or open directory is exposed, mine it first: transcripts, target lists, operator instructions (here labelled 人类指令 with CST timestamps). Record which items were confirmed on hosts and which were only seen in adversary files [0bb7b569ed42d77c].
2. Inventory hosts with no EDR. Agents are told to go there, so a telemetry gap is where to look [6c6aea21f91dfc2c].
3. **Initial access pivot**: for CyberStrikeAI, start from EDR alert triage showing sqlservr.exe spawning shells or admin tools. Check SQL Server version, authentication method, and exposed services. Look for brute-force attempts, credential stuffing, or exploitation of SQL injection or RCE flaws in custom apps using the SQL Server backend [2d4c06c5e27ca294].
4. **Binary forensics (CyberStrikeAI)**: extract Go build metadata with `go version -m` from suspect binaries (svchosts.exe, svcmon32.exe, kernel-lookalike names). Look for build paths containing temp directories with CyberStrikeAI generator references, VCS metadata (commit hash, timestamp, vcs.modified flag). This creates unique fingerprints per build campaign and can cluster samples [2d4c06c5e27ca294].
5. **Network forensics (CyberStrikeAI)**: inspect TLS certificates from network captures for self-signed certs with CyberStrikeAI framework name in issuer/subject fields. Record not_before timestamps to reveal C2 server restart chronology and operator time zone (cluster restarts during business hours in suspected actor region, here UTC+8). Hunt HTTP headers for X-Implant-Token with fixed value unique to each C2 server, linking samples to same infrastructure [2d4c06c5e27ca294].
6. **Script artifact analysis**: recover PowerShell scripts from file system or command-line logs (d3.b64 fragments, p1.ps1). Deobfuscate Base64 and look for cultural indicators (language comments, external services like dnslog[.]cn). Attribute with low confidence when tool is open-source [2d4c06c5e27ca294].
7. **Tempo and sequence analysis**: extract timestamps from EDR logs for persistence (scheduled task creation), domain recon (LDAP queries, nltest, net commands), credential dumps (LSASS access, registry hive saves), and lateral movement (WMI, PowerShell remoting). Calculate intervals between phases. Rapid sequence (< 5 min between steps) indicates automated orchestration. For ARTEX specifically, look for complete attack chains (reconnaissance → access → privilege escalation) compressed into 3-hour windows. Baseline legitimate admin activity first—it shows longer intervals and change-window timing [2d4c06c5e27ca294][637417af94c9052c].
8. Identity plane: SAML validation failures followed by privileged role assumption; RBCD changes (msDS-AllowedToActOnBehalfOfOtherIdentity); LAPS attribute reads; password spray; DCSync attacks; Golden Ticket creation; Kerberoasting and AS-REP Roasting LDAP queries [0bb7b569ed42d77c][2d4c06c5e27ca294].
9. Cloud: IMDS (169.254.169.254) access from web/XML-parsing processes; role credentials used across many instances (cloud admin commands) [0bb7b569ed42d77c].
10. Mail: MailItemsAccessed volume per principal; mailbox access with no matching sign-in (forged token) [6c6aea21f91dfc2c].
11. Endpoint: svchost.exe outside System32/SysWOW64; DLL loads of game-overlay hook DLLs from odd paths; masqueraded binaries (mimikatz → wdiag2.exe) [0bb7b569ed42d77c][2d4c06c5e27ca294].
12. **Lateral movement and data collection**: track WMI, PowerShell remoting (Invoke-Command, Invoke-CimMethod), SMB/Admin shares, scheduled task creation on remote hosts. Look for recursive directory scans, SQL queries, file enumeration on network shares, and exfiltration over main C2 channel [2d4c06c5e27ca294].
13. **Reverse engineering and infrastructure analysis of ARTEX framework**: if exposed instances are discovered, analyze the GitHub repository for 'Autumn-27'/Li Puhua, examine attacker-controlled console instances, and review which AI models are configured (DeepSeek Flash prevalence indicates Chinese-nexus actors) [637417af94c9052c].
14. **Internet-wide scanning for exposed ARTEX instances**: use Censys or Shodan to hunt for exposed ARTEX console web interfaces (look for /console, /api/agent URL patterns, X-Artex headers); prioritize instances with valid HTTPS certificates [637417af94c9052c].
15. **Analysis of LLM API usage and self-sustaining operations**: hunt for stolen API keys used to fund further credential hunting by correlating external LLM API calls (OpenAI, Anthropic, DeepSeek endpoints) with internal credential access/enumeration from same source within tight time windows [637417af94c9052c].
16. **Correlation with ConnectWise supply chain attack and Chinese state actors**: investigate whether ARTEX-attributed incidents show patterns consistent with supply chain compromise, especially targeting third-party vendors or trust relationships [637417af94c9052c].
17. Check whether a shared framework means a shared actor. Microsoft's Storm-0940 and CrowdStrike's VAPOR PANDA both use ARTEX, and CrowdStrike says they are separate. Kaspersky's CyberStrikeAI samples divided into two independent groups with matching Windows/Linux pairs within each group but no overlap between groups, indicating possibly different operators using the same open-source tool. Keep cluster names separate and record why [0bb7b569ed42d77c][2d4c06c5e27ca294].

## Detection ideas
### Process and command-line detections
- KQL: `DeviceProcessEvents | where FileName =~ "svchost.exe" and FolderPath !startswith @"C:\Windows\System32" and FolderPath !startswith @"C:\Windows\SysWOW64"` (low FP) [0bb7b569ed42d77c].
- EDR-recon burst: tasklist or dir commands referencing EDR vendor names, more than 5 per host per hour from an unusual parent (web server, service account). Noisy where admins script heavily; tune [0bb7b569ed42d77c].
- Sigma on `artx`/`artex` command-line strings. Weak: rename-fragile, add word boundaries [0bb7b569ed42d77c].
- **SQL Server spawning shells or admin tools (KQL, from card)**: catches initial access and early recon for CyberStrikeAI. High signal when Base64-encoded. Tune by excluding legitimate SQL Server maintenance jobs [2d4c06c5e27ca294].
```kql
DeviceProcessEvents
| where InitiatingProcessFileName =~ "sqlservr.exe"
| where FileName in~ ("powershell.exe", "cmd.exe", "net.exe", "whoami.exe", "nltest.exe", "ipconfig.exe", "systeminfo.exe")
| project Timestamp, DeviceName, AccountName, FileName, ProcessCommandLine, InitiatingProcessCommandLine
```
- **Base64-encoded PowerShell from SQL Server (Sigma, reconstructed)**: more specific than the KQL above, catches obfuscated commands. Very low FP for legitimate SQL Server operations [2d4c06c5e27ca294].
```sigma
title: Base64 Encoded PowerShell from SQL Server
status: experimental
logsource:
  product: windows
  category: process_creation
detection:
  selection:
    ParentImage|endswith: '\\sqlservr.exe'
    Image|endswith: '\\powershell.exe'
    CommandLine|contains:
      - '-enc'
      - '-EncodedCommand'
  condition: selection
falsepositives:
  - Legitimate SQL Server maintenance scripts (very rare)
level: high
```
- **Scheduled task persistence (Sigma, reconstructed)**: 'SystemUpdate' task name appears in CyberStrikeAI default config. Cross-reference with payload location (C:\Windows\Temp, C:\ProgramData, /tmp) [2d4c06c5e27ca294].
```sigma
title: CyberStrikeAI Agent Persistence via Scheduled Task
status: experimental
logsource:
  product: windows
  category: process_creation
detection:
  selection:
    Image|endswith: '\\schtasks.exe'
    CommandLine|contains|all:
      - '/create'
      - '/tn'
      - 'SystemUpdate'
      - '/tr'
  condition: selection
falsepositives:
  - Legitimate scheduled tasks named SystemUpdate (rare)
level: high
```
- **LSASS dump evasion (Sigma, reconstructed)**: comsvcs.dll MiniDump with PID instead of 'lsass' string. Excludes static 'lsass' keyword in command line. Test false-positive rate against legitimate diagnostics first [2d4c06c5e27ca294].
```sigma
title: LSASS Dump via comsvcs.dll MiniDump with PID
status: test
logsource:
  product: windows
  category: process_creation
detection:
  selection:
    Image|endswith: '\\rundll32.exe'
    CommandLine|contains|all:
      - 'comsvcs.dll'
      - 'MiniDump'
  filter_name:
    CommandLine|contains: 'lsass'
  condition: selection and not filter_name
falsepositives:
  - Legitimate diagnostics using comsvcs.dll (very rare)
level: critical
```
- **Lateral movement via WMI and PowerShell (Sigma, reconstructed)**: catches Invoke-CimMethod and Invoke-WmiMethod for remote process creation. FP from legitimate remote admin scripts; baseline before alerting [2d4c06c5e27ca294].
```sigma
title: CyberStrikeAI Lateral Movement via WMI and PowerShell
status: experimental
logsource:
  product: windows
  category: process_creation
detection:
  selection_cim:
    Image|endswith: '\\powershell.exe'
    CommandLine|contains|all:
      - 'Invoke-CimMethod'
      - '-ClassName'
      - 'Win32_Process'
      - '-MethodName'
      - 'Create'
  selection_wmi:
    Image|endswith: '\\powershell.exe'
    CommandLine|contains:
      - 'Invoke-WmiMethod'
      - 'Win32_Process'
      - 'Create'
  condition: 1 of selection_*
falsepositives:
  - Legitimate remote administration scripts
level: high
```
- **Kerberoasting LDAP query (Sigma, reconstructed)**: detects PowerShell LDAP queries searching for accounts with SPNs. FP from legitimate AD enumeration by IT staff [2d4c06c5e27ca294].
```sigma
title: Kerberoasting LDAP Query via PowerShell
status: experimental
logsource:
  product: windows
  category: process_creation
detection:
  selection:
    Image|endswith: '\\powershell.exe'
    CommandLine|contains|all:
      - 'DirectorySearcher'
      - 'serviceprincipalname=*'
      - 'samaccountname'
  condition: selection
falsepositives:
  - Legitimate AD enumeration by IT staff
level: medium
```

### Binary and network forensics
- **Go build metadata hunt (YARA, reconstructed)**: detects CyberStrikeAI implant by Go build path. Trivial to evade by changing build path, but useful for retro-hunt on known samples [2d4c06c5e27ca294].
```yara
import "pe"
import "elf"

rule CyberStrikeAI_Go_Build_Path {
    meta:
        description = "Detects CyberStrikeAI implant by Go build metadata path"
        author = "Reconstructed from Kaspersky report"
    strings:
        $build_path = /\/tmp\/go-build[0-9]+\/.*CyberStrikeAI/ ascii
        $main_pkg = "main.CyberStrikeAI" ascii
    condition:
        (uint16(0) == 0x5A4D or uint32(0) == 0x464C457F) and any of them
}
```
- **X-Implant-Token HTTP header (Suricata, reconstructed)**: network detection for CyberStrikeAI C2. Fixed header value links samples to same infrastructure [2d4c06c5e27ca294].
```suricata
alert http any any -> any any (msg:"CyberStrikeAI C2 X-Implant-Token Header"; flow:established,to_server; content:"X-Implant-Token:"; http_header; fast_pattern; classtype:trojan-activity; sid:9000001; rev:1;)
```

### Behavioral and tempo-based detections
- Mailbox: more than 200 MailItemsAccessed or more than 3 mailboxes in 15 min by a non-admin, or from non-admin IPs. FP: eDiscovery, backup, migration tools [6c6aea21f91dfc2c].
- Speed heuristic: web exploit → root in under 15 min; more than 10k requests/h from one source plus more than 100 file writes in /tmp or the web root [6c6aea21f91dfc2c].
- **Rapid-sequence automation (heuristic, reconstructed)**: < 5 min between persistence (scheduled task creation with SYSTEM privileges), LDAP queries for domain enumeration, registry hive dumps or LSASS access, and lateral movement attempts. For ARTEX specifically, alert on complete intrusion chains (reconnaissance → access → privilege escalation) compressed into < 3 hours. Baseline legitimate admin activity first—it shows longer intervals (typically > 30 min between steps) and occurs during change windows. This tempo pattern is more reliable than individual TTPs and catches orchestrated post-exploitation regardless of which framework [2d4c06c5e27ca294][637417af94c9052c].
- Stale-secret hunt: authentications using keys or secrets whose last rotation predates a known export; look for old AD/mail directory exports on shares [6c6aea21f91dfc2c].
- Mitigation: IMDSv2 breaks the XXE→IMDS chain [0bb7b569ed42d77c].
- **ARTEX machine-speed progression detection (heuristic, reconstructed)**: alert on intrusion progressions from initial access to privileged access completing in less than 3-4 hours. Baseline legitimate administrative activity during business hours and authorized penetration tests. High-confidence if combined with reconnaissance activity against low-attention systems (partner portals, legacy services, mobile backends) immediately preceding access. Requires correlation of authentication, privilege escalation, and reconnaissance events with timestamps [637417af94c9052c].
- **Self-sustaining credential operation hunt (query, reconstructed)**: hunt for API key or credential access patterns showing self-sustaining operation: credentials used to access LLM/AI services (OpenAI, Anthropic, DeepSeek endpoints), then same session/source conducting further credential hunting/enumeration within short time window (minutes to hours). Look for authentication to AI model APIs followed by enumeration of secret stores, key vaults, environment variables, or credential files from same source IP/session. This behavioral loop is harder to modify than individual techniques [637417af94c9052c].
- **High-volume multi-target operations (Sigma, reconstructed)**: catches machine-speed multi-target operations characteristic of ARTEX. Adjust count threshold and timeframe based on environment. Needs tuning to exclude legitimate security tools and monitoring systems [637417af94c9052c].
```sigma
title: High-Volume Rapid Sequential Access Attempts Across Multiple Systems
status: experimental
description: Detects high-volume access attempts across multiple systems in short timeframe, characteristic of AI-automated intrusion frameworks like ARTEX
logsource:
  category: authentication
  product: windows
detection:
  selection:
    EventID: 4624
  timeframe: 15m
  condition: selection | count(TargetServerName) by IpAddress > 10
falsepositives:
  - Network scanners
  - Vulnerability assessment tools
  - Legitimate penetration testing
  - Centralized management systems
level: medium
```
- **Low-security-attention system targeting (heuristic, reconstructed)**: identify authentication attempts or reconnaissance activity targeting low-security-attention systems: partner portals, supplier access points, mobile API backends, legacy services, third-party SaaS integrations, apps from non-IT business units. Create asset inventory of these systems, then monitor for unusual authentication patterns, API enumeration, directory traversal attempts, credential stuffing. Alert on volume spikes or geographically anomalous access. ARTEX specifically excels at identifying these targets [637417af94c9052c].
- **Exposed ARTEX console hunt (query, reconstructed)**: hunt for exposed ARTEX console instances on network perimeter. Adapt URL patterns based on observed ARTEX web interface characteristics (/console, /api/agent URL patterns, X-Artex headers). Validate findings manually. Requires web proxy, firewall, or HTTP logs [637417af94c9052c].
```query
// Hunt for exposed ARTEX console instances on network perimeter
HTTPRequests
| where url contains "/console" or url contains "/api/agent" or url contains "/artex"
| where response_body contains "Artex" or response_headers contains "X-Artex" or server_header contains "Artex"
| where src_ip in (external_ips) or dst_ip in (public_facing_assets)
| summarize AccessCount=count(), UniqueUsers=dcount(src_ip), FirstSeen=min(timestamp), LastSeen=max(timestamp) by dst_ip, url
| where AccessCount > 5
| project dst_ip, url, AccessCount, UniqueUsers, FirstSeen, LastSeen
```
- **DeepSeek API traffic hunt (heuristic, reconstructed)**: DeepSeek Flash models dominate ARTEX usage due to lack of guardrails. Hunt for DeepSeek API traffic from your network—may indicate compromised systems running ARTEX or insider threat. Baseline legitimate AI/ML team usage first. Look for connections to DeepSeek endpoints combined with credential access or enumeration activity from same source [637417af94c9052c].

## Pitfalls
- Agents write fresh code every run. Hashes are only for retro-hunts.
- Vendor counts are inconsistent: 200+ orgs claimed vs 9 confirmed + 12 sprayed. Keep confirmed, suspected and claimed counts separate [0bb7b569ed42d77c][6c6aea21f91dfc2c].
- Secondary news (BleepingComputer) has no IOCs or logic. Go to the primary report [6c6aea21f91dfc2c].
- Correlate as sequences over time, not single events.
- CyberStrikeAI implant contains no AI; all intelligence is server-side. On-disk artifacts and network traffic look like traditional C2, so detection focuses on tempo and TTPs rather than 'AI' keywords [2d4c06c5e27ca294].
- Go build metadata (build path, VCS commit hash, vcs.modified flag) is trivial to strip or forge, but most actors don't bother. Use it as a clustering and retro-hunt pivot, not as sole detection [2d4c06c5e27ca294].
- Cultural indicators (language comments, service usage, operational hours) provide low-confidence attribution when the tool is open-source. More valuable for clustering campaigns than definitive actor ID [2d4c06c5e27ca294].
- When a shared framework is used by multiple actors, keep cluster names separate and document the evidence for separation. Do not merge based solely on tool overlap. ARTEX has been attributed to both Storm-0940 and VAPOR PANDA as separate actors by Microsoft and CrowdStrike respectively [0bb7b569ed42d77c][2d4c06c5e27ca294][637417af94c9052c].
- **Traditional indicators of human operational tempo (hours/days between phases) are obsolete for AI-automated frameworks**. AI frameworks like ARTEX compress complete attack chains into 3-hour windows, fundamentally changing detection strategy. Shift to detecting machine-speed progression patterns rather than individual TTPs [637417af94c9052c].
- **High-volume activity is a feature, not a bug**: ARTEX generates noise that triggers sensors but moves too fast for human response. Detection strategy should embrace the volume—aggregate and correlate the flood of attempts across multiple systems to distinguish from single-target attacks. Multi-target simultaneity is the signature [637417af94c9052c].
- **Censys found 1600+ public ARTEX instances via internet scanning**. Replicate this hunt internally: scan for exposed consoles on perimeter and internal networks, look for web interfaces with ARTEX-specific URL patterns or headers. If attackers run it carelessly, you can find their infrastructure [637417af94c9052c].
- **Self-sustaining credential operations are harder to modify than individual techniques**: the pattern of stolen keys funding further attacks (credentials → LLM API access → more credential hunting) is a behavioral loop that's architecturally embedded in ARTEX. This is more reliable for detection than individual TTPs [637417af94c9052c].

## Sources
- 0bb7b569ed42d77c-hunter: https://www.crowdstrike.com/en-us/blog/vapor-panda-uses-artex-to-scale-global-campaign/
- 6c6aea21f91dfc2c-hunter: https://www.bleepingcomputer.com/news/security/chinese-hackers-use-artex-ai-in-automated-attacks-against-200-orgs/
- 2d4c06c5e27ca294-hunter: https://securelist.com/tr/cyberstrikeai-attacks/121715/
- 637417af94c9052c-hunter: https://therecord.media/artex-ai-tool-fbi-flash-alert