---
agent: hunter
version: 3
updated: '2026-12-15'
last_confirmed: '2026-12-15'
sources: 2
claims: 71
single_source_claims: 57
uncited_claims: 6
confidence: medium
from_proposal: 20261211-234847.json
---

# Microsoft Teams social engineering leading to Quick Assist remote access, MSI-delivered Node.js implant, and WinRM lateral movement

## When it applies
- Cross-tenant Microsoft Teams abuse where external actors impersonate IT helpdesk or support staff to socially engineer users into granting Quick Assist remote access [f62c548ffd04b550].
- Follow-on DLL sideloading via trusted signed executables (Adobe, Dell, Microsoft binaries) placed in ProgramData directories alongside attacker DLLs [f62c548ffd04b550].
- **MSI-delivered Node.js implants**: PowerShell from explorer.exe writes MSI to Downloads/AppData/Temp, MSI installs portable Node.js runtime plus encrypted JavaScript payload with nonstandard extensions (.tmp, .ini, .dat, .bin, .cfg) in LocalAppData [3906a981456d9259].
- Credential-backed WinRM lateral movement from compromised endpoints to domain controllers and identity infrastructure [f62c548ffd04b550][3906a981456d9259].
- Deployment of persistent remote access tools (Level RMM) and data exfiltration via Rclone to external cloud storage [f62c548ffd04b550].

## Triage signals
- Microsoft Defender alerts: 'Microsoft Teams chat initiated by a suspicious external user' or 'IT Support Teams Voice phishing following mail bombing activity' [f62c548ffd04b550].
- External tenant-initiated Teams MessageEvents followed immediately (within 30 minutes) by QuickAssist.exe or other RMM tool (AnyDesk.exe, TeamViewer.exe) execution on the same user account [f62c548ffd04b550].
- Rapid cmd.exe reconnaissance within first 30-120 seconds post-Quick-Assist: whoami, hostname, registry queries for OS build (reg query HKLM\\Software\\Microsoft\\Windows NT\\CurrentVersion), domain membership checks (echo %userdomain%, nltest) [f62c548ffd04b550].
- Archive extraction and staging of binaries/DLLs in C:\\ProgramData\\Adobe\\ARM\\, C:\\ProgramData\\Microsoft\\DeviceSync\\, or other user-writable ProgramData subdirectories [f62c548ffd04b550].
- **MSI-delivered Node.js**: PowerShell spawned from explorer.exe writing .msi files with benign update-themed names (devfix, Hotfix, EdgeUpdate) to Downloads/AppData/Temp, followed by msiexec silent installation [3906a981456d9259].
- **Node.js execution patterns**: node.exe (including renamed copies—check OriginalFileName metadata) executing from LocalAppData with nonstandard-extension arguments (.tmp, .ini, .dat, .bin, .cfg) or standard-input redirection; Node.js spawning PowerShell/cmd children with reconnaissance commands (systeminfo, WMI, ADSI enumeration) [3906a981456d9259].
- Trusted signed executables (AcroServicesUpdater2_x64.exe, ADNotificationManager.exe, DlpUserAgent.exe, werfault.exe) placed in ProgramData paths (outside Program Files) loading attacker-supplied DLLs from the same directory (msi.dll, vcruntime140_1.dll, mpclient.dll, Faultrep.dll) [f62c548ffd04b550].
- Large encoded/encrypted registry values (>10KB) written to user-context hives (HKCU) by non-installer processes, serving as configuration store for Havoc framework or similar implants [f62c548ffd04b550].
- Beaconing to dynamically hosted cloud endpoints or unknown external domains over HTTPS (TCP 443) from AcroServicesUpdater2_x64.exe or other sideloaded binaries (not vendor update infrastructure) [f62c548ffd04b550]; or randomized HTTPS long-polling from Node.js to cloudapp.azure.com subdomains [3906a981456d9259].
- WinRM connections (HTTP protocol to host.domain.local:5985/wsman with UserAgent 'Microsoft WinRM Client') originating from endpoints (not jump boxes or admin workstations) targeting domain controllers or identity infrastructure [f62c548ffd04b550][3906a981456d9259].
- msiexec.exe remote installation activity deploying Level RMM or other persistent remote access tools across multiple hosts [f62c548ffd04b550].
- Rclone.exe execution with file-type exclusion parameters exfiltrating business-relevant documents to external cloud storage [f62c548ffd04b550].
- **Screen capture**: PowerShell child processes spawned by Node.js repeatedly capturing desktop screenshots via CopyFromScreen, resizing at varying scale factors, Base64-encoding, writing to temp files [3906a981456d9259].
- **ADSI-based AD enumeration**: PowerShell from Node.js parent querying objectCategory=computer with operatingSystem=*Server* filters, Test-WSMan or CIM reachability checks against discovered servers [3906a981456d9259].

## Investigation path (ordered)
1. **Microsoft Defender XDR alert triage**: review unified incident queue for 'Microsoft Teams chat initiated by a suspicious external user' or 'IT Support Teams Voice phishing' alerts. Extract VictimAccountObjectId and timestamp from alert details [f62c548ffd04b550].
2. **Temporal correlation between Teams and Quick Assist**: query MessageEvents for external tenant-initiated chats involving VictimAccountObjectId, then join with DeviceProcessEvents for QuickAssist.exe, AnyDesk.exe, or TeamViewer.exe launches within 30-minute window after chat timestamp. Tight time window is critical to reduce false positives [f62c548ffd04b550].
3. **Reconnaissance command analysis**: filter DeviceProcessEvents for cmd.exe children of QuickAssist.exe within first 30-120 seconds post-launch. Look for rapid sequence of whoami, hostname, ipconfig, systeminfo, reg query commands indicating attacker validation phase [f62c548ffd04b550].
4. **MSI delivery and installation**: search for PowerShell spawned from explorer.exe writing .msi files to Downloads/AppData/Temp, followed by msiexec silent installation with /qn or /quiet flags. Record MSI product names containing update/hotfix/edge keywords [3906a981456d9259].
5. **MSI reverse engineering**: extract MSI packages to identify deferred custom actions, script loaders (PowerShell/cmd/WScript), download sources for Node.js runtime, and encrypted payload staging paths in LocalAppData [3906a981456d9259].
6. **Node.js implant identification**: query DeviceProcessEvents for node.exe (including renamed copies via OriginalFileName metadata) executing from LocalAppData with nonstandard extensions (.tmp, .ini, .dat, .bin, .cfg) or standard-input redirection patterns. Check for WScript as parent process [3906a981456d9259].
7. **Node.js behavioral analysis**: correlate Node.js processes with network connections (randomized HTTPS long-polling to cloudapp.azure.com or unknown domains) and child process creation (PowerShell/cmd spawning with reconnaissance commands, screen capture, ADSI queries) [3906a981456d9259].
8. **Screen capture detection**: search for PowerShell processes with Node.js parent containing CopyFromScreen, System.Drawing.Bitmap, ToBase64String, WriteAllText in command lines. Cross-reference with file writes to temp directories [3906a981456d9259].
9. **ADSI-based AD reconnaissance**: hunt for PowerShell from Node.js parent querying objectCategory=computer, operatingSystem=*Server*, Test-WSMan, or Invoke-CimMethod for domain server enumeration and reachability checks [3906a981456d9259].
10. **Archive extraction and staging detection** (DLL sideloading path): search DeviceFileEvents for FileCreated/FileRenamed actions in C:\\ProgramData\\ subdirectories (Adobe\\ARM\\, Microsoft\\DeviceSync\\) by processes associated with Quick Assist session or by user account that granted Quick Assist access. Correlate with creation of trusted signed executables + DLL pairs [f62c548ffd04b550].
11. **DLL sideloading identification**: join DeviceProcessEvents (filter on signed executables like AcroServicesUpdater2_x64.exe, ADNotificationManager.exe running from ProgramData paths) with DeviceImageLoadEvents (filter on attacker DLLs: msi.dll, vcruntime140_1.dll, mpclient.dll loaded from ProgramData). Validate that executable FolderPath does not start with "C:\\Program Files" [f62c548ffd04b550].
12. **Registry-backed configuration analysis**: query registry modification events for large encoded values (>10KB) written to HKCU hives by non-msiexec, non-regedit processes. Check if writing process is the sideloaded executable from Step 11 or Node.js implant. This pattern indicates Havoc framework or similar loader storing C2 config in registry to avoid disk writes [f62c548ffd04b550].
13. **C2 beaconing detection**: analyze DeviceNetworkEvents for outbound HTTPS connections from sideloaded executables or Node.js processes. Filter for destinations not matching known vendor update infrastructure. Record beacon intervals, remote IPs/domains, and certificate details [f62c548ffd04b550][3906a981456d9259].
14. **WinRM lateral movement tracking**: hunt for HTTP connections to port 5985 with URI pattern /wsman and UserAgent 'Microsoft WinRM Client' originating from compromised endpoint (not admin jump boxes). Correlate with IdentityLogonEvents to identify which credentials were used. Check if destination hosts are domain controllers or identity infrastructure (AD, Azure AD Connect, etc.) [f62c548ffd04b550][3906a981456d9259]. Special attention to WinRM from Node.js or PowerShell with '-NoLogo -NoProfile -ExecutionPolicy Bypass' flags [3906a981456d9259].
15. **Persistent RMM deployment**: on lateral movement targets, query DeviceProcessEvents for msiexec.exe with remote installation parameters. Identify MSI package name and source path. Determine if Level RMM or other persistent access tool was deployed. Check for scheduled tasks or services created by the MSI [f62c548ffd04b550].
16. **Data exfiltration scope**: search DeviceProcessEvents for Rclone.exe execution with command-line parameters indicating file sync or transfer operations. Extract destination cloud provider (command-line often includes 'remote:' prefix or config file path), file-type exclusions (--exclude parameters), and source directories scanned. Correlate with DeviceFileEvents to estimate volume of accessed files [f62c548ffd04b550].
17. **Credential theft assessment**: if WinRM lateral movement confirmed, determine credential source. Hunt for LSASS access, registry hive dumps (SAM, SECURITY, SYSTEM), or interactive credential capture via Quick Assist session. Check if credentials were pre-existing (password reuse, cached creds) or harvested during compromise [f62c548ffd04b550].
18. **Scope of compromise**: map all hosts where Level RMM or similar persistent access was deployed. Identify all user accounts whose credentials were used for WinRM lateral movement. Assess data sensitivity of exfiltrated documents. Build timeline from initial Teams contact through final exfiltration to estimate total dwell time [f62c548ffd04b550].
19. **Implant artifact recovery**: collect JavaScript implant samples from LocalAppData for reverse engineering. Check for dormant blockchain-based C2 discovery logic (Ethereum smart contract queries for updated C2 URLs) even if disabled in recovered builds [3906a981456d9259].

## Detection ideas
- **KQL: Teams external contact correlated with Quick Assist (from Microsoft, high confidence)**: correlates Teams MessageEvents with RMM tool launch within 30 minutes on same user account. Tight time window is key to reducing FPs [f62c548ffd04b550].
```kql
let _timeFrame = 30m;
let _teams =
    MessageEvents
    | where Timestamp > ago(14d)
    | extend Recipient = parse_json(RecipientDetails)
    | mv-expand Recipient
    | extend VictimAccountObjectId = tostring(Recipient.RecipientObjectId),
             VictimRecipientDisplayName = tostring(Recipient.RecipientDisplayName)
    | project
        TTime = Timestamp,
        SenderEmailAddress,
        SenderDisplayName,
        VictimRecipientDisplayName,
        VictimAccountObjectId;
let _rmm =
    DeviceProcessEvents
    | where Timestamp > ago(14d)
    | where FileName in~ ("QuickAssist.exe", "AnyDesk.exe", "TeamViewer.exe")
    | extend VictimAccountObjectId = tostring(InitiatingProcessAccountObjectId)
    | project
        DeviceName,
        QTime = Timestamp,
        RmmTool = FileName,
        VictimAccountObjectId;
_teams
| where isnotempty(VictimAccountObjectId)
| join kind=inner _rmm on VictimAccountObjectId
| where isnotempty(DeviceName)
| where QTime between ((TTime) .. (TTime +(_timeFrame)))
| project DeviceName, SenderEmailAddress, SenderDisplayName, VictimRecipientDisplayName, VictimAccountObjectId, TTime, QTime, RmmTool
| order by QTime desc
```
- **KQL: PowerShell writing MSI to user-writable directories (reconstructed)**: detects PowerShell from explorer.exe context writing .msi files. High FP potential from legitimate admin scripts; baseline against known IT deployment patterns and correlate with Teams external contact timeline [3906a981456d9259].
```kql
DeviceFileEvents
| where Timestamp > ago(7d)
| where InitiatingProcessParentFileName =~ "explorer.exe"
| where InitiatingProcessFileName =~ "powershell.exe"
| where FileName endswith ".msi"
| where FolderPath contains @"\Downloads\" or FolderPath contains @"\AppData\" or FolderPath contains @"\Temp\"
```
- **KQL: Node.js from LocalAppData with nonstandard extensions (reconstructed)**: catches WScript launching Node.js with encrypted loaders. Will miss renamed Node.js copies unless OriginalFileName metadata is checked [3906a981456d9259].
```kql
DeviceProcessEvents
| where Timestamp > ago(7d)
| where FileName =~ "node.exe"
| where ProcessCommandLine has @"\AppData\Local\" and ProcessCommandLine !contains ".js"
| where InitiatingProcessFileName =~ "wscript.exe"
| where InitiatingProcessCommandLine has_all (@"\AppData\Local\", "node.exe", ".js")
```
- **KQL: Node.js including renamed copies with nonstandard loaders (reconstructed)**: more robust than above, checks OriginalFileName metadata. Trivial evasion: use .js extension or compile to native binary [3906a981456d9259].
```kql
DeviceProcessEvents
| where Timestamp > ago(7d)
| where FileName =~ "node.exe" or (ProcessVersionInfoOriginalFileName =~ "node.exe" and FileName !~ "node.exe")
| where FolderPath has @"\AppData\Local\" or FolderPath has @"\Temp\"
| where ProcessCommandLine has_any (".tmp", ".ini", ".dat", ".bin", ".cfg") or ProcessCommandLine contains "<" // standard input
| project Timestamp, DeviceName, AccountName, FileName, FolderPath, ProcessCommandLine, InitiatingProcessFileName
```
- **KQL: Screen capture from Node.js (reconstructed)**: very specific command-line pattern reduces FPs but trivial to evade by changing method names or using alternate screenshot libraries [3906a981456d9259].
```kql
DeviceProcessEvents
| where Timestamp > ago(7d)
| where InitiatingProcessParentFileName =~ "node.exe" or InitiatingProcessFileName =~ "node.exe"
| where FileName in~ ("powershell.exe", "cmd.exe")
| where ProcessCommandLine has_all ("CopyFromScreen", "ToBase64String", "System.Drawing.Bitmap", "System.Drawing", "WriteAllText")
| project Timestamp, DeviceName, AccountName, ProcessCommandLine
| order by Timestamp desc
```
- **KQL: Reconnaissance and sandbox evasion from Node.js (reconstructed)**: legitimate Node.js applications may query system info; correlate with Teams external contact and MSI installation timeline [3906a981456d9259].
```kql
DeviceProcessEvents
| where Timestamp > ago(7d)
| where InitiatingProcessFileName =~ "node.exe" or InitiatingProcessParentFileName =~ "node.exe"
| where FileName in~ ("powershell.exe", "cmd.exe")
| where ProcessCommandLine has_any ("SecurityCenter2", "Win32_DisplayConfiguration", "Win32_VideoController", "systeminfo", "MachineGuid")
| project Timestamp, DeviceName, AccountName, ProcessCommandLine
```
- **KQL: WinRM lateral movement from endpoints (reconstructed)**: identifies PowerShell with common evasion flags initiating WinRM connections. Filter out known management hosts. Any WinRM from user-context process or Node.js parent is highly suspicious [f62c548ffd04b550][3906a981456d9259].
```kql
DeviceNetworkEvents
| where Timestamp > ago(7d)
| where InitiatingProcessFileName =~ "powershell.exe"
| where InitiatingProcessCommandLine endswith "-NoLogo -NoProfile -ExecutionPolicy Bypass"
| where RemoteUrl endswith ":5985/wsman"
```
- **KQL: DLL sideloading from ProgramData (reconstructed)**: detects known signed binaries running from ProgramData loading attacker DLLs. Trivially evaded by renaming DLL or using different signed binary, so pair with ASR rule blocking ProgramData execution [f62c548ffd04b550].
```kql
DeviceProcessEvents
| where Timestamp > ago(14d)
| where FileName in~ ("AcroServicesUpdater2_x64.exe", "ADNotificationManager.exe", "DlpUserAgent.exe", "werfault.exe")
| where FolderPath has_any ("C:\\\\ProgramData\\\\", "D:\\\\ProgramData\\\\")
| where ProcessCommandLine !has "C:\\\\Program Files"
| join kind=inner (
    DeviceImageLoadEvents
    | where Timestamp > ago(14d)
    | where FileName in~ ("msi.dll", "vcruntime140_1.dll", "mpclient.dll", "Faultrep.dll")
    | where FolderPath has_any ("C:\\\\ProgramData\\\\", "D:\\\\ProgramData\\\\")
) on DeviceId, InitiatingProcessId
| project Timestamp, DeviceName, FileName, FolderPath, ProcessCommandLine, InitiatingProcessFileName
```
- **KQL: Large registry value writes by non-installer (reconstructed)**: detects registry values >10KB written to user hives by non-msiexec/non-regedit. Catches Havoc-style config storage and Node.js implant config. FP from legitimate software storing large blobs; tune by excluding known applications [f62c548ffd04b550][3906a981456d9259].
```kql
DeviceRegistryEvents
| where Timestamp > ago(14d)
| where ActionType == "RegistryValueSet"
| where RegistryKey startswith "HKEY_CURRENT_USER"
| where RegistryValueData has_any ("base64", "encrypted") or strlen(RegistryValueData) > 10240
| where InitiatingProcessFileName !in~ ("msiexec.exe", "regedit.exe", "reg.exe")
| project Timestamp, DeviceName, InitiatingProcessFileName, RegistryKey, RegistryValueName, RegistryValueDataSize=strlen(RegistryValueData)
| where RegistryValueDataSize > 10240
```
- **Heuristic: Rclone exfiltration detection (reconstructed)**: hunt for Rclone.exe execution with file-type exclusions or remote destination parameters. Requires process command-line logging. Baseline legitimate Rclone use (backup tools) before alerting [f62c548ffd04b550].
- **Heuristic: Rapid reconnaissance post-Quick-Assist (reconstructed)**: detect >5 reconnaissance commands (whoami, hostname, ipconfig, systeminfo, net, nltest, reg query) executed within 2 minutes by processes with Quick Assist as ancestor. High signal during Quick Assist session; low FP if Quick Assist is not legitimately used by IT [f62c548ffd04b550].
- **Sigma: Node.js with nonstandard extension (reconstructed)**: does not catch renamed Node.js binaries or standard-input execution. Add OriginalFileName field check if available [3906a981456d9259].
```sigma
title: Suspicious Node.js execution from user-writable directory with nonstandard extension
status: experimental
logsource:
  category: process_creation
  product: windows
detection:
  selection_node:
    Image|endswith: '\\node.exe'
    Image|contains: '\\AppData\\Local\\'
  selection_cmdline:
    CommandLine|contains:
      - '.tmp'
      - '.ini'
      - '.dat'
      - '.bin'
      - '.cfg'
  filter_js:
    CommandLine|contains: '.js'
  condition: selection_node and selection_cmdline and not filter_js
falsepositives:
  - Legitimate Node.js applications using custom configuration file extensions
level: high
```

## Pitfalls
- The highest-fidelity signal is temporal correlation: external Teams MessageEvent followed by QuickAssist.exe within 30 minutes on the same account—query MessageEvents joined to DeviceProcessEvents by AccountObjectId with tight time window. Without correlation, Teams alerts alone are noisy (many legitimate external contacts) and Quick Assist alone is noisy (legitimate IT support) [f62c548ffd04b550].
- DLL sideloading from ProgramData is trivially evaded by path or filename changes; always combine process-based detection with ASR rules blocking execution from user-writable directories and WDAC policies restricting DLL load locations. Process-based detection alone has short shelf life [f62c548ffd04b550].
- WinRM lateral movement from non-admin user context to domain controllers is high-confidence malicious—hunt for HTTP connections to port 5985 with UserAgent 'Microsoft WinRM Client' originating from endpoints, not jump boxes. Legitimate remote admin from user workstations to DCs is extremely rare; FP risk is low if you filter out known admin workstation IPs [f62c548ffd04b550][3906a981456d9259].
- Registry-backed loader configuration (large encoded values written by non-installer processes to user hives) is a persistence and config-storage pattern; alert on HKCU writes >10KB by non-msiexec/non-regedit processes. FP from legitimate software storing large registry blobs (browser sync data, Office settings); tune by excluding known applications via process name or registry key path [f62c548ffd04b550].
- Baseline legitimate RMM and file-sync tools (AnyDesk, TeamViewer, Rclone) in your environment before alerting—whitelist known deployment mechanisms and scheduled tasks, then flag ad-hoc launches or downloads from web browsers. Without baseline, detection is too noisy during legitimate IT operations [f62c548ffd04b550].
- Correlation by matching VictimAccountObjectId between Teams MessageEvents and QuickAssist.exe launches in unified incident queue—the prediction miss notes 'plan uses general correlation but not the specific XDR unified incident queue and ObjectId matching methodology'. Use the provided Microsoft KQL as-is; it leverages Defender XDR's unified schema [f62c548ffd04b550].
- Analysis of rapid cmd.exe reconnaissance within first 30-120 seconds post-Quick-Assist using DeviceProcessEvents for specific commands (whoami, hostname, registry queries for OS build, domain membership)—this is a distinct detection from the Quick Assist launch itself. Build a sequence detection: Quick Assist launch → cmd.exe children with reconnaissance commands within 2 minutes [f62c548ffd04b550].
- Tracking archive extraction and staging of binaries/DLLs in specific paths like C:\\ProgramData\\Adobe\\ARM\\ and C:\\ProgramData\\Microsoft\\DeviceSync\\ via DeviceFileEvents with FileCreated/FileRenamed actions—monitor these specific ProgramData subdirectories for executable/DLL pairs, not just generic ProgramData. The prediction miss notes 'specific paths' matter [f62c548ffd04b550].
- Identifying DLL sideloading by detecting trusted signed executables (AcroServicesUpdater2_x64.exe, ADNotificationManager.exe, DlpUserAgent.exe) placed alongside attacker DLLs (msi.dll, vcruntime140_1.dll, mpclient.dll, Faultrep.dll)—the key is detecting the executable outside Program Files AND loading the DLL from the same directory. Join DeviceProcessEvents with DeviceImageLoadEvents on DeviceId and InitiatingProcessId to correlate process start with DLL load [f62c548ffd04b550].
- **MSI-delivered Node.js**: PowerShell from explorer.exe writing .msi is a specific parent-child relationship. Generic 'PowerShell writes MSI' has high FP from legitimate admin scripts. Correlate with Teams external contact timeline and check MSI product names for update/hotfix themes [3906a981456d9259].
- **Node.js detection**: Hunt for node.exe (including renamed copies—check OriginalFileName metadata) executing from LocalAppData with nonstandard extensions (.tmp, .ini, .dat, .bin, .cfg) or standard-input redirection. Baseline legitimate Node.js applications in your environment before alerting [3906a981456d9259].
- **Screen capture via PowerShell from Node.js**: The specific command-line pattern (CopyFromScreen, ToBase64String, System.Drawing.Bitmap) is a strong signal but trivial to evade. Build a broader hunt for System.Drawing.Bitmap or alternative screenshot methods (Add-Type with user32.dll, external screenshot utilities) spawned from Node.js or other unexpected parents [3906a981456d9259].
- **ADSI-based AD enumeration** (objectCategory=computer, operatingSystem=*Server*) combined with Test-WSMan or CIM reachability checks indicates pre-lateral-movement reconnaissance. This is low-noise and high-value to detect; correlate with subsequent WinRM connections to identified servers [3906a981456d9259].
- **Silent MSI installation** (msiexec /qn) from user context is unusual outside managed deployment. Hunt for msiexec with /qn or /quiet flags launched by users, especially when the MSI source is Downloads, Temp, or cloud storage paths. Correlate with MSI product names containing update/hotfix keywords [3906a981456d9259].
- **Dormant blockchain C2 logic**: Even if disabled in recovered samples, presence of Ethereum smart contract query code indicates development capability. When reverse-engineering JavaScript implants, document dormant or commented-out features for future detection [3906a981456d9259].

## Sources
- f62c548ffd04b550-hunter: https://www.microsoft.com/en-us/security/blog/2026/04/18/crosstenant-helpdesk-impersonation-data-exfiltration-human-operated-intrusion-playbook/
- 3906a981456d9259-hunter: https://www.microsoft.com/en-us/security/blog/2026/09/02/impersonating-it-support-threat-actors-turn-remote-session-into-enterprise-wide-access/
