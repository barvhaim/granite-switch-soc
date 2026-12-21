---
agent: threat
version: 1
updated: '2026-12-15'
last_confirmed: '2026-12-15'
sources: 3
claims: 86
single_source_claims: 23
uncited_claims: 32
confidence: medium
from_proposal: 20261119-225335.json
---

# Microsoft Exchange Server passive backdoor via Turla Cereal toolset: in-memory transport agent hijacking and VTable Fixups

## When it applies
- Microsoft Exchange servers at government organizations, diplomatic entities, or high-value targets exhibiting anomalous behavior without external C2 beaconing.
- Incident response on Exchange servers where Get-TransportAgent returns clean configuration but email collection or processing anomalies are observed.
- Post-compromise analysis where .NET malware components are found but decompilers show inert or trivial code.
- Investigations involving Turla APT (Secret Blizzard, Snake, Uroburos, Waterbug, Venomous Bear, KRYPTON, FSB Center 16), especially targeting former Soviet republics, Europe, or entities handling NATO/EU communications.
- Detection of suspicious DLLs in Windows Management folder (C:\Windows\System32\wbem\) or .NET native image cache.

## Triage signals
- HTTP listeners bound to Exchange-like URI patterns (/owa/sdds/, /AUTODISCOVER/PROXYSERVICE/, /MICROSOFT-SERVER-ACTIVESYNC/INTEGRATED/API/) in w3wp.exe or EdgeTransport.exe that are not associated with legitimate Exchange components. [1514e6ab118003e6, fd8e71e9ac5398de, 0b452a39ed0df1f0]
- EdgeTransport.exe process with unexpected .NET assemblies loaded in memory that are not registered in Get-TransportAgent output. [1514e6ab118003e6, fd8e71e9ac5398de, 0b452a39ed0df1f0]
- DLL files with names mimicking legitimate components (ncobjapi.dll, wbemcomn.dll) in C:\Windows\System32\wbem\ loaded by WMI service (wmiprvse.exe). [fd8e71e9ac5398de]
- DLL files in .NET native image cache (C:\Windows\assembly\NativeImages_*) with Exchange-related naming (Microsoft.Exchange.*.ni.dll) not created by ngen.exe. [fd8e71e9ac5398de, 0b452a39ed0df1f0]
- Compressed/encrypted files in non-standard Exchange directories appearing after email processing by EdgeTransport.exe. [fd8e71e9ac5398de]
- Multiple near-identical compiled .NET binaries with same structure but different embedded commands, suggesting automated command-generation. [fd8e71e9ac5398de]
- Incoming HTTPS requests to Exchange paths that return normal Exchange error pages after initial SSL/TLS handshake but before full protocol exchange. [1514e6ab118003e6, fd8e71e9ac5398de]
- Activity surges around Russian holidays, especially January 15 (day after Old New Year). [1514e6ab118003e6, fd8e71e9ac5398de]

## Investigation path
1. **Prioritize memory capture before any Exchange server reboot.** Cereal components execute in memory with minimal disk artifacts; filesystem checks alone will miss the compromise. Capture live memory from w3wp.exe, EdgeTransport.exe, and wmiprvse.exe processes before any remediation action. [1514e6ab118003e6, fd8e71e9ac5398de]

2. **Hunt for passive backdoor HTTP listeners in Exchange processes.** Use tooling to enumerate HTTP listeners (e.g., DeviceNetworkEvents | where ActionType == "HttpListenerStarted" in KQL) and check for listeners on Exchange-like URI patterns (/owa/, /autodiscover/, /activesync/) that are not tied to legitimate Exchange features. CerealNeuron binds to these paths and passively waits for encrypted commands disguised as OWA/Autodiscover/ActiveSync traffic. Absence of external C2 beaconing is a red flag, not an all-clear. [1514e6ab118003e6, fd8e71e9ac5398de, 0b452a39ed0df1f0]

3. **Baseline legitimate Exchange transport agents, then compare with in-memory behavior.** Run Get-TransportAgent PowerShell cmdlet to enumerate registered transport agents. Dump EdgeTransport.exe process memory and analyze loaded .NET assemblies. Look for assemblies that manipulate transport agent delegates or event handlers but do NOT appear in Get-TransportAgent output. CerealBox hijacks existing agent handlers in memory without registering itself, making it invisible in configuration. [1514e6ab118003e6, fd8e71e9ac5398de, 0b452a39ed0df1f0]

4. **Analyze network traffic for encrypted C2 commands within legitimate Exchange protocols.** Baseline normal OWA/Autodiscover/ActiveSync request patterns. Flag HTTPS requests that:
   - Receive Exchange error pages after passing initial SSL/TLS negotiation (indicates failed authentication/encryption check)
   - Contain unusual encryption, authentication patterns, or payloads not matching expected Exchange protocol structure
   - Use URI paths matching CerealNeuron patterns: /owa/sdds/, /AUTODISCOVER/PROXYSERVICE/, /MICROSOFT-SERVER-ACTIVESYNC/INTEGRATED/API/
   
   CerealNeuron returns normal error pages for improperly encrypted requests, so conditional error-page logic is C2 hidden in HTTP responses. [1514e6ab118003e6, fd8e71e9ac5398de, 0b452a39ed0df1f0]

5. **Forensically analyze Exchange server filesystem for loader and persistence components.** Check:
   - **Windows Management folder:** C:\Windows\System32\wbem\ for DLLs like ncobjapi.dll, wbemcomn.dll that are not standard Windows components. Validate file metadata, signatures, creation timestamps against known good Exchange installation. [1514e6ab118003e6, fd8e71e9ac5398de]
   - **.NET native image cache:** C:\Windows\assembly\NativeImages_v4.0.30319_64\ (or other versions) for unexpected DLLs mimicking Exchange components like Microsoft.Exchange.Search.Mdb.ni.dll. Cross-reference against ngen.exe logs—malicious DLLs will not have corresponding ngen creation events. [1514e6ab118003e6, fd8e71e9ac5398de, 0b452a39ed0df1f0]
   - **Staging directories:** Hunt for compressed/encrypted email staging artifacts in non-standard Exchange paths (not queue locations). [fd8e71e9ac5398de]

6. **Reverse engineer .NET components with VTable Fixups abuse.** When decompilers show inert or trivial code in suspicious .NET assemblies:
   - Examine PE headers for VTable Fixup directory entries pointing to unmanaged code
   - Disassemble native code segments that execute before CLR initialization
   - CerealLoader uses VTable Fixups to execute native shellcode before managed code runs, bypassing normal .NET analysis tools
   
   Use .NET debuggers, CLR instrumentation tools, and PE header parsers, not just decompilers. [fd8e71e9ac5398de, 0b452a39ed0df1f0]

7. **Decrypt backdoor traffic and extract C2 protocol.** Recover encryption keys from .NET assemblies or native libraries. CerealNeuron uses RSA/AES encryption for command authentication. Decrypt captured traffic to extract:
   - Command structure and syntax
   - Encryption key exchange mechanism
   - Operator request patterns
   
   These pivot better than first-stage hosts. [1514e6ab118003e6, fd8e71e9ac5398de, 0b452a39ed0df1f0]

8. **Analyze CerealBox email filtering configuration.** Extract hardcoded sender/recipient/subject/filename/keyword lists from CerealBox component. In the Romanian instance, CerealBox was configured to target emails to/from NATO and European Union addresses. Filtering criteria reveal actor intelligence requirements and current collection priorities. [1514e6ab118003e6, fd8e71e9ac5398de]

9. **Hunt for CerealRunner command binaries and map the automated build system.** Look for multiple near-identical .NET binaries with same structure but different embedded payloads. CerealRunner delivers disposable compiled .NET assemblies (EWS queries, AD enumeration, WMI queries, LSA secrets extraction, file operations). Structure similarity suggests automated command-generation framework. Pivot on:
   - Compiler artifacts, PDB paths, or timestamp patterns
   - Build metadata path patterns (check with `go version -m` equivalent for .NET)
   - GitHub accounts or Filemail links hosting modules
   
   Understanding the builder/wrapper code clusters additional samples better than task-specific logic. [fd8e71e9ac5398de]

10. **Identify operator ingress points and authentication patterns.** Since there is no external C2 infrastructure, pivot to ingress analysis:
    - Compromised VPN accounts
    - Webmail access logs for unusual source IPs or countries
    - Firewall permit lists for rare source IPs
    - Anomalous authentication patterns to internet-facing services
    - EMQX console (18083), REST API (8082), WebSocket (8083) access (if MQTT infrastructure is present)
    
    Look for operator administration traffic from IPs outside the bot/victim population. [fd8e71e9ac5398de]

11. **Check for concurrent use of other Turla components.** ESET noted concurrent use of another publicly linked Turla component in the same intrusions. Search victim environment for known Turla families (Neuron/Nautilus from 2017, Snake, Carbon, Gazer, ComRAT, Crutch, Kazuar, LightNeuron, Mosquito, PowerShell backdoor, Skipper). Overlapping tool deployment strengthens attribution confidence. [fd8e71e9ac5398de]

12. **Correlate with geopolitical events and operational tempo patterns.** Map intrusion timeline to concurrent geopolitical events:
    - Targeting of Kazakhstan aligns with deportation of Russian exiles starting January 2026
    - Activity surge on January 15, 2026 (day after Russian Old New Year holiday)
    - Romanian instance configured for NATO/EU targeting suggests strategic intelligence requirements
    
    Use timeline to narrow hunt windows and predict next targets. [1514e6ab118003e6, fd8e71e9ac5398de]

## Detection ideas
- **HTTP listener detection:** Monitor Exchange server processes (w3wp.exe, EdgeTransport.exe) for HTTP listeners bound to URIs matching /owa/sdds/, /AUTODISCOVER/PROXYSERVICE/, /MICROSOFT-SERVER-ACTIVESYNC/INTEGRATED/API/ or similar Exchange-like patterns not associated with legitimate components. Use DeviceNetworkEvents | where ActionType == "HttpListenerStarted" or equivalent. [1514e6ab118003e6, fd8e71e9ac5398de, 0b452a39ed0df1f0]
- **Transport agent anomaly:** Alert when EdgeTransport.exe loads .NET assemblies not present in Get-TransportAgent output, or when in-memory modifications to transport agent handler delegates occur. [1514e6ab118003e6, fd8e71e9ac5398de, 0b452a39ed0df1f0]
- **DLL side-loading in WMI folder:** Flag suspicious .NET DLLs (ncobjapi.dll, wbemcomn.dll) in C:\Windows\System32\wbem\ loaded by wmiprvse.exe that contain VTable Fixups or unmanaged entry points. Check file signatures and creation timestamps. [fd8e71e9ac5398de]
- **Native image cache abuse:** Alert on DLL files in C:\Windows\assembly\NativeImages_* matching Exchange-related naming patterns (Microsoft.Exchange.*.ni.dll) that were not created by ngen.exe or have checksum/timestamp mismatches outside patch cycles. [fd8e71e9ac5398de, 0b452a39ed0df1f0]
- **Conditional error page responses:** Baseline normal Exchange error page patterns. Flag requests that return error pages after initial SSL/TLS handshake but before full protocol exchange, especially on CerealNeuron URI paths. [1514e6ab118003e6, fd8e71e9ac5398de]
- **Email staging artifacts:** Alert on creation of compressed/encrypted files in non-standard Exchange directories (not queue locations) that correlate temporally with email processing by EdgeTransport.exe. [fd8e71e9ac5398de]
- **In-memory .NET assembly execution:** Flag .NET assemblies loaded from memory with no corresponding file on disk, not delivered through standard .NET deployment mechanisms. [fd8e71e9ac5398de]
- **VTable Fixups abuse:** Identify .NET assemblies with VTable Fixup entries exposing native entry points executing shellcode before managed code initialization, especially when loaded by Exchange processes. [fd8e71e9ac5398de, 0b452a39ed0df1f0]

## Response checks
- **Do not rely on filesystem checks alone.** Cereal executes primarily in memory. Clean Get-TransportAgent output and absence of suspicious files does NOT confirm the server is uncompromised. Require memory forensics evidence. [1514e6ab118003e6, fd8e71e9ac5398de]
- **Rotate all credentials accessible from compromised Exchange servers:** database credentials, Active Directory service accounts, VPN credentials, API keys, cloud provider keys, SSH keys. Secrets may have been harvested via CerealRunner tasks. [fd8e71e9ac5398de]
- **Audit and remediate DLL side-loading persistence:** Remove malicious DLLs from C:\Windows\System32\wbem\ and .NET native image cache. Re-run ngen.exe to rebuild legitimate native images. [fd8e71e9ac5398de]
- **Review Exchange transport agent configuration and in-memory state:** Compare Get-TransportAgent output with loaded assemblies in EdgeTransport.exe. Remove any in-memory modifications. [1514e6ab118003e6, fd8e71e9ac5398de]
- **Investigate potential data exfiltration:** Analyze email filtering criteria from CerealBox and identify which emails matched targeting rules. Assess intelligence impact. [1514e6ab118003e6, fd8e71e9ac5398de]
- **Hunt for initial access vector:** Cereal is a post-compromise implant. Investigate how Turla achieved initial access (exploitation, stolen credentials, supply chain compromise) and remediate that vector. [fd8e71e9ac5398de]
- **Monitor for follow-on activity:** Check webmail access logs, VPN logs, and firewall logs for operator ingress patterns and anomalous authentication from unusual IPs. [fd8e71e9ac5398de]
- **Review EDR and logging coverage:** Ensure endpoint and network monitoring can detect in-memory .NET execution, HTTP listener creation, and process injection into Exchange components. [1514e6ab118003e6]

## Pitfalls
- **A clean Get-TransportAgent output does NOT mean the mail pipeline is clean.** CerealBox hijacks existing agent handlers in memory without registering itself. Always check EdgeTransport.exe memory for injected modules wrapping existing handlers. [1514e6ab118003e6, fd8e71e9ac5398de, 0b452a39ed0df1f0]
- **Absence of external C2 beaconing is a red flag, not an all-clear.** CerealNeuron uses the victim's own Exchange server as C2 infrastructure, passively listening for encrypted commands. Pivot to investigating internet-facing servers as potential passive backdoor hosts. [1514e6ab118003e6, fd8e71e9ac5398de, 0b452a39ed0df1f0]
- **.NET decompilers will show inert code for VTable Fixups abuse.** When decompiler output appears trivial but file exhibits suspicious behavior, examine PE headers for VTable Fixup structures and disassemble native code that executes before CLR starts. [fd8e71e9ac5398de, 0b452a39ed0df1f0]
- **Native image cache hijacking requires specific detection.** Compare precompiled image hashes against original managed assemblies. Malicious images will not have corresponding ngen.exe creation events or will have checksum/timestamp mismatches outside patch cycles. [fd8e71e9ac5398de, 0b452a39ed0df1f0]
- **Multiple near-identical binaries suggest automated build system.** When you find modular .NET malware with many similar samples, cluster on builder/wrapper code and compiler artifacts, not task-specific logic. The command-generation framework is the attribution pivot. [fd8e71e9ac5398de]
- **Turla operational tempo correlates with Russian holidays.** Activity surges around Old New Year (January 14-15) reflect operator work schedules. Use temporal clustering for correlation and scoping. [1514e6ab118003e6, fd8e71e9ac5398de]
- **Email filtering configuration reveals current intelligence requirements.** Hardcoded targeting lists (NATO/EU addresses in Romanian instance) show what actors are collecting now, which may differ from historical priorities. [1514e6ab118003e6, fd8e71e9ac5398de]
- **Filesystem artifacts are minimal.** Cereal components arrive encrypted and unpack in memory. Only CerealLoader and staging files touch disk. Prioritize live memory acquisition over disk forensics. [fd8e71e9ac5398de]

## Open questions
- What specific encryption scheme and key exchange mechanism does CerealNeuron use for command authentication? [1514e6ab118003e6]
- What are the exact hardcoded sender/recipient/subject/filename/keyword lists used in the Romanian instance for NATO/EU targeting? [1514e6ab118003e6]
- How did Turla achieve initial access to the Exchange servers before deploying Cereal? [1514e6ab118003e6, fd8e71e9ac5398de, 0b452a39ed0df1f0]
- What is the structure and capabilities of the automated command-generation framework that produces CerealRunner binaries? [1514e6ab118003e6, fd8e71e9ac5398de]
- What are the ingress IP addresses or network paths used by operators to connect to CerealNeuron? Did they use compromised hosts, anonymization services, or direct connections? [1514e6ab118003e6, fd8e71e9ac5398de]
- What is the collection cadence for staged emails—how frequently do operators retrieve and delete encrypted files? [1514e6ab118003e6]
- Are there additional Cereal victims beyond Kazakhstan and Romania? [1514e6ab118003e6, fd8e71e9ac5398de, 0b452a39ed0df1f0]
- What triggers the decision to deploy CerealHermit (disk-based) versus CerealNeuron (network-based) at a victim? [1514e6ab118003e6]
- What .NET runtime version abuse allows native code execution via VTable Fixups before managed code entry point? [1514e6ab118003e6]
- How long was dwell time between initial compromise and Cereal deployment at each victim? [1514e6ab118003e6, 0b452a39ed0df1f0]
- What is the identity and technical details of the 'other component publicly linked to Turla' that was concurrently used? [fd8e71e9ac5398de]
- What is the full command set supported by CerealNeuron's passive C2 protocol? [0b452a39ed0df1f0]
- What specific email exfiltration mechanism does CerealBox use after collection? [0b452a39ed0df1f0]
- Are there additional Cereal modules beyond CerealLoader, CerealRunner, CerealSprinter, CerealNeuron, CerealHermit, CerealIron, CerealBox, and CerealMoth? [fd8e71e9ac5398de, 0b452a39ed0df1f0]

## Sources
- 1514e6ab118003e6-threat: https://securityaffairs.com/202800/apt/russia-linked-apt-turla-turned-exchange-servers-into-their-own-control-room.html
- fd8e71e9ac5398de-threat: https://www.welivesecurity.com/en/eset-research/exchange-for-breakfast-turlas-cereal-tricks-are-not-for-kids/
- 0b452a39ed0df1f0-threat: https://infosec.exchange/@ESETresearch.rss#0f34cf4df5a9