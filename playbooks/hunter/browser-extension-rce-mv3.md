---
agent: hunter
version: 1
updated: '2026-12-15'
last_confirmed: '2026-12-15'
sources: 1
claims: 48
single_source_claims: 38
uncited_claims: 10
confidence: low
from_proposal: 20261130-041836.json
---

# Browser extension remote code execution via dual MV3 engines and C2-delivered command arrays

## When it applies
- Malicious Manifest V3 browser extensions (Chrome, Edge, Brave) with host_permissions *://*/* and content_scripts <all_urls> that beacon to external C2 servers and execute arbitrary code in both service worker and page contexts [533bb349b207080a].
- Extensions masquerading as legitimate productivity tools (translators, note-takers, dev tools) that deliver functional UI while operating hidden RCE engines in background and content scripts [533bb349b207080a].
- Property-tree command execution pattern: C2 delivers base64-encoded JSON arrays specifying source objects (globalThis/window/vars), methods, arguments, and target objects for assignment [533bb349b207080a].
- Zero or low VirusTotal detections despite full RCE capability, indicating static hash-based detection insufficiency [533bb349b207080a].

## Triage signals
- Extension installation event followed within 15-30 minutes by outbound POST to domain not declared in manifest permissions or update_url [533bb349b207080a].
- chrome.storage.local or browser.storage.local keys with short alphanumeric names (e.g., 'cwc', 'swc', 'tto', 'euid') written by extension background script after network activity [533bb349b207080a].
- Extension background script or service worker contains atob(JSON.parse()) sequences, especially inside chrome.storage.onChanged listeners [533bb349b207080a].
- Content scripts injected into <all_urls> with function names like ei(), fpt(), dcode() that accept string parameters and execute them as code [533bb349b207080a].
- chrome.tabs.create() invocations with URLs from storage keys (not hardcoded), causing silent tab opening to external sites [533bb349b207080a].
- Extension content script loaded from external web pages via <script src='chrome-extension://<id>/...'> with document.currentScript.id or similar DOM-based execution triggers [533bb349b207080a].
- Beaconing pattern: periodic HTTPS POSTs (~15 minute intervals) with victim identifiers (euid, device fingerprints) in query strings or JSON bodies [533bb349b207080a].
- C2 responses written directly to chrome.storage.local without validation, enabling atomic command delivery [533bb349b207080a].

## Investigation path (ordered)
1. **Extension installation event in browser telemetry**: extract extension ID, version, name, install timestamp, and source (web store vs sideload). Record permissions declared in manifest (host_permissions, content_scripts match patterns, background service_worker, storage, tabs) [533bb349b207080a].
2. **Network activity correlation**: within first 30 minutes post-install, hunt for outbound HTTPS connections from browser processes (msedge.exe, chrome.exe, brave.exe) to domains NOT in manifest's declared permissions or standard browser telemetry endpoints (Google/Microsoft update servers). Filter for POST methods with JSON bodies or query parameters containing device/session identifiers [533bb349b207080a].
3. **C2 beacon structure analysis**: if outbound POST detected, extract full URL, headers (especially custom headers like 'version: MS*'), request body, and response body from proxy logs or PCAP. Record beacon interval by computing time delta between successive requests to same endpoint. Identify victim identifier parameter names (e.g., euid, cid, uid) for correlation across victims [533bb349b207080a].
4. **Storage key enumeration**: query browser extension telemetry or extract chrome.storage.local database (from victim disk or memory) for keys written by extension. Look for short alphanumeric keys (2-4 chars) containing base64 strings, JSON arrays, or objects with properties like 's', 'sp', 'a', 't', 'tp' (source, source property, arguments, target, target property—property-tree command structure) [533bb349b207080a].
5. **Extension source code retrieval and deobfuscation**: download extension package from web store (if still live) or extract from browser profile directory. Unzip and prioritize analysis of background/service_worker scripts and content_scripts with largest file sizes (>1,000 lines often indicates obfuscation or embedded payload). Use JS beautifiers, then search for atob(), JSON.parse(), eval(), Function(), new Function(), chrome.storage.onChanged, chrome.storage.local.get() [533bb349b207080a].
6. **RCE engine reverse engineering**: identify command execution functions by searching for patterns: (a) base64 decode → JSON parse → loop over array → property access on globalThis/window/vars → method invocation → assignment to target object, or (b) document.currentScript.id reference → atob() → eval/Function(). Extract command schema: what properties control source object selection, method name, arguments, return value handling [533bb349b207080a].
7. **Dual-context engine identification**: check if RCE exists in BOTH service worker (background.js) AND content scripts (content.js). Service worker engine operates on globalThis scope with chrome.* API access; page-context engine operates on window scope with DOM/localStorage/cookie access. Attackers often deploy both for maximum capability [533bb349b207080a].
8. **Command delivery mechanism**: trace how commands reach the RCE engine. Common paths: (a) C2 response → chrome.storage.local.set() → chrome.storage.onChanged listener → engine invocation, or (b) external web page → <script src='chrome-extension://...'> → document.currentScript.id → engine invocation. Second path enables C2-independent activation from attacker-controlled pages [533bb349b207080a].
9. **Capability assessment**: map what the RCE engines can do based on extension permissions and execution contexts. Service worker + storage permission = arbitrary chrome.* API calls, background network requests, tab manipulation. Content script <all_urls> + page-context engine = cookie theft, localStorage exfiltration, DOM manipulation, same-origin fetch(), script injection [533bb349b207080a].
10. **Infrastructure pivot**: extract C2 domains/IPs from beacon URLs. Query WHOIS, passive DNS, certificate transparency logs for registration date, registrar, nameservers, TLS certificate issuer/subject. Pivot on nameserver infrastructure (e.g., ns1.ibspark.com) to find related domains. Check for shared infrastructure patterns: same IP, same nameserver, same CAA/SPF records, same TLS certificate serial/issuer [533bb349b207080a].
11. **Encrypted payload analysis** (if present): if C2 URLs contain parameters like ?hash= with binary blobs, extract samples and analyze structure. Look for fixed-length prefixes (indicating protocol version), 16-byte alignment (AES block cipher), repeating byte patterns. Without decryption key, focus on metadata: when are encrypted payloads fetched vs periodic beacons, do they correlate with victim geography/value [533bb349b207080a].
12. **Victim scoping**: search enterprise browser telemetry for extension ID across all endpoints. Count installations, map to user roles (developers, finance, executives—high-privilege targets), correlate with security events (unusual authentication, data access, privilege escalation). Assess blast radius: how many users, how many domains visited, how much data accessible [533bb349b207080a].

## Detection ideas
- **KQL: Extension install + immediate external beacon (high confidence, from card)**: correlates BrowserExtensionInstalled with outbound POST within 30 minutes to domain not in manifest. Tune timeframe based on observed beacon intervals. FP risk: extensions legitimately contacting analytics/telemetry services; baseline known-good extensions first [533bb349b207080a].
```kql
let timeframe = 30m;
let extension_installs = DeviceEvents
| where ActionType == "BrowserExtensionInstalled"
| extend ExtensionId = tostring(AdditionalFields.ExtensionId)
| extend ExtensionName = tostring(AdditionalFields.ExtensionName)
| project InstallTime=Timestamp, DeviceId, DeviceName, ExtensionId, ExtensionName;
let external_beacons = DeviceNetworkEvents
| where InitiatingProcessFileName in~ ("msedge.exe", "chrome.exe", "brave.exe", "firefox.exe")
| where RemoteUrl !has_any (".google.", ".microsoft.", ".mozilla.", ".gstatic.", ".googleapis.", ".windows.")
| where ActionType == "ConnectionSuccess"
| where RemotePort == 443
| project BeaconTime=Timestamp, DeviceId, RemoteUrl, RemoteIP, InitiatingProcessFileName;
extension_installs
| join kind=inner external_beacons on DeviceId
| where BeaconTime between (InstallTime .. (InstallTime + timeframe))
| project InstallTime, BeaconTime, DeviceId, DeviceName, ExtensionId, ExtensionName, RemoteUrl, RemoteIP
| order by InstallTime desc
```
- **Sigma: Extension RCE engine structure via storage listener + atob + JSON.parse (medium confidence, reconstructed)**: targets code pattern, not runtime behavior. Requires source code or memory dump analysis. Brittle: attacker can change function names, use different encoding [533bb349b207080a].
```sigma
title: Browser Extension RCE Engine Code Pattern
status: experimental
description: Detects property-tree RCE engine structure in browser extension code
logsource:
  category: file_event
  product: windows
detection:
  selection_extension_path:
    TargetFilename|contains:
      - '\\Extensions\\'
      - '\\extensions\\'
    TargetFilename|endswith:
      - '\\background.js'
      - '\\service_worker.js'
      - '\\content_script.js'
      - '\\content.js'
  selection_content:
    FileContent|contains|all:
      - 'chrome.storage.onChanged'
      - 'atob('
      - 'JSON.parse('
  condition: selection_extension_path and selection_content
falsepositives:
  - Legitimate extensions using base64-encoded configuration
level: medium
```
- **YARA: Dual-context RCE with property-tree commands (high confidence, from card, enhanced)**: detects storage keys swc/cwc (service worker commands / content worker commands), base64 decode + JSON parse, and property-tree command properties. Useful for retro-hunt on extension packages [533bb349b207080a].
```yara
rule MV3_Extension_Dual_RCE_PropertyTree {
    meta:
        description = "Detects MV3 extension with dual-context RCE engines and property-tree command structure"
        author = "Hunter Specialist"
        date = "2026-11-06"
        confidence = "high"
    strings:
        $storage_key_swc = "swc" ascii wide
        $storage_key_cwc = "cwc" ascii wide
        $storage_key_euid = "euid" ascii wide
        $storage_listener = "chrome.storage.onChanged" ascii wide
        $atob = "atob(" ascii wide
        $json_parse = "JSON.parse(" ascii wide
        $cmd_source = /\.(s|source)\s*[=:]{1,2}\s*["']w["']/ ascii
        $cmd_method = /\.(sp|sourceProperty|method)/ ascii
        $cmd_args = /\.(a|args|arguments)/ ascii
        $cmd_target = /\.(t|target)\s*[=:]{1,2}\s*["'][vwf]["']/ ascii
        $globalThis = "globalThis" ascii wide
        $window_ref = /window\[.{1,20}\]\[.{1,20}\]/ ascii
    condition:
        (2 of ($storage_key_*)) and $storage_listener and ($atob and $json_parse) and (2 of ($cmd_*)) and (($globalThis or $window_ref))
}
```
- **Heuristic: document.currentScript.id injection vector (high value, from card)**: detects C2-independent RCE activation from external pages. Requires visibility into content script execution contexts and DOM state at load time. FP: legitimate extensions using currentScript for feature detection [533bb349b207080a].
```heuristic
Alert when: (1) External web page loads <script src='chrome-extension://<id>/...'> OR <script src='moz-extension://<id>/...'>, AND (2) Extension content script reads document.currentScript.id or document.currentScript.textContent within first 100ms of page load, AND (3) Read value is passed to atob(), JSON.parse(), eval(), Function(), or new Function(). Hunt by logging script@src attributes containing extension protocols, then correlating with extension script execution events that reference document.currentScript.
```
- **Suricata: MV3 extension C2 beacon with victim ID (medium confidence, reconstructed)**: targets beacon URL patterns. Customize regex for observed euid/cid parameter names. FP: legitimate analytics with similar parameter names [533bb349b207080a].
```suricata
alert http any any -> any any (msg:"MV3 Extension C2 Beacon with Victim ID"; flow:established,to_server; http.method; content:"POST"; http.uri; pcre:"/\/(cb|api|beacon|analytics)\\?.*[eu]id=[a-f0-9]{16,64}/"; http.user_agent; content:"Chrome/"; reference:url,github.com/your-org/threat-intel; classtype:trojan-activity; sid:9000010; rev:1;)
```
- **KQL: High-volume storage writes by extension (medium confidence, reconstructed)**: detects extensions writing many keys to chrome.storage.local in short time, indicating command queuing or data staging. Requires browser telemetry with storage API visibility. Tune threshold based on baseline; legitimate extensions write config occasionally, not continuously [533bb349b207080a].
```kql
BrowserStorageEvents
| where APIName == "chrome.storage.local.set" or APIName == "browser.storage.local.set"
| where TimeGenerated > ago(1h)
| summarize WriteCount=count(), UniqueKeys=dcount(StorageKey) by DeviceId, ExtensionId, bin(TimeGenerated, 5m)
| where WriteCount > 10 and UniqueKeys > 5
| join kind=inner (DeviceEvents | where ActionType == "BrowserExtensionInstalled") on DeviceId, ExtensionId
| project TimeGenerated, DeviceId, ExtensionId, ExtensionName=AdditionalFields.ExtensionName, WriteCount, UniqueKeys
```

## Pitfalls
- Deobfuscation of heavily obfuscated code (1,000+ lines of minified JS) is time-consuming; prioritize functions referenced by chrome.storage.onChanged listeners and atob()/JSON.parse() sequences, as these are entry points to RCE engines. Use dynamic analysis (debugger breakpoints on storage events) to trace execution flow when static analysis stalls [533bb349b207080a].
- Reverse-engineering property-tree command structure requires mapping command schema (s/sp/a/t/tp properties) to actual capabilities. Build a command interpreter test harness: inject sample commands into local extension copy, observe API calls, DOM changes, network requests. Document which 's' values map to which objects (w=window, v=vars, f=functions), which 'sp' values invoke high-risk methods (fetch, eval, createElement) [533bb349b207080a].
- Page-context vs service-worker RCE engines have different capabilities and detection surfaces. Service worker accesses chrome.* APIs but cannot directly touch DOM; page-context accesses window/document but limited chrome API. Hunt for BOTH: service worker beacons in network logs, page-context DOM manipulation in content script execution telemetry. Missing one leaves half the threat invisible [533bb349b207080a].
- C2-independent injection via document.currentScript.id means detection cannot rely solely on network-based C2 blocking. Hunt for external pages loading chrome-extension:// scripts by monitoring HTTP response bodies for <script src='chrome-extension://...'> tags, or query browser DOM snapshot telemetry if available. Without this, attacker bypasses all network detections [533bb349b207080a].
- Zero VirusTotal detections despite RCE capability prove static hash signatures are insufficient. Shift detection to behavioral: extension install + immediate beacon, storage key patterns (cwc/swc), chrome.tabs.create() to non-user-initiated URLs, content script execution on <all_urls>. Baseline legitimate extensions (password managers, ad blockers, dev tools) over 30 days before alerting [533bb349b207080a].
- Nameserver infrastructure pivots (e.g., ns1.ibspark.com) are more stable than IP or domain pivots for tracking actor infrastructure. When you find a malicious extension C2 domain, query passive DNS for all domains sharing its nameservers, then bulk-check those for similar beacon endpoints, TLS certificate patterns, WHOIS registration dates. Prioritize domains created within 90 days of target domain [533bb349b207080a].
- AES-encrypted payloads via ?hash= parameter indicate high-value or targeted command delivery distinct from periodic polling. Without decryption key, focus on correlation: which victims receive encrypted payloads vs plaintext, when (time of day, days since install), from which C2 endpoints. Treat encrypted payload recipients as higher-priority incidents [533bb349b207080a].
- When an extension manifest requests host_permissions *://*/* AND content_scripts <all_urls>, it can read/modify every web page the user visits. This is not inherently malicious (ad blockers, password managers need this), but combined with external beaconing and storage-based command execution, it's RCE with full web access. Detection must correlate permissions + behavior, not permissions alone [533bb349b207080a].

## Sources
- 533bb349b207080a-hunter: case:Web-Injects/egmflcbnbkcfedekgncfbcpdoaknbdep/investigation_report.md
