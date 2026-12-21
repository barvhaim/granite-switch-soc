---
agent: hunter
version: 7
updated: '2026-12-15'
last_confirmed: '2026-12-15'
sources: 2
claims: 97
single_source_claims: 35
uncited_claims: 56
confidence: low
from_proposal: 20261211-234847.json
---

# Software update and package distribution supply-chain compromise (credential harvesting, backdoor, exfiltration)

## When it applies
- A software vendor's update distribution system is compromised, injecting malicious code into legitimate update packages or scripts that are then pushed to customer installations [c3e615c4c5d6d791].
- Security software, server management tools, or system utilities with auto-update mechanisms that have privileged access to endpoints [c3e615c4c5d6d791].
- Defense sector supply-chain attacks: compromised update mechanisms for military or critical infrastructure software (drone control systems, defense contractor tools) [d4ff372ec60f8098].
- You observe update processes spawning unexpected shells, accessing credential files (/etc/shadow, SSH keys, database configs), or writing to temp directories immediately after update [c3e615c4c5d6d791].
- Examples: cPGuard versions 5.88.12–5.88.19 injecting credential-harvesting script and backdoor shell [c3e615c4c5d6d791]; Quantum Systems QBase drone control software (alleged, unconfirmed) [d4ff372ec60f8098].

## Triage signals
- Vendor security advisory or customer reports of unexpected behavior after software update [c3e615c4c5d6d791][d4ff372ec60f8098].
- Update or install logs showing malicious version numbers or timestamps clustering in a suspicious window [c3e615c4c5d6d791].
- Processes spawned by package installers (apt, yum, rpm, vendor-specific updaters like cpgcli) that access /etc/shadow, /etc/passwd, SSH keys, database credential files, or shell history [c3e615c4c5d6d791].
- Executable files or backdoor shells created in /tmp, /var/tmp, or /dev/shm with hidden names (leading dots) or kernel-lookalike names (kworker, chronyd) during or after update [c3e615c4c5d6d791].
- Data staged in temp directories as compressed archives (loot.tgz, .tar.gz) containing credential files, then uploaded to external servers [c3e615c4c5d6d791].
- Exfiltration to vendor infrastructure (licensing servers, telemetry endpoints) using compromised vendor credentials [c3e615c4c5d6d791].
- **Defense/OT-specific**: Unexpected software updates outside scheduled maintenance windows; update file size deviations >20% from baseline; updates without valid digital signatures or signature verification failures; update source IP/domain changes from known vendor infrastructure; rapid rollback or cancellation by vendor [d4ff372ec60f8098].
- **Defense/OT-specific**: Equipment grounding or operational suspension by military customers following vendor compromise reports, even when vendor claims 'no risk' [d4ff372ec60f8098].

## Investigation path (ordered)
1. **Vendor advisory and timeline**: check for vendor disclosure of compromised versions, distribution window timestamps, and detection time. Record time-to-detection (here 12 hours from first malicious push for cPGuard) [c3e615c4c5d6d791]. For defense sector: check for government (MAD, BfV, BSI, CISA) investigation statements [d4ff372ec60f8098].
2. **Update/install log review**: search package manager or vendor update logs (e.g., /opt/cpguard/logs/install_log) for malicious version numbers and installation timestamps. Vendor-provided grep queries are a starting point for exposure checks [c3e615c4c5d6d791].
3. **Malicious script or package analysis**: retrieve and reverse the injected update script or package. Identify what it collects (credential files, config files, shell history), where it stages data (temp directories), what persistence it establishes (backdoor location, task names), and what network activity it performs [c3e615c4c5d6d791].
4. **File system artifact sweep**: hunt for backdoor files (e.g., /var/tmp/.cpg91511_sh), staging directories (e.g., /var/tmp/.cpg91511/), and collected data archives (loot.tgz). Check timestamps against update log entries [c3e615c4c5d6d791]. For defense/OT: check for executable/DLL pairs in operational software directories (QBase, drone control systems) [d4ff372ec60f8098].
5. **Credential access telemetry**: correlate file opens of /etc/shadow, /etc/passwd, /root/.ssh/*, /root/.my.cnf, /root/.bash_history, /root/.zsh_history by update process or its children within 10 minutes of update timestamp [c3e615c4c5d6d791].
6. **Network activity pivot**: review proxy logs, DNS logs, and NetFlow for outbound connections during and after the update window. Look for uploads to vendor infrastructure (licensing servers, telemetry endpoints) or attacker-controlled servers. In this case, data was uploaded to the vendor's own licensing server using compromised vendor credentials [c3e615c4c5d6d791]. For defense sector: check for connections to unexpected update server IPs/domains not in vendor's known infrastructure [d4ff372ec60f8098].
7. **Vendor infrastructure compromise assessment**: if exfiltration targeted vendor infrastructure, coordinate with the vendor to identify which accounts were compromised, what data was uploaded, and whether other customers' data is at risk [c3e615c4c5d6d791].
8. **Scope of compromise**: count confirmed installations of malicious versions (here 32 files confirmed exfiltrated for cPGuard) and estimate exposure based on update log presence and network evidence [c3e615c4c5d6d791]. For defense sector: identify which operational systems received update and whether they were actively used before grounding/suspension [d4ff372ec60f8098].
9. **Credential rotation and containment**: revoke or rotate all credentials accessible to the update process (SSH keys, database passwords, service-account secrets). Remove backdoor files and malicious scheduled tasks or cron entries [c3e615c4c5d6d791].
10. **Defense/OT-specific**: Review update verification workflows—do operators require manual review of unexpected updates? Is there a separate test environment for update validation? Are offline backups of known-good software versions maintained? [d4ff372ec60f8098].

## Detection ideas
- **Supply-chain credential harvesting (Sigma, reconstructed)**: detects access to multiple Linux credential files by a single process in a short time window. Requires auditd or EDR telemetry. Legitimate backup scripts and config management tools (Ansible, Puppet, Chef) are common false positives; baseline them first by recording which processes access these files during normal operations over 1–2 weeks. Would not catch slower, patient collection that spaces file opens over hours [c3e615c4c5d6d791].
```sigma
title: Suspicious Collection of Linux Credential Files
status: experimental
logsource:
  product: linux
  service: auditd
detection:
  selection:
    type: 'open'
    TargetFilename:
      - '/etc/shadow'
      - '/etc/passwd'
      - '/root/.my.cnf'
      - '/root/.mysql/my.cnf'
      - '/root/.ssh/id_rsa'
      - '/root/.ssh/id_ed25519'
      - '/root/.ssh/authorized_keys'
      - '/root/.bash_history'
      - '/root/.zsh_history'
  timeframe: 5m
  condition: selection | count(TargetFilename) >= 3
falsepositives:
  - Legitimate backup scripts
  - Configuration management tools (Ansible, Puppet, Chef)
  - Security scanning tools
level: high
```
- **Update process spawning shell or accessing credentials (Sigma, reconstructed)**: detects package update mechanisms spawning shells or download utilities. Baseline legitimate package post-install scripts over 1–2 weeks before alerting, noting which parent processes (apt, yum, dpkg, rpm, vendor updaters) spawn shells for configuration tasks. Those typically write to well-known service directories (/etc, /usr, /var/lib), not /tmp or /var/tmp. Check that parent process is the update tool and child accesses credentials plus writes to temp locations [c3e615c4c5d6d791].
```sigma
title: Package Update Process Spawning Shell or Accessing Credentials
status: experimental
logsource:
  product: linux
  category: process_creation
detection:
  selection_parent:
    ParentImage|endswith:
      - '/apt'
      - '/apt-get'
      - '/yum'
      - '/dnf'
      - '/dpkg'
      - '/rpm'
      - '/cpgcli'
  selection_child:
    Image|endswith:
      - '/sh'
      - '/bash'
      - '/dash'
      - '/curl'
      - '/wget'
      - '/nc'
  condition: selection_parent and selection_child
falsepositives:
  - Legitimate post-install scripts for packages that require configuration
level: medium
```
- **Backdoor in temp directory (file event, reconstructed)**: detects executable files created in temp directories with hidden or kernel-lookalike names. Real kernel threads (kworker) have no backing file in /proc/*/exe, so process name matching kworker with exe path in /tmp or /var/tmp is masquerading. Requires file-creation telemetry (auditd, EDR). Check that the file is executable and the creating process is not a known package manager or build tool [c3e615c4c5d6d791].
```sigma
title: Executable or Hidden File Created in Temp Directory by Update Process
status: experimental
logsource:
  product: linux
  category: file_event
detection:
  selection:
    TargetFilename|startswith:
      - '/tmp/'
      - '/var/tmp/'
      - '/dev/shm/'
    TargetFilename|contains:
      - 'kworker'
      - 'chronyd'
      - 'fc-cache'
      - '.'
  filter:
    InitiatingProcessFileName|endswith:
      - '/gcc'
      - '/make'
      - '/ld'
  condition: selection and not filter
falsepositives:
  - Build processes and compiler toolchains
  - Temporary scripts created by legitimate tools
level: high
```
- **Vendor-provided IOC hunt (query, from vendor advisory)**: direct version-range check in update logs. Only detects exposure window (which versions were installed), not compromise. Does not confirm whether malicious actions occurred on the host. Use this as a scoping query to identify candidate hosts, then pivot to process and file telemetry [c3e615c4c5d6d791].
```bash
grep 'Successfully updated' /opt/cpguard/logs/install_log | grep -E '5\\.88\\.(1[2-9])$'
```
- **Behavioral hunt for supply-chain compromise (heuristic, reconstructed)**: hunt for processes spawned from package update mechanisms that access credential files and write to temp locations. Requires process lineage and file access telemetry. Baseline legitimate package installers over 1–2 weeks, recording which post-install scripts access credential files (some do for service configuration) and where they write. Legitimate scripts typically write to service directories (/etc, /usr, /var/lib) rather than /tmp or /var/tmp. Alert when parent is an update tool, child accesses >= 2 credential file types (e.g., /etc/shadow + SSH keys), and writes to temp directory within 10 minutes [c3e615c4c5d6d791].
- **Heuristic (reconstructed, defense/OT)**: Monitor for unexpected software updates outside scheduled maintenance windows, especially for critical operational software. Alert on: (1) Update file size deviations >20% from baseline, (2) Updates without valid digital signatures or signature verification failures, (3) Update source IP/domain changes from known vendor infrastructure, (4) Rapid rollback or cancellation of updates by vendor. Customer-side verification of update integrity before installation is critical mitigation [d4ff372ec60f8098].
```heuristic
Monitor for unexpected software updates outside scheduled maintenance windows, especially for critical operational software like drone control systems. Alert on:
- Update file size deviations from baseline (>20% difference)
- Updates without valid digital signatures or signature verification failures
- Update source IP/domain changes from known vendor infrastructure
- Unexpected update server connections from operational systems
- Rapid rollback or cancellation of updates by vendor
```
- **KQL (reconstructed, defense/OT)**: Detects unusual file creation activity by update/installation processes. Adjust process names for specific vendor software. High false-positive risk during legitimate large updates; baseline normal update behavior first. For QBase specifically, monitor any unexpected file drops in drone operator workstations [d4ff372ec60f8098].
```kql
// Hunt for suspicious software update activity in Windows environments
DeviceFileEvents
| where FolderPath has_any ("\\AppData\\Local\\Temp\\", "\\Downloads\\", "\\Users\\")
| where FileName endswith ".exe" or FileName endswith ".msi" or FileName endswith ".dll"
| where InitiatingProcessFileName in~ ("QBase.exe", "updater.exe", "setup.exe")
| where ActionType in ("FileCreated", "FileModified")
| summarize FirstSeen=min(Timestamp), LastSeen=max(Timestamp), FileCount=count(), UniqueFiles=dcount(SHA256) by DeviceName, InitiatingProcessFileName, InitiatingProcessSHA256
| where FileCount > 5 or UniqueFiles > 3
| project-reorder DeviceName, InitiatingProcessFileName, FirstSeen, LastSeen, FileCount, UniqueFiles
```
- **Sigma (reconstructed, defense/OT)**: Detects software update connections from known operational software to unexpected IP addresses or domains. Requires whitelist of legitimate vendor update server IPs/domains. Will break if vendor moves infrastructure without notice [d4ff372ec60f8098].
```sigma
title: Suspicious Software Update from Unexpected Source
status: experimental
description: Detects software update connections from known operational software to unexpected IP addresses or domains, potential supply chain compromise indicator
author: Reconstructed from Quantum Systems incident
date: 2026/11/16
logsource:
  category: network_connection
  product: windows
detection:
  selection_process:
    Image|endswith:
      - '\\QBase.exe'
      - '\\updater.exe'
      - '\\AutoUpdate.exe'
  selection_network:
    Initiated: 'true'
  filter_known_vendor:
    DestinationIp|startswith:
      - '10.'
      - '172.16.'
      - '192.168.'
  condition: selection_process and selection_network and not filter_known_vendor
falsepositives:
  - Legitimate updates from new vendor infrastructure
  - CDN address changes
  - Proxy or VPN routing changes
level: high
tags:
  - attack.command_and_control
  - attack.t1071
  - attack.execution
  - attack.t1072
```

## Pitfalls
- When investigating software update compromises, check vendor install/update logs for version numbers and timestamps first (e.g., /opt/cpguard/logs/install_log), then pivot to file creation in temp directories and outbound connections during or within 1 hour after the update window [c3e615c4c5d6d791].
- Exfiltration via compromised vendor infrastructure (licensing servers, telemetry endpoints) is stealthier than external C2 because it blends with legitimate telemetry traffic. Network allowlists and domain reputation tools won't catch this. Hunt for data uploads to vendor domains using stolen credentials, especially to licensing or telemetry endpoints, and look for upload volume or file types (archives, dumps) that don't match normal telemetry [c3e615c4c5d6d791].
- Supply-chain backdoor persistence locations favor temp directories (/tmp, /var/tmp, /dev/shm) to avoid package integrity checks and file system monitoring focused on /usr, /etc, /var/lib. Hunt for executable shells or binaries in temp directories with hidden names (leading dots) or kernel-lookalike names (kworker, chronyd) that persist across package updates [c3e615c4c5d6d791].
- For Linux endpoint telemetry, auditd rules monitoring /etc/shadow, /root/.ssh/*, and database credential file opens are high-value. Correlate file opens with network events within 10 minutes to catch exfiltration. Expect false positives from backup scripts and config management tools; baseline them over 1–2 weeks before alerting [c3e615c4c5d6d791].
- Update channel compromise detection requires monitoring the update process itself: log parent-child relationships where updater spawns unexpected shells or access patterns that deviate from prior update history for that package. Baseline post-install script behavior per package over multiple updates [c3e615c4c5d6d791].
- Vendor-supplied IOC hunts (version ranges, file paths) are scoping queries only. They identify the exposure window but do not confirm compromise. Always pivot to process telemetry, file events, and network logs to confirm malicious activity on candidate hosts [c3e615c4c5d6d791].
- When a post contains vendor-specific file paths or version numbers, use them as a starting point but generalize the detection logic to catch the behavior (update process → credential access → temp file → network upload) rather than only the specific strings [c3e615c4c5d6d791].
- **Defense/OT-specific**: When vendor claims 'no risk' but customers ground equipment anyway, treat vendor statement as crisis comms and prioritize customer response actions as more reliable signal of compromise scope. Equipment grounding is a high-confidence indicator [d4ff372ec60f8098].
- **Defense/OT-specific**: Supply chain attacks via update servers require hunting at the distribution infrastructure level, not just endpoints: monitor update server access logs, file integrity of staged updates, and unexpected changes to update manifests or signing certificates [d4ff372ec60f8098].
- **Defense/OT-specific**: For defense/OT customers, create detection for software updates outside approved change windows; baseline normal update frequency, file sizes, and source IPs per vendor; alert on deviations before installation occurs [d4ff372ec60f8098].

## Sources
- c3e615c4c5d6d791-hunter: https://thehackernews.com/2026/11/cpguard-update-channel-hijacked-to.html
- d4ff372ec60f8098-hunter: https://securityaffairs.com/203085/cyber-crime/german-military-grounds-quantum-systems-drones-following-reported-cyberattack.html
