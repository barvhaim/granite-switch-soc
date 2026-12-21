---
agent: hunter
version: 1
updated: '2026-12-15'
last_confirmed: '2026-12-15'
sources: 1
claims: 46
single_source_claims: 35
uncited_claims: 11
confidence: low
from_proposal: 20261210-032717.json
---

# GPU cryptomining with NVML library hooking and kernel rootkit persistence

## When it applies
- Sophisticated cryptomining operations targeting GPU infrastructure (AI/ML workloads, rendering farms, scientific computing) where attackers use library hooking to falsify GPU telemetry and kernel rootkits to hide processes [5ceeaae8e26f5eb8-hunter].
- Initial access via exposed Ray job agents or similar distributed computing frameworks that allow remote command execution [5ceeaae8e26f5eb8-hunter].
- Persistence via SSH key addition, kernel module installation in initramfs, and systemd services [5ceeaae8e26f5eb8-hunter].
- C2 via TOR onion services and Ethereum smart contract-based backdoors [5ceeaae8e26f5eb8-hunter].

## Triage signals
- Ray job agent (port 8265 default) exposed to internet or submitting jobs with suspicious Python reverse shells or nvidia-smi inventory commands [5ceeaae8e26f5eb8-hunter].
- nvidia-smi consistently reports 0% GPU utilization while power consumption exceeds 200W or GPU memory usage is above 50% [5ceeaae8e26f5eb8-hunter].
- Modified NVML library files (libnvidia-ml.so, nvml wrappers) in /usr/lib or LD_LIBRARY_PATH directories [5ceeaae8e26f5eb8-hunter].
- Kernel module with thermal management name (acpi_thermal_mgr.ko) loaded via initramfs, not matching vendor module signatures [5ceeaae8e26f5eb8-hunter].
- Processes or files that return 'No such file or directory' in directory listings but are present in /proc or lsof output (rootkit hiding) [5ceeaae8e26f5eb8-hunter].
- Toolkit staged under /opt/vadi_ or similar non-standard directories with Rust binaries, miners (kurt/XMRig, tilki/SRBMiner), and orchestrator [5ceeaae8e26f5eb8-hunter].
- TOR connections to .onion addresses from non-browser processes [5ceeaae8e26f5eb8-hunter].
- systemd service 'netns' retrieving IPv4 addresses from Ethereum contract (0x43eb291f56688c63c93e8a93c4591fc997cf6349 in SANSAR case) then establishing plain TCP reverse shell on port 8080 [5ceeaae8e26f5eb8-hunter].
- SSH keys added to authorized_keys by non-sshd processes [5ceeaae8e26f5eb8-hunter].

## Investigation path (ordered)
1. **Initial access reconstruction**: check Ray job agent logs for exposed endpoint (default port 8265), job submission history showing Python reverse shell payloads or nvidia-smi inventory commands [5ceeaae8e26f5eb8-hunter].
2. **Reverse shell and persistence analysis**: examine network connections from Ray agent process, trace Python reverse shell to remote listener, check authorized_keys for newly added SSH keys [5ceeaae8e26f5eb8-hunter].
3. **Toolkit staging directory forensics**: investigate /opt/vadi_ or similar directories for orchestrator binaries, miner components, and configuration files. Check DKMS logs (/var/lib/dkms/) for kernel module build activity [5ceeaae8e26f5eb8-hunter].
4. **NVML library tampering detection**: compare NVML library file hashes (libnvidia-ml.so, wrapper libraries) against known-good NVIDIA driver package hashes. Check for LD_PRELOAD or LD_LIBRARY_PATH environment variable manipulation in miner processes [5ceeaae8e26f5eb8-hunter].
5. **GPU telemetry contradiction analysis**: correlate nvidia-smi utilization output with power consumption from IPMI/BMC, GPU memory usage, and PCIe bandwidth metrics. Contradictory readings indicate hooking [5ceeaae8e26f5eb8-hunter].
6. **Kernel rootkit analysis**: examine loaded kernel modules for acpi_thermal_mgr.ko or similar thermal management names; reverse engineer for ftrace hooks on getdents, kill, open syscalls. Check /boot/initramfs-* contents for embedded rootkit loader [5ceeaae8e26f5eb8-hunter].
7. **initramfs persistence check**: extract initramfs contents, search for rootkit module and loader scripts that execute during early boot. Query DKMS logs for module build history [5ceeaae8e26f5eb8-hunter].
8. **SANSAR orchestrator reverse engineering**: analyze Rust-based orchestrator binary for anti-debugging (TracerPid check), TOR C2 communication to .onion addresses, miner management logic (kurt/XMRig for CPU, tilki/SRBMiner for GPU) [5ceeaae8e26f5eb8-hunter].
9. **Ethereum smart contract C2 investigation**: query blockchain for contract address (0x43eb291f56688c63c93e8a93c4591fc997cf6349), retrieve transaction history to map C2 IP address changes, identify other compromised hosts querying the same contract [5ceeaae8e26f5eb8-hunter].
10. **systemd backdoor service analysis**: examine netns service configuration, trace how it retrieves C2 address from Ethereum contract before establishing TCP reverse shell on port 8080 [5ceeaae8e26f5eb8-hunter].
11. **Miner configuration and pool analysis**: extract XMRig and SRBMiner configuration for mining pool addresses, wallet addresses, and C2 commands [5ceeaae8e26f5eb8-hunter].
12. **Scope and timeline**: count compromised hosts, estimate dwell time from first Ray job submission to detection, calculate total mining capacity and revenue [5ceeaae8e26f5eb8-hunter].

## Detection ideas
```sigma
title: NVIDIA NVML Library Tampering Detection
status: experimental
logsource:
  category: file_event
  product: linux
detection:
  selection:
    TargetFilename|contains:
      - 'libnvidia-ml.so'
      - 'nvml'
  condition: selection
falsepositives:
  - Legitimate NVIDIA driver updates
level: high
```
*Requires file integrity monitoring on NVIDIA library paths. Would be evaded by attackers who modify library checksums or use LD_PRELOAD with different paths.* [5ceeaae8e26f5eb8-hunter]

```sigma
title: Kernel Module acpi_thermal_mgr Loading
status: experimental
logsource:
  product: linux
  service: auditd
detection:
  selection:
    type: 'SYSCALL'
    syscall: 'init_module'
    key|contains: 'acpi_thermal_mgr'
  condition: selection
falsepositives:
  - Legitimate ACPI thermal management modules (verify vendor)
level: high
```
*Trivially evaded by renaming the module. Broader detection should look for ftrace-based syscall hooks or unsigned kernel modules.* [5ceeaae8e26f5eb8-hunter]

```sigma
title: Suspicious initramfs Modification
status: experimental
logsource:
  product: linux
  category: file_event
detection:
  selection:
    TargetFilename|contains:
      - '/boot/initramfs'
      - '/boot/initrd'
    Image|endswith:
      - 'update-initramfs'
      - 'dracut'
      - 'mkinitcpio'
  condition: selection
falsepositives:
  - Legitimate system updates
  - Kernel updates
level: medium
```
*High false positive rate during normal updates; requires baseline of legitimate update times and contexts.* [5ceeaae8e26f5eb8-hunter]

```kql
// GPU inventory reconnaissance via nvidia-smi from scripting contexts
process where event.type == "start" and process.name in ("nvidia-smi", "nvml") and process.parent.name in ("python", "python3", "ray") and process.args : "*-q*"
```
*Would miss compiled binaries calling NVML directly or different parent processes.* [5ceeaae8e26f5eb8-hunter]

```kql
// SSH key persistence outside normal SSH daemon operations
file where event.type in ("creation", "change") and file.path : "/home/*/.ssh/authorized_keys" and process.name != "sshd"
```
*Could be evaded by modifying through sshd configuration or using different persistence mechanisms.* [5ceeaae8e26f5eb8-hunter]

```query
// netns backdoor C2 connection on port 8080
network where destination.port == 8080 and process.name == "netns" and network.direction == "outbound"
```
*Trivially evaded by changing port or process name; broader hunt should look for processes reading from Ethereum contracts.* [5ceeaae8e26f5eb8-hunter]

```yara
rule SANSAR_TracerPid_AntiDebug {
  meta:
    description = "Detects SANSAR anti-debugging via TracerPid check"
  strings:
    $s1 = "TracerPid" ascii
    $s2 = "/proc/self/status" ascii
    $rust1 = "rustc" ascii
    $tor1 = ".onion" ascii
  condition:
    uint32(0) == 0x464c457f and all of ($s*) and any of ($rust*, $tor*)
}
```
*Would miss obfuscated string references or alternative anti-debug techniques.* [5ceeaae8e26f5eb8-hunter]

```heuristic
Alert when GPU utilization reported by nvidia-smi consistently shows 0% while GPU power consumption exceeds 200W or GPU memory usage is above 50%. This indicates potential NVML hook tampering where telemetry is falsified but power draw reveals actual usage. Requires correlation of multiple telemetry sources (utilization vs power/memory). Could be evaded if attacker also hooks power reporting or limits actual GPU usage.
```
[5ceeaae8e26f5eb8-hunter]

## Pitfalls
- GPU cryptojacking now targets monitoring libraries directly: hunt for NVML library modifications by comparing file hashes against known-good NVIDIA driver packages and checking for LD_PRELOAD or LD_LIBRARY_PATH environment variable manipulation in mining-adjacent processes [5ceeaae8e26f5eb8-hunter].
- Contradictory GPU telemetry is a detection opportunity: build alerting that correlates nvidia-smi utilization output with power consumption (from IPMI/BMC), memory usage, and PCIe bandwidth - consistent 0% utilization with high power draw indicates hooking [5ceeaae8e26f5eb8-hunter].
- Ray and ML framework job agents are cryptomining entry points: inventory exposed job submission endpoints (Ray, Kubernetes, Slurm) and log all job submissions with full command-line arguments, parent process context, and submitting user/IP for forensic reconstruction [5ceeaae8e26f5eb8-hunter].
- Ethereum smart contracts as C2 infrastructure require blockchain monitoring: when investigating suspected cryptomining, query known suspicious contract addresses and monitor for new contract read operations from compromised hosts - blockchain history provides immutable C2 timeline [5ceeaae8e26f5eb8-hunter].
- initramfs persistence defeats memory-only detection: when finding kernel modules with suspicious names or ftrace usage, check /boot/initramfs-* contents and DKMS build logs under /var/lib/dkms/ - rootkits using this persistence will survive reboots and in-memory detection [5ceeaae8e26f5eb8-hunter].
- Baseline legitimate GPU monitoring tool behavior before hunting: catalog normal nvidia-smi execution contexts (parent processes, arguments, frequency, users) in your environment to reduce false positives when detecting reconnaissance or monitoring tool tampering [5ceeaae8e26f5eb8-hunter].
- ftrace-based rootkits are increasingly common for syscall hooking: monitor for kernel modules registering ftrace hooks on security-relevant syscalls (getdents, kill, open) - auditd can log init_module calls, but detection requires kernel tracing or memory forensics for already-loaded modules [5ceeaae8e26f5eb8-hunter].
- LD_PRELOAD environment variable monitoring as alternative detection vector for library hooking catches attacks that skip direct file modification [5ceeaae8e26f5eb8-hunter].
- DKMS build activity itself is a detection point: baseline legitimate kernel module builds, then alert on out-of-band DKMS invocations especially with unfamiliar module names [5ceeaae8e26f5eb8-hunter].
- Plain TCP on port 8080 from systemd service contexts is a concrete hunt: search historical network connection logs for port 8080 outbound from systemd service contexts, low FP if you exclude known HTTP services [5ceeaae8e26f5eb8-hunter].

## Sources
- 5ceeaae8e26f5eb8-hunter: https://thehackernews.com/2026/11/sansar-linux-cryptomining-malware-uses.html
