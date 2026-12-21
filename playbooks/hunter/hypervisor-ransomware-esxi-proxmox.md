---
agent: hunter
version: 1
updated: '2026-12-15'
last_confirmed: '2026-12-15'
sources: 3
claims: 25
single_source_claims: 24
uncited_claims: 0
confidence: medium
from_proposal: 20261205-220045.json
---

# Hypervisor ransomware via credential reuse and exposed management (ESXi, Proxmox)

## When it applies
- Ransomware hits a virtualised estate. Windows-side artifacts look minor, but VMs across many hosts are encrypted together [62fe0f7d139a57d8].
- Attackers use stolen or reused hypervisor root credentials rather than VM-escape CVEs. The article mentions CVE-2025-22224 and CVE-2026-31431 only as alternative paths [62fe0f7d139a57d8].
- Seen with BlackNevas and The Gentlemen [62fe0f7d139a57d8].

## Triage signals
- UserAssist on a Windows box in the virtualised DC segment shows AnyDesk and GMER execution [62fe0f7d139a57d8].
- Monitoring platform (PRTG) storing hypervisor root passwords at device/group level, with the same root password on several ESXi hosts [62fe0f7d139a57d8].
- ESXi shell/SSH logs: root SSH login, binary upload, `esxcli system settings advanced set -o /User/execInstalledOnly -i 0`, then a binary run with `/p /vmfs/ /depth 5 /log /wipe` [62fe0f7d139a57d8].
- An identical sequence on several hosts at the same time = credential reuse [62fe0f7d139a57d8].
- Proxmox: root@pam enabling vncwebsocket on many nodes in a short window [62fe0f7d139a57d8].
- Plaintext hypervisor credentials in admin notes on a compromised admin workstation [62fe0f7d139a57d8].

## Investigation path
1. Start from the Windows host with ransomware activity. Parse UserAssist, Prefetch and Amcache for RMM tools (AnyDesk) and rootkit/AV-killer tools (GMER). These show interactive attacker tooling even where EDR has gaps [62fe0f7d139a57d8].
2. Ask which systems hold hypervisor credentials: monitoring (PRTG device/group credentials), backup servers, vCenter, admin workstations. Review PRTG configuration and access logs. PRTG's broad ESXi access with stored root passwords was the privileged path in this case [62fe0f7d139a57d8].
3. On each ESXi host, rebuild the timeline from auth.log/shell.log/hostd: SSH logins by root, source IP, file uploads to /tmp or /vmfs, esxcli setting changes, process execution. execInstalledOnly blocks the first execution attempt, then the attacker disables it. Expect a failure followed by an esxcli change in the logs [62fe0f7d139a57d8].
4. Compare the timeline across hosts. Simultaneous identical actions on hosts in different subnets confirm reused passwords. Check for duplicate root password hashes across the fleet [62fe0f7d139a57d8].
5. Proxmox: review admin workstation files and notes (OneNote, Notepad++, sticky notes, Terraform state) for credentials. Review Proxmox API logs for root@pam vncwebsocket calls across nodes [62fe0f7d139a57d8].
6. Expect `/log /wipe` anti-forensics on hypervisors. Pull syslog forwarded off-host and vCenter logs [62fe0f7d139a57d8].
7. Treat backup servers as a credential store too. Related cases show Veeam DB credentials decrypted via DPAPI early in intrusions [3c047d6850b2ba02][6ccc53479e156753].

## Detection ideas
- Sigma (reconstructed): ESXi shell command line containing `execInstalledOnly` with `-i 0`. Rarely legitimate. Alert immediately [62fe0f7d139a57d8].
- Heuristic: any sshd login to ESXi that doesn't come from an approved jump host, or the SSH/TSM service starting outside a change window [62fe0f7d139a57d8].
- Heuristic: monitoring servers (PRTG/Zabbix/Nagios) starting SSH sessions to hypervisors. Monitoring should use API/SNMP only [62fe0f7d139a57d8].
- Sigma (reconstructed): Proxmox API `/vncwebsocket` by root@pam on more than 3 distinct nodes within 1 h [62fe0f7d139a57d8].
- YARA (reconstructed): ELF containing at least 4 of `/log`, `/wipe`, `/vmfs/`, `/depth`, `/selftest`, `/p`. The short strings are weak, so use it only for retro-hunting [62fe0f7d139a57d8].
- Config drift: alert on changes to execInstalledOnly, Secure Boot, Lockdown Mode, SSH service state or exception users. Baseline with `esxcli system settings advanced list` [62fe0f7d139a57d8].

## Pitfalls
- Most hypervisors have no EDR. Plan on syslog forwarding and config baselines, not process telemetry. The card's KQL on DeviceProcessEvents for ESXi assumes an agent that rarely exists [62fe0f7d139a57d8].
- Investigating only the Windows ransomware host misses the real vector. Always ask "who holds hypervisor root?" [62fe0f7d139a57d8].
- Initial access before the PRTG pivot was not described. Don't assume one [62fe0f7d139a57d8].

## Sources
- 62fe0f7d139a57d8-hunter: https://securelist.com/virtualization-security-esxi-and-proxmox-ransomware-cases/121819/
- 3c047d6850b2ba02-hunter: https://www.huntress.com/blog/ahsaycbs-webshells
- 6ccc53479e156753-hunter: https://www.bitdefender.com/en-us/blog/businessinsights/3am-ransomware-hybrid-ai-attack
