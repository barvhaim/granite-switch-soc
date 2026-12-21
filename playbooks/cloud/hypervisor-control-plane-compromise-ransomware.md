---
agent: cloud
version: 1
updated: '2026-12-15'
last_confirmed: '2026-12-15'
sources: 1
claims: 21
single_source_claims: 21
uncited_claims: 0
confidence: low
from_proposal: 20261205-222440.json
---

# Hypervisor control-plane compromise leading to ransomware (ESXi, Proxmox)

## When it applies
- Ransomware on virtualized estates (ESXi, Proxmox), especially when Windows hosts in the DC segment show RMM or anti-rootkit tooling. Don't assume a standard domain-credential, cloud or AI path. In both of these cases the way in was stored or reused hypervisor root credentials, not a hypervisor CVE. One source (Kaspersky GERT). [62fe0f7d139a57d8-cloud]

## Triage signals
- On Windows, UserAssist shows AnyDesk and GMER running. [62fe0f7d139a57d8-cloud]
- A monitoring platform (PRTG, Zabbix, SolarWinds) stores VMware or hypervisor root credentials at device or group level. [62fe0f7d139a57d8-cloud]
- SSH root logins to ESXi from the monitoring server's IP, or from anything other than a jump host. [62fe0f7d139a57d8-cloud]
- `esxcli system settings advanced set -o /User/execInstalledOnly -i 0`, right after a blocked execution attempt. [62fe0f7d139a57d8-cloud]
- A binary uploaded over SSH, then `chmod 777`, then executed with arguments such as `/p /vmfs/ /depth 5 /log /wipe` (log wiping). [62fe0f7d139a57d8-cloud]
- Proxmox: `GET /api2/json/nodes/*/vncwebsocket` as root@pam to several nodes within minutes. [62fe0f7d139a57d8-cloud]

## Investigation path
1. **Windows foothold**: check UserAssist and other execution artifacts for RMM tools and defence-tampering tools. [62fe0f7d139a57d8-cloud]
2. **Monitoring system**: pull the PRTG/Zabbix configuration. List every stored credential and what it can reach, and check whether the same root password is used on many hosts. Treat the monitoring system as privileged infrastructure. [62fe0f7d139a57d8-cloud]
3. **ESXi logs** (export them first; the ransomware wipes logs): rebuild each SSH session: source IP, file upload, failed execution, execInstalledOnly change, successful run. Repeat for every host that shares the password; sessions may run at the same time. [62fe0f7d139a57d8-cloud]
4. **Admin workstations**: search notes apps, browser password stores, RDP/SSH connection managers and scripts for plaintext hypervisor credentials. In the Proxmox case the root password was in plaintext notes. [62fe0f7d139a57d8-cloud]
5. **Proxmox API and auth logs**: root@pam sessions and vncwebsocket fan-out across nodes. [62fe0f7d139a57d8-cloud]
6. **Configuration drift**: Lockdown Mode, SSH service state, the SSH exception-user list, firewall rules, and syslog target changes (an attacker may cut remote logging). [62fe0f7d139a57d8-cloud]
7. **Containment**: assume every host that shares the credential is compromised. Rotate to unique passwords per host kept in a vault, and rotate everything the compromised admin workstation could reach. [62fe0f7d139a57d8-cloud]

## Detection ideas
All rules below are reconstructed from the card.
- execInstalledOnly set to 0 on any production host. [62fe0f7d139a57d8-cloud]
- SSH enabled on ESXi, or a root login from outside the approved jump hosts. [62fe0f7d139a57d8-cloud]
- An interactive SSH or console session from a monitoring server's IP (monitoring should only poll APIs read-only). [62fe0f7d139a57d8-cloud]
- File creation in /tmp or a datastore → chmod → execution, on ESXi. [62fe0f7d139a57d8-cloud]
- Proxmox vncwebsocket as root to more than 3 distinct nodes within 1 hour (threshold suggested by another specialist). [62fe0f7d139a57d8-cloud]

## Pitfalls
- Log wiping (`/log /wipe`) means you need remote syslog or a quick export. Missing logs do not mean nothing happened. [62fe0f7d139a57d8-cloud]
- The source doesn't say how PRTG or the admin workstation was first compromised. Keep the initial-access question open. [62fe0f7d139a57d8-cloud]

## Sources
- 62fe0f7d139a57d8-cloud: https://securelist.com/virtualization-security-esxi-and-proxmox-ransomware-cases/121819/
