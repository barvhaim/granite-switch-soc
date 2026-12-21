---
agent: webapp
version: 1
updated: '2026-11-04'
last_confirmed: '2026-11-04'
sources: 2
claims: 47
single_source_claims: 16
uncited_claims: 31
confidence: low
from_proposal: 20261104-140645.json
---

# Linux Credential Harvesting and Persistence Techniques

Post-compromise techniques for harvesting credentials and maintaining persistence on Linux systems, including shell configuration hijacking, SUID abuse, SSH key injection, and log tampering to evade detection.

## When this applies

- Post-exploitation on Linux servers
- Incident response and forensics on compromised Linux systems
- Red team operations (within authorized scope)
- Detection engineering for Linux endpoints

## Triage signals

- Modified `.bashrc`, `.profile`, or shell configuration files
- SUID/SGID binaries in unusual locations or with suspicious names
- SSH `authorized_keys` changes
- Cleared or truncated log files
- Timestomped files with backdated modification times
- Fake organizational markers ("RedTeam", "pentest", "SolarWinds" in logs)

## Investigation path

1. **Check shell configuration files** → Examine `.bashrc`, `.bash_profile`, `.profile` for malicious modifications *(via file integrity monitoring, manual review)* → Look for sudo aliases with password capture, HISTFILE redirects to /dev/null [acb8dfd16f4d5560]
2. **Enumerate SUID/SGID binaries** → Find files with setuid/setgid bits in non-standard locations *(via `find / -perm -4000 -o -perm -2000`)* → Check for renamed shells (`.tourch`, `.libsystemd-helper`) or custom SUID wrappers [acb8dfd16f4d5560]
3. **Inspect SSH configuration** → Review `~/.ssh/authorized_keys` and sshd_config *(via file comparison against baseline)* → Look for injected public keys with restrictive permissions [acb8dfd16f4d5560]
4. **Analyze credential harvesters** → Search for log files capturing credentials *(via grep for password, sudo patterns in unexpected locations)* → Check for files like `Solarwinds.StatusLog.txt` or similar naming [acb8dfd16f4d5560]
5. **Check log integrity** → Compare log timestamps and check for truncated/deleted logs *(via `stat`, `ls -la` on `/var/log/*`)* → Alert on comprehensive deletion targeting auth, command history, email, web server logs [acb8dfd16f4d5560]
6. **Detect timestomping** → Compare mtime/atime/ctime across suspicious files *(via `stat`, timeline analysis)* → Look for `touch -t` usage or files backdated to predate attack timeline [acb8dfd16f4d5560]

## Related techniques

- T1546.004 Command Hijacking via .bashrc
- T1548.001 SUID/SGID Abuse
- T1021.004 Remote Services: SSH
- T1070.002 Indicator Removal: Clear Linux Logs
- T1070.006 Timestomp
- T1552.001 Credentials from Files

## Detection ideas

**Sigma rule for .bashrc sudo hijacking:**

```yaml
title: Malicious Sudo Alias in .bashrc for Credential Harvesting
status: experimental
logsource:
  product: linux
  category: file_event
detection:
  selection:
    TargetFilename|endswith: '.bashrc'
  alias_sudo:
    FileContent|contains|all:
      - 'alias sudo='
      - 'read -s'
      - 'echo'
  condition: selection and alias_sudo
false positives:
  - Rare legitimate sudo wrappers
level: high
```

**Sigma rule for mass log deletion:**

```yaml
title: Mass Log File Deletion
status: experimental
logsource:
  product: linux
  category: process_creation
detection:
  selection:
    CommandLine|contains:
      - 'rm -rf /var/log'
      - 'echo "" > /var/log'
      - '> ~/.bash_history'
      - 'truncate -s 0'
    CommandLine|contains|all:
      - 'var/log'
  timeframe: 5m
  condition: selection | count() > 3
false positives:
  - Log rotation scripts (scheduled, not manual)
level: high
```

**Sigma rule for timestomping:**

```yaml
title: Timestomping with Touch Command
status: experimental
logsource:
  product: linux
  category: process_creation
detection:
  selection:
    Image|endswith: '/touch'
    CommandLine|contains: '-t'
  condition: selection
false positives:
  - Build systems, backup restoration
level: medium
```

## Pitfalls

- Fake red-team markers ("RedTeamOps2025", "pentest123") are anti-forensics; don't assume benign intent
- Timestomping invalidates file creation dates; cross-reference with logs and memory artifacts
- Some log deletion is legitimate (rotation); correlate with other indicators
- SUID shells may be operational security for admins; verify with asset owner

## Takeaways

- During Linux investigations, always examine `.bashrc` and shell config files for malicious command aliases, especially sudo wrappers with `read -s` password capture—these create invisible credential harvesters on every interactive login [acb8dfd16f4d5560]
- On embedded Linux devices, check if service accounts have passwordless sudo (`visudo -c`, `/etc/sudoers.d/`) or are in the docker group (`groups <user>`). Either is trivial privilege escalation; demonstrate with `sudo -l` output or `docker run -v /:/host alpine chroot /host` [3690d355be126012]
- If you find timestomping (`touch -t`) combined with fake organizational markers (RedTeamOps2025, SolarWinds log names, pentest123 passwords), the attacker is specifically trying to mislead incident response—cross-reference all timestamps and don't trust file creation dates alone [acb8dfd16f4d5560]
- For credential harvesting, check for injected PHP code logging admin credentials, commands scanning config/history files for cleartext passwords, and .bashrc sudo aliases writing to fake log files [acb8dfd16f4d5560]
- When analyzing compromised systems, search for SUID binaries in unusual locations with masquerading names (`.libsystemd-helper`, `.tourch`); verify with `find / -perm -4000 -type f` [acb8dfd16f4d5560]

## Real-world cases

- CL-UNK-1211 campaign: Replaced `.bashrc` with malicious sudo alias prompting for password, logging to `Solarwinds.StatusLog.txt`, then passing to real sudo [acb8dfd16f4d5560]
- Dropped custom SUID root shell (`.libsystemd-helper`) with `setuid(0)` and `setgid(0)`; renamed `/bin/bash` as `.tourch` with `chmod u+s` [acb8dfd16f4d5560]
- Injected SSH public key into `authorized_keys` with strict permissions for passwordless persistence [acb8dfd16f4d5560]
- Used `touch -t` to backdate malicious files, planted fake markers ("RedTeamOps2025", "pentest123"), and executed comprehensive log deletion [acb8dfd16f4d5560]
- boneIO Black: Service account had passwordless sudo and docker group membership, trivial escalation to root [3690d355be126012]

## Sources

- [acb8dfd16f4d5560](https://unit42.paloaltonetworks.com/ai-campaign-targets-linux-infrastructure/)
- [3690d355be126012](https://cert.pl/en/posts/2026/10/CVE-2026-77052/)