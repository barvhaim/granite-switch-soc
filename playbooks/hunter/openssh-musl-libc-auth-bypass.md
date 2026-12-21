---
agent: hunter
version: 1
updated: '2026-12-15'
last_confirmed: '2026-12-15'
sources: 1
claims: 31
single_source_claims: 28
uncited_claims: 3
confidence: low
from_proposal: 20261209-225419.json
---

# OpenSSH authentication bypass on musl libc systems (CVE-2026-123158 / SSHole)

## When it applies
- Password authentication bypass vulnerability in OpenSSH affecting Alpine Linux and other musl libc-based distributions that do not use PAM for password authentication [4d6c2e257329a802].
- Exploitation enables unauthenticated login to accounts configured for SSH-key-only authentication via overly long password inputs [4d6c2e257329a802].
- Affects OpenSSH versions prior to 10.6p2; fixed in 10.6p2 and backported to Alpine Linux branches (edge 10.6_p2-r0, 3.24 10.3_p1-r2, 3.23 10.2_p1-r1, 3.22 10.0_p1-r11) [4d6c2e257329a802].
- Internet-exposed SSH services on Alpine Linux, particularly cloud images with default 'alpine' account configured for passwordless doas/sudo [4d6c2e257329a802].

## Triage signals
- Successful password authentication events for accounts where /etc/shadow contains non-matchable password placeholders ('*', '!', or other markers) indicating SSH-key-only configuration [4d6c2e257329a802].
- Authentication log entries showing successful logins for accounts that should never accept password authentication [4d6c2e257329a802].
- Internet-wide scanning data showing 21.8M+ OpenSSH instances exposed globally, with 59K+ running version 10.6 specifically [4d6c2e257329a802].
- SSH services found on non-standard ports (80, 8080) in addition to standard port 22, expanding attack surface [4d6c2e257329a802].
- Systems running Alpine tiny-cloud images with default 'alpine' account configured for passwordless doas, enabling immediate privilege escalation post-bypass [4d6c2e257329a802].

## Investigation path (ordered)
1. **CVE-2026-123158 disclosure and OpenSSH 10.6p2 release** → Review vulnerability conditions via vendor advisory *(OpenSSH project advisory, NIST NVD)* → Authentication bypass occurs when musl libc's SHA-256/SHA-512 password hashing function (crypt()) returns an error marker for overly long password inputs (exceeding internal length limits), which OpenSSH's timing-attack mitigation logic then compares against /etc/shadow placeholder values for SSH-key-only accounts, causing unintended matches [4d6c2e257329a802].
2. **Identify potentially vulnerable systems** → Asset inventory of Alpine Linux and musl libc-based systems *(CMDB, asset management, SSH banner enumeration)* → Query for systems using musl libc (check ldd --version or presence of /lib/libc.musl*), running OpenSSH < 10.6p2, with PasswordAuthentication enabled and PAM disabled in sshd_config [4d6c2e257329a802].
3. **Internet exposure assessment** → Query external asset databases and internal network scans *(Criminal IP Asset Search, Shodan, internal network scanners)* → Identify SSH services exposed on port 22 and non-standard ports (80, 8080, etc.); extract distribution identifiers from SSH banners (e.g., "SSH-2.0-OpenSSH_10.6 Alpine Linux") to distinguish vulnerable versions from backport-fixed packages [4d6c2e257329a802].
4. **Exploitation hunting in authentication logs** → Correlate successful password authentications against account shadow file configurations *(auth.log, syslog, auditd, SIEM)* → Search for successful password authentication events (sshd accept password, Accepted password) to accounts where /etc/shadow contains placeholder values ('*', '!', '!!', or other non-matchable hashes); these accounts should only accept key-based authentication [4d6c2e257329a802].
5. **Privilege escalation analysis** → Review post-authentication activity for compromised accounts *(process execution logs, sudo/doas audit trails, command history)* → On Alpine tiny-cloud images, check for 'doas' or 'su' execution immediately following SSH login events, especially for default 'alpine' account which has passwordless doas configured for root escalation; trace commands executed as root [4d6c2e257329a802].
6. **Configuration validation** → Verify all five vulnerability conditions on flagged systems *(sshd_config, /etc/shadow, ldd output)* → Exploitability requires: (1) musl libc in use, (2) OpenSSH < 10.6p2, (3) PAM not used for password auth (UsePAM no), (4) PasswordAuthentication yes, (5) accounts exist with non-matchable password placeholders; prioritize remediation for systems meeting all five [4d6c2e257329a802].
7. **Fixed version verification** → Map running versions to Alpine branch-specific fixed packages *(package manager query, uname -r correlation)* → Compare installed OpenSSH package versions against fixed builds per Alpine branch: edge (≥10.6_p2-r0), 3.24 (≥10.3_p1-r2), 3.23 (≥10.2_p1-r1), 3.22 (≥10.0_p1-r11); note that upstream version numbers alone are insufficient—must verify Alpine package revision includes backported fix [4d6c2e257329a802].

## Detection ideas
- **Exploitation detection (heuristic, reconstructed)**: Correlate successful SSH password auth events with accounts configured for key-only authentication. High-confidence indicator when password authentication succeeds for account with non-matchable password hash. Query authentication logs for successful password logins (sshd "Accepted password") to users whose /etc/shadow entry contains placeholder values ('*', '!', '!!', or other non-crypt() output). Requires baseline of which accounts have valid password hashes vs. SSH-key-only accounts. Zero false positives expected if baseline is accurate. Catches CVE-2026-123158 exploitation at the moment of access [4d6c2e257329a802].
- **SIEM correlation rule (query, reconstructed)**: Hunt for successful password authentication to locked/disabled accounts. Adapt to your log format; example uses generic event fields [4d6c2e257329a802].
```query
(EventID=4624 OR (event.category:authentication AND event.outcome:success)) 
AND authentication.method="password" 
AND user.account NOT IN (accounts_with_valid_password_hashes)
```
- **Exposure hunting checklist (heuristic, reconstructed)**: Identify vulnerable configurations before exploitation. All five conditions must be true for exploitability. Run on all Linux systems; prioritize internet-exposed hosts and those with root login enabled or passwordless sudo/doas accounts. Check: (1) System uses musl libc (run `ldd --version` or check for `/lib/libc.musl*`), (2) OpenSSH version < 10.6p2 (run `ssh -V` or query package manager), (3) PAM not used for password auth (grep "UsePAM no" in sshd_config or verify PAM modules not loaded for sshd), (4) PasswordAuthentication yes in sshd_config, (5) Accounts exist with non-matchable password placeholders in /etc/shadow (grep for entries with '*', '!', '!!' in password field that also have .ssh/authorized_keys files) [4d6c2e257329a802].
- **Asset search query (query, reconstructed)**: Identify potentially vulnerable OpenSSH 10.6 instances in internet-wide asset databases before patch release. Requires manual verification of musl libc usage and PAM configuration. Use Criminal IP Asset Search or similar [4d6c2e257329a802].
```query
product: OpenSSH AND product_version: "10.6" AND NOT product_version: "10.6p2"
```
- **Post-exploitation privilege escalation (Sigma, reconstructed)**: Detect privilege escalation via doas/sudo immediately following SSH authentication on Alpine systems. Catches root access after bypass [4d6c2e257329a802].
```sigma
title: Alpine Linux Privilege Escalation via doas/sudo Post-SSH-Login
status: experimental
logsource:
  product: linux
  service: auditd
detection:
  selection_auth:
    type: 'USER_AUTH'
    exe: '/usr/sbin/sshd'
    res: 'success'
  selection_escalation:
    type: 'EXECVE'
    a0|contains:
      - 'doas'
      - 'sudo'
  timeframe: 60s
  condition: selection_auth and selection_escalation
falsepositives:
  - Legitimate administrator SSH access followed by privileged commands
level: high
```

## Pitfalls
- When hunting for exploitation of authentication bypasses, correlate successful password authentications against accounts where /etc/shadow contains non-matchable placeholders ('*', '!', etc.); baseline which accounts should never succeed with password auth over 1–2 weeks before alerting to identify key-only accounts [4d6c2e257329a802].
- SSH services on non-standard ports (80, 8080, etc.) expand attack surface and are missed by port-22-only detections; query service banners and identified protocols, not just port numbers, when hunting for exposed SSH services [4d6c2e257329a802].
- For vulnerability exposure hunting on Alpine Linux or other specialized distributions, extract distribution identifiers from service banners (e.g., "SSH-2.0-OpenSSH_10.6 Alpine Linux") to distinguish between backported fixes and vulnerable versions with identical upstream version numbers; Alpine 10.3_p1-r2 includes the fix even though upstream 10.3 does not [4d6c2e257329a802].
- Authentication bypass vulnerabilities that depend on multiple configuration conditions (libc implementation, PAM usage, account setup) require checklists for exposure hunting; test each condition independently to avoid false negatives. All five conditions (musl libc, OpenSSH < 10.6p2, UsePAM no, PasswordAuthentication yes, placeholder passwords) must be true for CVE-2026-123158 exploitability [4d6c2e257329a802].
- Timing-attack mitigations in authentication code can introduce new vulnerabilities when error conditions from external libraries (like musl crypt()) are not handled distinctly from legitimate comparison failures; hunt for similar patterns in other authentication implementations that call external validation functions [4d6c2e257329a802].
- To detect post-exploitation privilege escalation on Alpine, monitor for 'doas' or 'su' execution immediately following SSH login events, especially for default accounts like 'alpine' that may have passwordless sudo/doas configured in cloud images; < 60 seconds between SSH auth success and privilege escalation is high-confidence malicious [4d6c2e257329a802].
- When a vulnerability requires specific length thresholds to trigger (overly long password inputs here), consider testing specific input lengths during exposure validation to understand the exact trigger condition; for CVE-2026-123158, the musl crypt() length limit that causes error return is not publicly documented but is testable in a lab environment [4d6c2e257329a802].

## Sources
- 4d6c2e257329a802-hunter: https://osintteam.blog/how-to-detect-exposed-ssh-services-on-alpine-linux-and-mitigate-openssh-risks-176031cfcf15?source=rss----2983bc435765---4
