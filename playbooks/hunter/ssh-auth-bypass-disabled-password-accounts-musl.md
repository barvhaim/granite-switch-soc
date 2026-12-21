---
agent: hunter
version: 1
updated: '2026-12-15'
last_confirmed: '2026-12-15'
sources: 1
claims: 21
single_source_claims: 21
uncited_claims: 0
confidence: low
from_proposal: 20261205-164427.json
---

# SSH authentication bypass on password-disabled accounts (OpenSSH + musl crypt '*' sentinel)

## When it applies
- Linux hosts on musl libc (Alpine, OpenWrt, Buildroot, Yocto) running OpenSSH with password authentication enabled and PAM not in use, where some accounts have `*` as the shadow hash [0104ffe0a06b05b6].
- A password longer than 256 bytes makes musl `crypt()` fail and return `*`; OpenSSH compares that to the stored `*` and accepts the login [0104ffe0a06b05b6].
- Official AWS/Azure Alpine images: the default `alpine` account has a `*` hash and passwordless `doas`, so the bypass leads straight to root [0104ffe0a06b05b6].

## How it was found (reusable research method)
1. Automated (AI-agent) testing: ~17,600 auth attempts across OpenSSH configs, malformed hashes and oversized passwords [0104ffe0a06b05b6].
2. Root cause in libc source: musl `crypt()` returns `*` on failure [0104ffe0a06b05b6].
3. Commit history: the extra hashing came from the 2016 CVE-2016-6210 fix (hash even for disabled accounts to stop timing-based username enumeration) [0104ffe0a06b05b6].
4. Audit of cloud images for default accounts and privilege paths [0104ffe0a06b05b6].
- General lesson: anti-timing dummy operations create new error paths; look for failure sentinels (`*`, -1, NULL) that can equal a stored value [0104ffe0a06b05b6].

## Exposure hunt (do this first)
1. Find musl hosts: `ldd --version 2>&1 | grep -i musl` or OS inventory (Alpine/OpenWrt/Yocto) [0104ffe0a06b05b6].
2. Check `sshd -T | grep -Ei 'passwordauthentication|usepam'`: exploitable when PasswordAuthentication yes and UsePAM no/absent [0104ffe0a06b05b6].
3. List `*`-hash accounts: `awk -F: '$2=="*"{print $1}' /etc/shadow` (e.g. `grep ^alpine: /etc/shadow`) [0104ffe0a06b05b6].
4. Check doas/sudo rules for those accounts [0104ffe0a06b05b6].

## Exploitation hunt
- Cheap first step: `grep 'Accepted password' /var/log/messages` (Alpine) or auth.log, then match users against the `*`-hash list [0104ffe0a06b05b6].
- **KQL (reconstructed)**: populate the disabled-account list from config management or shadow scans per host [0104ffe0a06b05b6].
```kql
let disabled = datatable(Computer:string, User:string) [ /* from shadow scans */ ];
Syslog
| where Facility in ("auth", "authpriv")
| where SyslogMessage has "Accepted password for"
| extend User = extract(@"Accepted password for (\S+)", 1, SyslogMessage)
| join kind=inner disabled on Computer, User
```
- **Sigma (reconstructed)**: `Accepted password` for any account on hosts that should be key-only. Low FP where key-only is policy [0104ffe0a06b05b6].
```sigma
title: Password Login on Key-Only or Password-Disabled Account
status: experimental
logsource:
  product: linux
  service: sshd
detection:
  selection:
    message|contains: 'Accepted password for'
  filter_allowed:
    message|contains: ['Accepted password for <allowed_user>']
  condition: selection and not filter_allowed
level: high
```
- Follow-on: `doas`/`sudo` to root shortly after such a login [0104ffe0a06b05b6].
- What breaks it: hosts that don't ship sshd logs; the oversized password itself is not logged, so detection relies on the account/method mismatch [0104ffe0a06b05b6].

## Pitfalls
- Glibc systems are not affected by this sentinel behaviour; scope to musl [0104ffe0a06b05b6].
- Other disabled markers (`!`, `!!`) are not covered by this report; don't assume they are safe or unsafe without testing [0104ffe0a06b05b6].
- Container and embedded images (Alpine, OpenWrt) are often missing from asset inventory; include them [0104ffe0a06b05b6].
- Mitigation: key-only SSH (PasswordAuthentication no) removes the exposure regardless of patch state [0104ffe0a06b05b6].

## Sources
- 0104ffe0a06b05b6-hunter: https://www.bleepingcomputer.com/news/security/openssh-flaw-lets-attackers-log-into-password-disabled-linux-accounts/
