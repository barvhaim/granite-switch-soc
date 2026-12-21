---
agent: hunter
version: 1
updated: '2026-12-15'
last_confirmed: '2026-12-15'
sources: 1
claims: 15
single_source_claims: 14
uncited_claims: 1
confidence: low
from_proposal: 20261205-215537.json
---

# SSH authentication-bypass CVEs: exposure-first hunting (SSHole CVE-2026-123158)

## When it applies
- A newly disclosed pre-auth bypass in sshd. SSHole: OpenSSH on musl libc with PAM disabled accepts oversized passwords (257–1024 bytes). The hash fails and returns '*', which matches accounts whose shadow hash is '*' (password-disabled) [12404fdb4aa23698].
- Exploitation started fast: a first attempt less than 9 h after CVE publication, and root on Alpine honeypots [12404fdb4aa23698].
- Single source (a THN write-up of honeypot research), so treat version and condition details as leads to confirm against the vendor advisory [12404fdb4aa23698].

## Triage signals
- `Accepted password for <user>` on accounts that should be key-only or password-disabled ('*' in /etc/shadow), especially root or the distro default user [12404fdb4aa23698].
- Non-interactive SSH sessions that run id, uname, hostname or whoami within seconds of authentication [12404fdb4aa23698].

## Investigation path
1. **Exposure first (cheapest, clear yes/no).** From the asset inventory, find OpenSSH below the fixed release (card: < 10.6p2) on Alpine or other musl distros. Then check sshd -T for `usepam no` (or a build without PAM). Then list accounts with '*' hashes. Only hosts meeting all three are exploitable [12404fdb4aa23698].
2. Prioritise internet-facing ones. Patch, or set PasswordAuthentication no, as interim mitigation. The interim step is my suggestion; confirm it against the advisory [12404fdb4aa23698].
3. On exposed hosts, search auth logs (/var/log/messages on Alpine, auth.log elsewhere) for password acceptances on those accounts since disclosure [12404fdb4aa23698].
4. For hits, pull session and command history and check for persistence: authorized_keys changes, new users, cron [12404fdb4aa23698].

## Detection ideas
- **Password login on a key-only account (KQL, from card, generalise the list):** Syslog auth/authpriv messages `Accepted password for X`, where X is in your watchlist of accounts with '*' hashes. Build the watchlist from /etc/shadow collection, not by hand. FP: accounts recently switched to password auth [12404fdb4aa23698].
```kql
Syslog
| where Facility in ("auth","authpriv") and SyslogMessage has "Accepted password for"
| extend Account = extract(@"Accepted password for (\S+)", 1, SyslogMessage),
         SrcIP = extract(@"from (\S+)", 1, SyslogMessage)
| where Account in (_GetWatchlist('ssh_password_disabled_accounts') | project SearchKey)
| project TimeGenerated, Computer, Account, SrcIP
```
- **Auth → recon within 5 s (correlation):** a password accept followed by id/uname/hostname exec from the sshd session child. High confidence on a password-disabled account [12404fdb4aa23698].
- Broader variant: alert on any `Accepted password` on hosts where policy says key-only. This survives future bypass bugs with different triggers.

## Pitfalls
- The exploit trigger (oversized password) may not be visible in default logs. Rely on the outcome (an acceptance where none should occur) [12404fdb4aa23698].
- Without a per-account authentication-method baseline, the rule is noisy. Collect shadow state first [12404fdb4aa23698].
- Keep these queries pre-built: the exploitation window after disclosure was hours, not days [12404fdb4aa23698].

## Sources
- 12404fdb4aa23698-hunter: https://thehackernews.com/2026/11/hackers-exploited-openssh-sshole-flaw.html
