---
agent: hunter
version: 1
updated: '2026-12-15'
last_confirmed: '2026-12-15'
sources: 2
claims: 40
single_source_claims: 24
uncited_claims: 1
confidence: medium
from_proposal: 20261129-124322.json
---

# Linux web/mail server intrusion: PHP web shells via auto_prepend_file, .bashrc sudo hijack, in-memory reverse shells, Go RATs (CL-UNK-1211 / SysGoRAT)

## When it applies
- Government or Plesk-hosted Linux servers (PHP, qmail) showing php-fpm spawning shells, unexpected PHP config changes, or Go binaries with system-like names. Example: CL-UNK-1211, Oct 2025–Apr 2026 [acb8dfd16f4d5560][6aca75eb89cc0e00].
- Scripts on the host with conversational, step-by-step comments addressed to the operator. This suggests LLM-generated payloads or an agent framework [acb8dfd16f4d5560][6aca75eb89cc0e00].
- Objective is credentials, database dumps and mailbox mining for social-media account takeover [6aca75eb89cc0e00][acb8dfd16f4d5560].

## Triage signals
- `auto_prepend_file` set in php.ini or conf.d under /etc/php/ or /opt/plesk/php/, pointing to a PHP file in a lib path (e.g. /usr/lib/php/<plausible_name>.php). Every PHP request then loads the shell [acb8dfd16f4d5560].
- php-fpm / apache / nginx as the parent of bash/sh with network activity [acb8dfd16f4d5560].
- Three credential theft methods, in order:
  1. .bashrc alias for `sudo` that shows a fake prompt and logs the password to a file named to look like vendor logs (a SolarWinds-themed name in one source) [acb8dfd16f4d5560][6aca75eb89cc0e00].
  2. Code injected into PHP login pages that records admin credentials [6aca75eb89cc0e00].
  3. grep/find sweeps for cleartext DB/SMTP/email passwords in configs and shell history [6aca75eb89cc0e00].
- In-memory reverse shells: `mkfifo /tmp/f` + nc + `bash -i`, `/dev/tcp/` redirects, python socket/subprocess. One source counted seven separate C2 servers [acb8dfd16f4d5560].
- GSocket/gs-netcat running from /dev/shm under a kernel-thread-like name such as `[kcached]` [acb8dfd16f4d5560].
- Go RAT using WebSocket C2 over 443 with a hard-coded IP. Commands include shell, list_dir, control/screenshot, proxy_connect/data/close. Persistence via a systemd unit (sys-update.service-style) and 5-minute cron. Binaries renamed to sys-control-client, pip2.7, ea_install, semanage [acb8dfd16f4d5560][6aca75eb89cc0e00].
- Privilege escalation: LinPEAS, then PwnKit (CVE-2021-4034), then SUID copies of python/bash with hidden lib-like names (.libpython-helper, .libsystemd-helper, .tourch) [acb8dfd16f4d5560].
- Mailbox mining: PHP scripts walking /var/qmail/mailnames/*/Maildir/cur/ looking for social-media keywords in headers, plus a shell script that zips mailboxes (it failed on syntax errors in one source) [6aca75eb89cc0e00][acb8dfd16f4d5560].
- DB exfil progression: TOP 100 sample to sqlite, then full CSV dumps, then tar, then nc or file-hosting upload (transfer.sh/bashupload/catbox-type services) [acb8dfd16f4d5560].
- Anti-forensics: bulk deletion of auth, history, mail, OS and web logs; scripts that check the attacker IP is gone from logs; timestomping; pgrep/pkill against the EDR; planted fake "red team" markers [acb8dfd16f4d5560][6aca75eb89cc0e00].

## Investigation path (ordered)
1. **Start from EDR process lineage**: php-fpm/web server → shell. List every child command line in the window [acb8dfd16f4d5560].
2. **PHP config sweep on every web host**: `grep -R "auto_prepend_file\|auto_append_file" /etc/php /opt/plesk/php /etc/php*/ 2>/dev/null`. Any non-empty value outside your known modules is a finding. Hash and collect the target file, and also check .user.ini and .htaccess `php_value` [acb8dfd16f4d5560].
3. **Collect and statically read the scripts**: decode Base64 layers, then look for section headers and conversational annotations ("Step 1:", "we need to", "this will"). Record any tooling switches within the intrusion. These features point to AI generation; they are not attribution [acb8dfd16f4d5560][6aca75eb89cc0e00].
4. **Dotfile integrity**: diff every user's .bashrc/.bash_profile/.profile against a known-good copy. Look for `alias sudo=`, `su`, `ssh` or `read -s`, and find the log file the alias writes to [acb8dfd16f4d5560].
5. **Login page integrity**: diff login/auth PHP files against vendor or VCS copies to find credential loggers [6aca75eb89cc0e00].
6. **Reverse engineer Go binaries**: list command types and persistence methods, and get the C2 from strings or config. Then sweep for the systemd units and cron entries it creates [acb8dfd16f4d5560][6aca75eb89cc0e00].
7. **Privilege escalation artifacts**: `find / -perm -4000 -newer /etc/hostname` for SUID binaries in odd places; pkexec exploitation traces (PwnKit) [acb8dfd16f4d5560].
8. **Network**: list all reverse shell destinations from process and netflow data, not just the RAT C2. Look for outbound WebSocket upgrades from non-browser processes [acb8dfd16f4d5560][6aca75eb89cc0e00].
9. **Mail and DB scope**: which mailboxes were read or zipped, and whether social-media password-reset mails were accessed. Which tables were dumped and uploaded. Assume follow-on account takeover [6aca75eb89cc0e00][acb8dfd16f4d5560].
10. **Anti-forensics gaps**: logs are likely wiped, so rely on EDR or remote syslog. Confirm any "red team" marker out-of-band before you dismiss the activity [6aca75eb89cc0e00][acb8dfd16f4d5560].

## Detection ideas
- **auto_prepend_file change (Sigma, reconstructed; card's version was broken)**: the card's rule filtered on CommandLine for a file event. Use file content/FIM or process command line instead. FP: legitimate APM agents (New Relic etc.) and Plesk modules use prepend, so allowlist their paths [acb8dfd16f4d5560].
```sigma
title: PHP auto_prepend_file Set via Command Line
logsource:
  product: linux
  category: process_creation
detection:
  selection:
    CommandLine|contains: 'auto_prepend_file'
  filter_read:
    Image|endswith: ['/grep', '/php']
  condition: selection and not filter_read
level: high
```
  Pair with FIM on /etc/php/**/ *.ini and /opt/plesk/php/**/ *.ini, and a daily script that alerts when the value differs from baseline. Evasion: auto_append_file, .user.ini, .htaccess [acb8dfd16f4d5560].
- **Named-pipe or /dev/tcp reverse shell (Sigma, reconstructed)**: process command line contains (`mkfifo` AND (`nc ` OR `ncat`)) OR `/dev/tcp/` OR (`python` AND `socket` AND `subprocess`). Rare in admin work; baseline CI. Evasion: compiled shells, gsocket [acb8dfd16f4d5560][6aca75eb89cc0e00].
- **Web server → shell (high value, cheap)**: parent in (php-fpm*, apache2, httpd, nginx), child in (sh, bash, dash, python*, perl, nc). Tune out known CMS cron wrappers [acb8dfd16f4d5560].
- **.bashrc sudo alias (cheap yes/no hunt)**: `grep -HnE "alias +(sudo|su|ssh)=" /root/.bashrc /home/*/.bashrc /home/*/.bash_profile /etc/bash.bashrc`. Any hit needs review [acb8dfd16f4d5560].
- **Process masquerade in /dev/shm**: a process whose /proc/PID/exe is under /dev/shm or /tmp, or whose name is in [brackets] but has an exe link (real kernel threads have none) [acb8dfd16f4d5560].
- **Mail directory enumeration (Sigma, reconstructed)**: CommandLine contains /var/qmail/mailnames/ or Maildir/cur from php, find, grep or zip run by a non-mail service user. Adjust paths for Postfix/Dovecot [6aca75eb89cc0e00][acb8dfd16f4d5560].
- **New systemd unit or short-interval cron**: new file in /etc/systemd/system/*.service whose ExecStart is in /usr/local/bin, /tmp or a hidden path; cron entries `*/5` that weren't there before [acb8dfd16f4d5560].
- **AI-generated script triage (heuristic, reconstructed)**: in .php and .sh files created in the last 90 days under web roots and /tmp, flag a comment-to-code ratio above 30% plus phrases like "Step 1:", "Now we", "This will". Manual review only; fails if comments are stripped [6aca75eb89cc0e00][acb8dfd16f4d5560].
- **SysGoRAT YARA (from card, fix precedence)**: the card's condition `uint16(0)==0x5a4d or uint32(0)==0x464c457f and …` binds wrong. Wrap the magic checks in parentheses. String-based, so trivially evaded [6aca75eb89cc0e00].

## Pitfalls
- Logs on the host may be wiped, and the actor checks that its IP has been removed. Collect remote or EDR telemetry first [acb8dfd16f4d5560].
- Fake red-team markers exist to make you stand down. Verify engagements out-of-band [6aca75eb89cc0e00].
- The card's .bashrc Sigma filter (`User startswith root` excluded) misses root's own .bashrc, which was the one abused for sudo theft. Don't use it as written [6aca75eb89cc0e00].
- Initial access is undisclosed. A React2Shell (CVE-2025-55182) scanner appears in the tooling (one source), so check exposed Next.js/React apps too [acb8dfd16f4d5560].
- Secondary reporting ties this cluster to ARTEX/CyberStrikeAI agentic frameworks, but that link comes from separate reporting. Keep CL-UNK-1211 separate from VAPOR PANDA/Storm-0940 (see ai-agent-orchestrated-intrusions.md) [6aca75eb89cc0e00].

## Sources
- 6aca75eb89cc0e00-hunter: https://thehackernews.com/2026/11/government-linux-servers-targeted-with.html
- acb8dfd16f4d5560-hunter: https://unit42.paloaltonetworks.com/ai-campaign-targets-linux-infrastructure/
