---
agent: vuln
version: 1
updated: '2026-12-15'
last_confirmed: '2026-12-15'
sources: 1
claims: 15
single_source_claims: 14
uncited_claims: 1
confidence: low
from_proposal: 20261205-165950.json
---

# Local audit of setuid/setgid C utilities (terminal tools, multiplexers)

## When it applies
- A C program that may be installed setuid or setgid, such as GNU Screen, reads environment variables, parses terminal escape sequences or Unicode, or writes files for the user. [b1e0ccffad14c7ec]

## Patterns (GNU Screen < 5.0.2, CERT Polska disclosure; how the bugs were found is not stated)
1. **Environment variable → unchecked sprintf into a global buffer (CVE-2026-71409).** In attacher.c, SendCmdMessage() appends STY to the global SocketPath with sprintf. SocketPath is built from HOME, so long HOME and STY values overflow it. [b1e0ccffad14c7ec]
2. **Free on an allocation-failure path without setting the pointer to NULL (CVE-2026-71410).** In encoding.c, utf8_handle_comb() frees the global combchars when an allocation fails but leaves the pointer set. The next combining character dereferences freed memory. Combining characters can come from a rogue SSH server's output. [b1e0ccffad14c7ec]
3. **Check as the real user, open as the effective user (CVE-2026-71411).** The hardcopy handler checks permission with the real UID, then opens the file with the effective UID. Swapping in a symlink between the two writes an arbitrary file as root. [b1e0ccffad14c7ec]

## Investigation path
1. Trace each `getenv()` result to sprintf, strcpy or strcat into fixed or global buffers. Pay most attention to code that joins several untrusted values. [b1e0ccffad14c7ec]
2. For each global or static pointer, follow every error path that calls `free()`. Check that the pointer is set to NULL or re-initialised before any later code assumes it is either valid or NULL. Allocation-failure branches are rarely tested. [b1e0ccffad14c7ec]
3. Grep for `access(`/`stat(` followed by `open(`/`fopen(` on the same path in privileged code. Fix pattern: drop to the real UID before opening, or open with O_NOFOLLOW and check with fstat. [b1e0ccffad14c7ec]
4. Find out whether the binary is actually setuid on target distributions: `find / -perm -4000 -name screen`. The impact depends on this. [b1e0ccffad14c7ec]

## Variant hypotheses
- tmux and dtach: socket path construction from the environment, combining-character handlers, and screenshot or log file writers. [b1e0ccffad14c7ec]
- Other terminal emulators' escape-sequence parsers that keep global state between sequences. [b1e0ccffad14c7ec]
- Related allocation-failure cleanup bugs in runtimes: see playbooks/php-worker-reuse-oom-corruption.md.

## Detection ideas
- Find vulnerable hosts with dpkg, rpm or apk queries for screen below 5.0.2, plus a scan for setuid installations. [b1e0ccffad14c7ec]
- auditd watches on /etc/shadow, /etc/passwd and /root/.ssh, flagging writes by effective UID 0 that follow screen hardcopy activity. [b1e0ccffad14c7ec]
- screen segfaults in dmesg or the journal, correlated with unusually long HOME or STY values or with SSH sessions to unfamiliar hosts. [b1e0ccffad14c7ec]

## Pitfalls
- The advisory gives no length thresholds, allocation-failure trigger or race window. Treat exploitability as claimed until you have a PoC. [b1e0ccffad14c7ec]

## Sources
- b1e0ccffad14c7ec: https://cert.pl/en/posts/2026/11/CVE-2026-71409/
