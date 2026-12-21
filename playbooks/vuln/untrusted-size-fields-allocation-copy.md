---
agent: vuln
version: 1
updated: '2026-12-15'
last_confirmed: '2026-12-15'
sources: 2
claims: 18
single_source_claims: 18
uncited_claims: 0
confidence: medium
from_proposal: 20261205-220743.json
---

# Untrusted size fields → overflowed allocation or undersized copy destination

(Related, not loaded here: playbooks/kernel-netstack-preauth-lifetime-bugs.md.)

## When it applies
- Parsers that restore saved state from files (frozen state, checkpoints, session saves), reached through a command-line option. [c1ce02da5cc7be8e]
- Network protocols where the client negotiates a buffer or cache size, especially before authentication. [d1d2f10d765430e0]

## Root cause patterns
1. **Integer overflow before allocation.** GNU m4 ≤1.4.21: `reload_frozen_state()` in src/freeze.c overflows on sizes from a file loaded with `-R`, producing an oversized allocation and a crash (DoS only). [c1ce02da5cc7be8e]
2. **Negotiated size never checked at copy time.** Linux nfsd (NFS2ROOT, CVE-2026-99362): before authentication, an NFSv4.1 client can set the reply cache size to zero (CREATE_SESSION parameters). The server then copies an 80-byte reply into the empty buffer: a 61-byte heap overflow, 40 bytes of it attacker-controlled. The bug was introduced in 2014 (commit 47ee52986472, Linux 3.16+). [d1d2f10d765430e0]

## Investigation path
1. **Enumerate entry points that load serialized state:** CLI options such as `-R`, config loads, cache files. Treat each as a trust boundary even in old utilities. [c1ce02da5cc7be8e]
2. **Follow size fields to malloc/calloc/xmalloc.** Look for multiplication or addition before the call without an overflow check. Grep `malloc.*\*` in the deserialization paths. [c1ce02da5cc7be8e]
3. **Craft the file.** Set extreme size values and confirm whether the result is an oversized-allocation abort (DoS) or a wrapped small allocation followed by a large write (memory corruption). Report only the impact you observed. [c1ce02da5cc7be8e]
4. **For protocols, list every client-controlled size in the pre-auth window,** including boundary values such as 0, 1 and the maximum. Trace each into the code that later fills the buffer (replies, caches, session slots). [d1d2f10d765430e0]
5. **At every memcpy/copy into a negotiated buffer,** check that destination capacity is compared with source length. [d1d2f10d765430e0]
6. **For exploitability, show the full chain:** corruption, a leak to defeat ASLR (NFS2ROOT leaked about 3.8 KB of kernel memory), payload placement through request sequencing, and the trigger (connection close ran the attacker's command as root). Anything less is incomplete. [d1d2f10d765430e0]
7. **Report through CVD** (the m4 bug went through CERT Polska; fix commit 69aef802fb25). [c1ce02da5cc7be8e]

## Variant hypotheses
- Other state-restore parsers in GNU and other old C tools; other macro processors. [c1ce02da5cc7be8e]
- In-kernel ksmbd, the iSCSI target and other file-sharing servers: client-sized buffers before authentication. [d1d2f10d765430e0]
- The NFS fix needed two commits (5d5a72e965c8, 241848cc774e). Check whether the copy path is sized in more than one place. [d1d2f10d765430e0]

## Detection ideas
- `dmesg | grep nfsd4_check_resp_size` fires on every NFS2ROOT attempt. [d1d2f10d765430e0]
- Shells whose parent is a kworker; kernel oopses with nfsd4_*/svc_* frames; bursts of short NFSv4.1 sessions to 2049 from one source (baseline clustered clients first). [d1d2f10d765430e0]

## Pitfalls
- An overflow that only makes an allocation too large and abort is DoS, not RCE. The m4 card leaves open which arithmetic overflows (one source). [c1ce02da5cc7be8e]
- Automated systems found NFS2ROOT independently of a human researcher, so expect collisions on pre-auth kernel bugs. [d1d2f10d765430e0]

## Sources
- c1ce02da5cc7be8e: https://cert.pl/en/posts/2026/11/CVE-2026-107189/
- d1d2f10d765430e0: https://securityaffairs.com/204204/security/nfs2root-12-year-old-linux-nfs-flaw-gives-attackers-root.html
