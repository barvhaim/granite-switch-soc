---
agent: vuln
version: 1
updated: '2026-12-15'
last_confirmed: '2026-12-15'
sources: 1
claims: 17
single_source_claims: 16
uncited_claims: 1
confidence: low
from_proposal: 20261129-125803.json
---

# Windows LPE: privileged creation of auxiliary files with attacker-controlled permissions

## When it applies
- A Windows driver or service creates a companion, metadata, recovery or signature file next to a user-supplied input when a privileged process opens that input. [c892fb218fc51be1-vuln]
- New mitigation features that add file-based authentication or validation, which are fresh and lightly tested code (e.g. the CLFS authentication feature from October 2025). [c892fb218fc51be1-vuln]
- See also playbooks/symlink-following-in-file-operations.md for generic link-following.

## Root cause pattern
The file is created in the privileged opener's security context, but its permissions come from the original file, which the attacker controls. The path is resolved where the attacker can redirect it. SignDrop: clfs.sys creates a `.cnpf` companion file when a privileged process opens a prepared log. An object-manager symlink redirects that creation anywhere, producing a SYSTEM-owned file that a standard user can write. Permissions are decided when the attacker creates the log, and the companion is created later at privileged open time: a TOCTOU across a privilege boundary. [c892fb218fc51be1-vuln]

## Investigation path
1. **Read the new feature's code and docs first.** List every file it creates and when (create vs open), under which token, and where the ACL comes from (inherited from the parent or the original file, or explicit). [c892fb218fc51be1-vuln]
2. **Mismatch check:** if the creation context is privileged but the ACL source is attacker-controlled, you have a write primitive candidate. [c892fb218fc51be1-vuln]
3. **Redirect the path:** test object-manager symbolic links (and directory junctions or mount points) on the companion path. Check whether the creation follows them in the privileged context. [c892fb218fc51be1-vuln]
4. **Find a privileged opener you can trigger.** Look for services that open user-supplied files on request. In SignDrop, Defender's update interface made the antimalware service open the prepared log. Antimalware scanners, indexers, backup agents and update services are good candidates. [c892fb218fc51be1-vuln]
5. **Turn the write into execution** and reproduce on the claimed builds. Note the config gate: the CLFS authentication Mode registry value at `HKLM\SYSTEM\CurrentControlSet\Services\CLFS\Authentication\Mode` must be 0 (enforced) or 1 (learning). Also note the preconditions: Defender enabled, visible UAC prompt side effects. [c892fb218fc51be1-vuln]
6. **Check both sides of the mitigation.** Setting Mode to disable authentication reopens the older CLFS memory-corruption surface the feature was meant to close. Hunt both. [c892fb218fc51be1-vuln]

## Variant hypotheses
- Other kernel file-system and storage drivers that write auxiliary files when opening user input. [c892fb218fc51be1-vuln]
- Other authenticated or signed file formats whose signature or metadata sidecar files are created at open time. [c892fb218fc51be1-vuln]
- Other antimalware engines as triggers. The author claims this, but only Defender was tested. [c892fb218fc51be1-vuln]

## Detection ideas
- A standard-user process creates a CLFS log, then soon after a privileged service (especially antimalware) opens it, and a `.cnpf` file appears outside normal CLFS locations. [c892fb218fc51be1-vuln]
- Inventory the CLFS authentication Mode value. Changes from 0/1 to a disabled mode show defenders working around the bug and reopening the old surface. [c892fb218fc51be1-vuln]

## Pitfalls
- The public PoC was confirmed, but an independent lab (78researchlab) judged it unreliable for operational use. Record the failure modes and preconditions when you reproduce. [c892fb218fc51be1-vuln]
- The write-to-SYSTEM-shell step is not documented. Don't assume which file was overwritten. [c892fb218fc51be1-vuln]
- This author has a pattern of releasing exploits on Patch Tuesday. Expect new public LPEs on that cadence as code-audit practice targets. [c892fb218fc51be1-vuln]

## Sources
- c892fb218fc51be1-vuln: https://thehackernews.com/2026/11/new-signdrop-zero-day-exploit-turns.html (SignDrop CLFS .cnpf companion file LPE via Defender trigger)
