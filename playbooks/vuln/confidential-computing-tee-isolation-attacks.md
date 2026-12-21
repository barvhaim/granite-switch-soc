---
agent: vuln
version: 1
updated: '2026-12-15'
last_confirmed: '2026-12-15'
sources: 1
claims: 11
single_source_claims: 11
uncited_claims: 0
confidence: low
from_proposal: 20261129-130219.json
---

# Confidential-computing isolation attacks (SEV-SNP and similar TEEs)

## When it applies
- Assessing whether a malicious hypervisor, firmware or PCIe device can read or modify confidential VM memory or forge attestation. [d93f5e12f3c1794f-vuln]
- Advisories that combine microcode, SEV firmware, BIOS and EDK II fixes. [d93f5e12f3c1794f-vuln]

## Where to look first (not the guest software surface)
My pre-read plan focused on GHCB and guest kernel surfaces and missed both real bugs. Start with:
1. **Boot-time initialization of protection tables.** The PSP writes RMP entries to DRAM at startup, including the entry that protects the RMP itself. Check that the writes reach DRAM, that the table's self-protection is set first or atomically, and that verification reads the final state from the real destination. [d93f5e12f3c1794f-vuln]
2. **Firmware that the threat model distrusts but that can still change routing.** Mior: modified UEFI left the memory-routing settings unlocked and redirected PSP writes to GPU memory. The card returned the expected values on read-back, so boot completed while the RMP self-protection entry was never written. [d93f5e12f3c1794f-vuln]
3. **Error and abort paths of privileged state transitions** (VM launch failure, suspend, teardown). Skyfall: an intentionally failed VM start left part of the saved VM state in cache without cleanup, and Transient Scheduler Attack timing then read it from the hypervisor. [d93f5e12f3c1794f-vuln]

## Reproduced impact (lab, one source)
- Mior on EPYC 9135 (Zen 5): the hypervisor rewrote RMP protections and enabled debug on a confidential VM. VM memory reads and writes succeeded in 1,000 of 1,000 attempts. The attacker copied a benign VM's measurement to forge attestation. Zen 3/4 were untested. [d93f5e12f3c1794f-vuln]
- Skyfall on Zen 3/Zen 4 (EPYC 7313, 9124, 9334): recovered register values and a disk-encryption key. It reads three fixed cache lines per page (offsets 0x0c0, 0x380, 0x3c0). It also read decrypted microcode updates and SMM registers. [d93f5e12f3c1794f-vuln]

## Variant checks
- Any security co-processor that writes protection metadata to memory (TDX module, CCA RMM, TrustZone TZASC setup): can BIOS or a PCIe device redirect, intercept or lie on read-back? [d93f5e12f3c1794f-vuln]
- For side channels, check which secrets land at the leakable offsets (register save areas, key structs) before judging impact. [d93f5e12f3c1794f-vuln]
- Separate the preconditions: Mior needs a BIOS modification plus a PCIe device, while Skyfall needs only a malicious standard hypervisor. The latter matters more for cloud. [d93f5e12f3c1794f-vuln]

## Pitfalls
- Fixes span microcode, SEV firmware, platform firmware and BIOS. Record which combination is sufficient and how a tenant verifies it through attestation TCB values. Guidance was incomplete. [d93f5e12f3c1794f-vuln]

## Sources
- d93f5e12f3c1794f-vuln: https://thehackernews.com/2026/11/new-mior-and-skyfall-attacks-let-rogue.html
