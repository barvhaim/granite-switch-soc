---
agent: vuln
version: 1
updated: '2026-12-15'
last_confirmed: '2026-12-15'
sources: 1
claims: 40
single_source_claims: 29
uncited_claims: 11
confidence: low
from_proposal: 20261203-082909.json
---

# Hypervisor Nested Virtualization: Incomplete Reset and Use-After-Free Bugs

## When it applies
- Auditing hypervisor code that implements nested virtualization (KVM, Xen, VMware, Hyper-V)
- Investigating use-after-free vulnerabilities in hypervisor page table or control structure management
- Reviewing security patches for hypervisors, especially fixes that modify reset or restore paths
- Hunting for variants of incomplete-reset bugs in nested VM lifecycle events

## Root cause pattern
Nested virtualization allows a guest VM to run its own nested VMs, requiring the hypervisor to manage multiple layers of page tables, control blocks, and VM context structures. When a nested VM undergoes a lifecycle transition (INIT signal, reset, teardown), the hypervisor must reset ALL associated state—not just the primary control block.

Incomplete-reset bugs occur when a security patch or refactor changes one part of the reset sequence but misses associated pointers or references. The result: a dangling pointer to freed memory that the hypervisor continues to trust as valid, enabling use-after-free exploitation from the guest. [c7b209f2aed89407-vuln]

Key indicators:
- Security patch that moves or replaces reset logic for one structure (control block, page table root)
- Pointers or references to memory freed during the reset that are NOT explicitly reinitialized
- Nested VM lifecycle events (INIT, RESET, teardown) where multiple structures must be synchronized
- Use-after-free where the freed memory can be reallocated by the guest with attacker-controlled data

## Investigation path

### Finding incomplete-reset bugs
1. **Enumerate nested VM lifecycle events**: Identify all code paths that reset, restore, or tear down nested VM state: INIT signal handling, nested VM destruction, context switches, save/restore operations. [c7b209f2aed89407-vuln]
2. **Map all associated state for each event**: For each lifecycle event, list every pointer, control block, page table root, descriptor table, and reference that is allocated or published during nested VM creation. Check if the reset path explicitly reinitializes ALL of them. [c7b209f2aed89407-vuln]
3. **Audit security patches that touch reset paths**: When a patch changes reset logic (e.g., switching from one control block to another), diff the before and after to identify which pointers are reset and which are not. Look for comments like "switch to outer VM's control block" without corresponding pointer updates. [c7b209f2aed89407-vuln]
4. **Trace pointer lifetimes across context switches**: Follow each pointer from allocation through publication (storing in a global or VM-scoped structure) to deallocation. If a pointer is published before the allocation completes, or survives after deallocation, that's a use-after-free candidate. [c7b209f2aed89407-vuln]
5. **Check for memory reuse opportunities**: After identifying a dangling pointer, determine whether the guest can trigger reallocation of the freed page and control its contents. If the freed page becomes a guest-controlled buffer, the dangling pointer turns guest data into trusted hypervisor structures. [c7b209f2aed89407-vuln]

### Reproducing use-after-free in nested page tables
1. **Set up nested virtualization environment**: Requires a hypervisor (KVM on AMD hardware in the CVE-2026-99312 case) with nested virtualization enabled. Guest VM must have root access to control nested VM operations. [c7b209f2aed89407-vuln]
2. **Trigger the lifecycle event that leaves the pointer dangling**: For CVE-2026-99312, this was sending an INIT signal to the nested VM. The INIT handler freed the nested page table but did not reset the pointer to it. [c7b209f2aed89407-vuln]
3. **Wait for kernel to reallocate the freed page**: After the pointer is left dangling, the hypervisor kernel may reallocate the freed page for other purposes. If the guest can influence what data fills the page (via memory allocation, file I/O, or other guest operations), it can inject controlled data. [c7b209f2aed89407-vuln]
4. **Spray or shape heap to place attacker-controlled data in the freed page**: Use guest-controlled operations to allocate memory or trigger kernel operations that write predictable data into the freed page. For page table exploitation, the goal is to place forged page table entries in the freed page. [c7b209f2aed89407-vuln]
5. **Trigger hypervisor dereference of the dangling pointer**: Once the freed page contains attacker-controlled data, trigger a hypervisor operation that dereferences the dangling nested page table pointer. The processor will interpret the attacker's data as page table entries, translating guest-controlled virtual addresses to arbitrary physical addresses. [c7b209f2aed89407-vuln]
6. **Confirm arbitrary physical memory access**: For read access, map the guest's nested page table to point to host physical memory containing identifiable data (kernel version banner, host RAM patterns). Read from the guest and confirm you retrieved host data. For write access, use a witness module or checksum in the host to confirm guest writes landed in host memory. [c7b209f2aed89407-vuln]

## Exploitation primitives
Successful use-after-free in nested page table management provides:
- **Arbitrary physical memory read**: Guest can read ~127 GB of host RAM by mapping host physical addresses through the controlled nested page table [c7b209f2aed89407-vuln]
- **Arbitrary physical memory write**: Guest can write chosen bytes to host kernel memory by forging nested page table entries that map guest-writable pages to host physical addresses [c7b209f2aed89407-vuln]
- **Host kernel compromise**: Write access to host kernel memory enables code injection, control flow hijacking, or disabling security features

## Variant hypotheses
- **Other hypervisors with nested virtualization**: Check KVM on Intel (nested VMX), Xen nested HVM, VMware nested ESXi, Hyper-V nested virtualization for similar incomplete-reset patterns in INIT, RESET, or restore paths. [c7b209f2aed89407-vuln]
- **Other lifecycle events in the same hypervisor**: If INIT signal handling has incomplete reset, check nested VM teardown, context switches between nested VMs, save/restore (VM migration), and nested VM creation error paths. [c7b209f2aed89407-vuln]
- **Other security patches that move reset logic**: Search hypervisor commit history for patches that contain "reset", "restore", or "switch" in nested virtualization code. For each patch that changes where a control block or page table root is reset, check if associated pointers are also updated. [c7b209f2aed89407-vuln]
- **PatchSlop research dataset**: The post cites research showing 3.2% of kernel vulnerabilities are introduced by fixes. Mine the PatchSlop dataset for other hypervisor patches that introduced new bugs. [c7b209f2aed89407-vuln]

## Detection ideas
- **Kernel instrumentation for nested page table pointer validation**: After INIT or reset operations, verify that nested page table pointers are either NULL or point to currently-allocated memory. Alert if a pointer remains valid after the page it references has been freed. [c7b209f2aed89407-vuln]
- **Monitor for unexpected nested VM operations from guest**: Flag INIT signals or nested VM resets triggered at unusual rates or in unexpected sequences, especially from guests that subsequently attempt memory operations outside normal ranges.
- **Host memory access anomaly detection**: Track which physical memory ranges are accessed by guest VMs through nested page tables. Alert on guest access to host kernel memory regions or memory not assigned to that guest's VM.
- **Lateral movement indicators from VMs**: Since hypervisor telemetry for nested page table manipulation does not exist, look for behavioral indicators in guest activity: unexpected outbound connections, file access, or privilege escalation attempts that suggest a guest has gained host memory access. [c7b209f2aed89407-vuln]

## Pitfalls
- **Incomplete-reset bugs are subtle**: A structure can appear properly reset if the primary control block is updated, but associated pointers (page tables, descriptor tables, cached references) may remain dangling. Always enumerate ALL associated state, not just the primary structure mentioned in the patch. [c7b209f2aed89407-vuln]
- **Exploitation requires precise timing and heap shaping**: The gap between pointer dangling and hypervisor dereference may be narrow. However, researchers achieved reliable exploitation on live cloud environments (DigitalOcean), proving the bug is practically exploitable, not just theoretical. [c7b209f2aed89407-vuln]
- **No hypervisor telemetry for guest nested page table manipulation**: Traditional hypervisor logs and monitoring tools do not capture nested page table pointer states or detect when guests access host memory through use-after-free primitives. Detection must rely on indirect indicators like guest behavior changes or witness modules in the host kernel. [c7b209f2aed89407-vuln]
- **Security patches themselves are attack surfaces**: Fixes that touch complex state transitions are high-value targets for variant hunting. Audit patches for moved or partial reset logic, especially when the fix only addresses the reported issue without comprehensively reviewing associated state. [c7b209f2aed89407-vuln]

## Real-world context
CVE-2026-99312 was introduced by a 2022 security fix for CVE-2022-3344. The 2022 patch switched the reset path to use the outer VM's control block but failed to reset the nested page table pointer, leaving it pointing to freed memory. The bug remained undetected for years until researchers demonstrated arbitrary read/write access to host memory from a guest VM on a live DigitalOcean AMD Droplet. [c7b209f2aed89407-vuln]

The vulnerability affects AMD-based KVM hosts with nested virtualization enabled, a common configuration in cloud environments. Cloud providers using AMD processors (DigitalOcean confirmed affected) needed to deploy kernel patches or use live-patching to remediate without rebooting customer VMs. [c7b209f2aed89407-vuln]

## Takeaways
- When reviewing hypervisor patches that change reset or restore paths, verify that ALL associated state is reset, especially memory management pointers (page tables, control blocks, descriptor tables) not just the primary structure being fixed. [c7b209f2aed89407-vuln]
- To find variants of incomplete-reset bugs in KVM, search for INIT, RESET, and restore operations in nested virtualization code paths, then check if every pointer or reference in the affected context gets explicitly reinitialized. [c7b209f2aed89407-vuln]
- Use-after-free in hypervisor page table management creates arbitrary physical memory access: once the freed page is reallocated, attacker-controlled data becomes trusted page table entries that the processor follows without additional checks. [c7b209f2aed89407-vuln]
- Security fixes themselves are high-value targets for variant hunting: audit patches that touch complex state transitions for missed cleanup, especially when the fix moves or replaces only part of a reset sequence. Research shows 3.2% of kernel vulnerabilities are introduced by fixes. [c7b209f2aed89407-vuln]
- In nested virtualization architectures, every VM context switch and nested VM lifecycle event (creation, reset, teardown) is a trust boundary where stale pointers can survive into the wrong context—enumerate these transitions and check pointer lifetimes across them. [c7b209f2aed89407-vuln]
- To reproduce hypervisor memory corruption from guest: need root in guest, trigger the state transition that leaves the pointer dangling (INIT signal to nested VM in this case), wait for kernel to reuse the page, then spray controlled data to fill the freed page with malicious structures (forged page table entries). [c7b209f2aed89407-vuln]

## Sources
- c7b209f2aed89407-vuln: https://thehackernews.com/2026/11/new-linux-kvm-flaw-cve-2026-99312-lets.html (CVE-2026-99312: KVM AMD nested virtualization use-after-free in nested page table pointer, introduced by CVE-2022-3344 fix, allows guest root to read 127 GB host RAM and write to host kernel memory)
