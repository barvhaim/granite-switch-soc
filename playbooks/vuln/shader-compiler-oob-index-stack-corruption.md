---
agent: vuln
version: 1
updated: '2026-12-15'
last_confirmed: '2026-12-15'
sources: 1
claims: 25
single_source_claims: 18
uncited_claims: 7
confidence: low
from_proposal: 20261214-081234.json
---

# Shader Compiler Out-of-Bounds Index Stack Corruption for VM Escape

## When it applies
- Auditing GPU virtualization layers (virglrenderer, Venus, gfxstream) that parse guest-supplied shader bytecode
- Investigating VM escape vulnerabilities in ChromeOS ARCVM, Android crosvm, or similar virtio-GPU environments
- Analyzing shader compiler code that processes TGSI, SPIR-V, or GLSL shaders with large array declarations
- Hunting for variants after a bounds-check patch in shader parsing code

## Root cause in one sentence
Missing bounds check on shader storage buffer object (SSBO) index in the instruction path allows guest to write out-of-bounds into host stack arrays, corrupting saved frame pointer and return address to achieve arbitrary code execution in host GPU process. [f71f403ea0be8b03-vuln]

## How it was found
Researcher audited virglrenderer source code and compared SSBO index handling between declaration path (DCL BUFFER[N]) and instruction path (STORE/LOAD BUFFER[N]). Declaration path applied `& 0x3f` mask to reg_index; instruction path had no bounds check, allowing reg_index to exceed 64-entry array bounds. [f71f403ea0be8b03-vuln]

## Trust boundaries
- **Guest shader bytecode → Host shader compiler**: TGSI shaders submitted via /dev/dri/renderD128 from Android guest are parsed by host-side virglrenderer GPU process without full validation
- **Stack array bounds → Saved return address**: SSBO index used as offset into 64-entry ssbo_memory_qualifier[64] array on stack; out-of-bounds index writes past array end into saved RBP (offset 22708) and return address (offset 22716)
- **Limited write primitive → Full ROP chain**: OR 0x01 write semantics insufficient to overwrite full return address; attacker pivots stack into guest-controlled IMM array to execute arbitrary gadget chain

## Investigation path
1. **Compare all code paths that process the same user-controlled input**: When a bounds check is added to one path (declaration), audit sibling paths (instruction) for the same validation. Grep for all uses of the vulnerable index variable (reg_index) in vrend_shader.c. [f71f403ea0be8b03-vuln]
2. **Calculate stack frame layout and identify reachable targets**: For vulnerable array writes, map the entire structure containing the array. Identify high-value targets at specific offsets: return addresses, saved frame pointers, function pointers, and other attacker-controlled buffers that could serve as pivots. SSBO index 22716 writes 22,652 bytes past array end, landing on saved RBP (offset 22708) and return address (offset 22716). dump_ctx.imm[1024] array (20,480 bytes) sits earlier on same stack frame. [f71f403ea0be8b03-vuln]
3. **Test for ASLR bypass via uninitialized GPU memory**: Sweep GPU resource allocations (texture formats × multisample counts × sizes) and map buffers back to guest. Multisample texture allocations may return uninitialized VRAM containing residual host pointers. Cluster by 16MB-aligned regions to leak virgl and libc base addresses. Check if kernel init_on_alloc=1 prevents this. [f71f403ea0be8b03-vuln]
4. **Test stack canary bypass with indexed write primitive**: For byte-granular indexed writes, calculate canary and return-address offsets independently. Test individual byte offsets (22660-22667 for canary, 22716-22723 for return address) using forked child processes and crash oracle. If canary bit 0 is always 1, OR 0x01 into canary bytes is no-op. Write reaches return address without crashing if indexed write can skip canary entirely. [f71f403ea0be8b03-vuln]
5. **Pivot stack into attacker-controlled data region on same frame**: When write primitive is limited (OR 0x01 only), place full ROP payload elsewhere in same memory region (IMM arrays, padding fields, adjacent controllable structures). Corrupt saved RBP (not return address) to redirect stack pointer. The leave instruction does `mov rsp, rbp; pop rbp`, so corrupted saved RBP becomes new stack pointer on function return. [f71f403ea0be8b03-vuln]
6. **Handle non-8-byte payload alignment in ROP chains**: Map out which 8-byte windows are fully controllable vs. contaminated by adjacent fields. For 20-byte shader immediate structs, use multi-pop gadgets (pop rdi; pop r15; ret) to consume poisoned entries and land ret only on clean slots. Test round-trip encoding for every payload value. [f71f403ea0be8b03-vuln]

## Variant hypotheses
- **Other guest-controllable arrays in shader compilers**: Check image_arrays, temp registers, constant buffers in virglrenderer. Any array indexed by guest-supplied values without bounds checks. [f71f403ea0be8b03-vuln]
- **Other GPU virtualization layers**: Mesa, LLVM shader backends, Venus, gfxstream. Look for shader parsing code that places large arrays or structures on the stack during compilation. [f71f403ea0be8b03-vuln]
- **Other instruction-path bypasses**: When a patch adds bounds checks to one operation (DCL), audit all operations that use the same index (LOAD, STORE, ATOMIC operations). [f71f403ea0be8b03-vuln]
- **IMM-based stack pivot in other compilers**: Check if other shader compilers place immediate constants on stack during compilation, creating attacker-controlled data regions adjacent to return addresses. [f71f403ea0be8b03-vuln]

## Exploitability
Full ChromeOS ARCVM guest-to-host escape achieving arbitrary code execution in host GPU process. Requires existing guest execution (not remote). Chains SSBO OOB write with ASLR bypass via uninitialized VRAM, stack canary bypass via indexed write, and stack pivot into IMM array for ROP chain. Demonstrated with persistence proof (file write to host ~/Downloads via virtiofs). [f71f403ea0be8b03-vuln]

Google paid $5,000 because attack vector required existing guest execution and declaration-path was already patched. [f71f403ea0be8b03-vuln]

## Detection ideas
- Monitor TGSI shaders for STORE/LOAD BUFFER[] instructions using SSBO indices > 63. Alert on indices exceeding array bounds (ssbo_memory_qualifier[64]), especially in range 10000-30000 targeting stack frame regions. [f71f403ea0be8b03-vuln]
- Alert on TGSI shaders with >100 IMM declarations, especially when combined with SSBO STORE instructions. High IMM count + SSBO operations may indicate ROP chain encoding attempt. [f71f403ea0be8b03-vuln]
- Detect Android intents fired from ARCVM to org.chromium.arc.intent_helper targeting localhost IPs (100.115.92.x) on non-standard ports. Monitor for am start commands with -d parameters pointing to ARCVM internal network ranges. [f71f403ea0be8b03-vuln]
- Alert on file creation in host ~/Downloads from ARCVM virtiofs mount (/storage/emulated/0/Download/) when parent process is GPU rendering service (virglrenderer/crosvm), not an expected Android app UID. [f71f403ea0be8b03-vuln]

## Pitfalls
- When patch adds validation to declaration path, don't assume instruction path is also fixed. Always enumerate all code paths that reach the vulnerable sink. [f71f403ea0be8b03-vuln]
- Stack canaries protect against buffer overflows, not arbitrary indexed writes. If you have byte-granular indexed write (not sequential overflow), calculate offsets independently and write only to the target, not through the canary. [f71f403ea0be8b03-vuln]
- ASLR bypass via uninitialized memory requires finding allocations that cross into previously-used regions and can be read back. Check if kernel init_on_alloc=1 prevents leaks. [f71f403ea0be8b03-vuln]
- When ROP payload data has non-8-byte alignment, don't assume all slots are usable. Map clean vs. contaminated windows and use multi-pop gadgets to consume poisoned entries. [f71f403ea0be8b03-vuln]

## Sources
- f71f403ea0be8b03-vuln: https://infosecwriteups.com/i-found-a-full-chromeos-vm-escape-in-google-and-got-5-000-0527ec7104b1 (ChromeOS ARCVM escape via virglrenderer SSBO OOB stack write, instruction-path bypass, ASLR via uninitialized VRAM, stack pivot into IMM array)
