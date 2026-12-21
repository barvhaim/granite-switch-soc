---
agent: vuln
version: 1
updated: '2026-11-04'
last_confirmed: '2026-11-04'
sources: 1
claims: 29
single_source_claims: 26
uncited_claims: 3
confidence: low
from_proposal: 20261104-135102.json
---

# Chrome Full-Chain Exploit Construction: V8 Sandbox Escape to System RCE

## When it applies
- Chrome vulnerability research: V8 JIT bugs, Blink rendering engine bugs, Crashpad/sandbox escape primitives
- Building full chains from partial primitives: in-sandbox memory corruption → sandbox escape → renderer escape
- Offensive security research requiring bypass of V8 sandbox, CFG, CET, and modern Windows ASLR

## Chain architecture pattern
A modern Chrome full-chain requires three distinct vulnerabilities, each crossing one trust boundary: [09aa504d8cf7bc89-vuln]

1. **V8 memory corruption (inside sandbox):** JIT bug, type confusion, or deoptimization error that provides arbitrary read/write within the V8 cage but cannot directly access native memory. Example: Maglev mutable HeapNumber bug. [09aa504d8cf7bc89-vuln]
2. **V8 sandbox escape (cage → native):** Bug in Blink code that assumes V8 sandbox invariants (e.g., detached ArrayBuffers are immutable) but where an in-cage attacker can violate those assumptions. Example: WebP TOCTOU via writable view after detach. [09aa504d8cf7bc89-vuln]
3. **Renderer sandbox escape (renderer → system):** Bug in a privileged process (GPU, browser, crash handler) reachable from renderer. Example: Crashpad race condition via freeze-exempt thread. [09aa504d8cf7bc89-vuln]

Each stage typically achieves a *single primitive* (read/write/call) that enables the next stage rather than full control at each boundary. [09aa504d8cf7bc89-vuln]

## Investigation path

### Stage 1: V8 memory corruption (in-sandbox)
1. **Audit JIT optimizations for type confusion.** Focus on deoptimization paths where virtual objects are materialized: check if boxed values (HeapNumbers) are allocated as mutable but stored as immutable literals. Grep for `StoreLiteral`, `kStoreHeapObject`, `NewHeapNumber`. [09aa504d8cf7bc89-vuln]
2. **Find shared mutable state across optimizations.** Look for cases where multiple compiler tiers (Ignition, Sparkplug, Maglev, Turbofan) share object references but make different assumptions about mutability or type. Maglev's `materializer used kStoreHeapObject to copy object identity rather than value`, violating immutability. [09aa504d8cf7bc89-vuln]
3. **Build type confusion PoC.** Construct a scenario where one compiler observation sees a safe value (e.g., array index in bounds) while another uses a different value (OOB index). The XBOW case used `Array.prototype.at()` with a mutated shared HeapNumber. [09aa504d8cf7bc89-vuln]
4. **Bootstrap addrof/fakeobj primitives.** Use the initial confusion to disclose V8 pointers (via OOB read), then forge Uint8Array metadata to achieve cage-wide arbitrary read/write. This is the standard V8 exploit primitive. [09aa504d8cf7bc89-vuln]

### Stage 2: V8 sandbox escape (cage → native)
5. **Enumerate Blink assumptions about V8 semantics.** Search for Blink code that transfers, detaches, or shares memory with V8 ArrayBuffers/TypedArrays. Check if Blink assumes these become immutable or unreachable but V8's sandbox threat model allows in-cage attackers to maintain write access. [09aa504d8cf7bc89-vuln]
6. **Find TOCTOU windows in Blink.** Look for places where Blink caches metadata (frame geometry, buffer size) before using it, and where the underlying data can be modified by an in-cage attacker between cache and use. Example: WebP decoder cached frame rectangle from file A but decoded file B after attacker swapped bytes via a still-writable view. [09aa504d8cf7bc89-vuln]
7. **Achieve one native write.** TOCTOU primitives often provide a single native write: oversized copy, pointer overwrite, or vtable corruption. In XBOW's case, WebP geometry mismatch wrote 64 bytes past an SkBitmap allocation. [09aa504d8cf7bc89-vuln]
8. **Identify control-flow hijack targets.** Use the one-write primitive to corrupt a code pointer. XBOW overwrote the Wasm Code Pointer table base, allowing substitution of a WCP entry pointing to a gadget in chrome.dll. [09aa504d8cf7bc89-vuln]

### Stage 3: Renderer sandbox escape (renderer → system)
9. **Find privileged handlers reachable from renderer.** Crashpad, GPU process, browser process mojo interfaces, and Windows CSRSS APIs are all candidates. Check which accept renderer input and perform privileged operations. [09aa504d8cf7bc89-vuln]
10. **Audit error-recovery logic for race conditions.** When privileged code handles errors by retrying or adjusting parameters, check if it assumes target state is stable. XBOW found Crashpad's `ReadUpTo()` computed retry length assuming frozen process, but THREAD_CREATE_FLAGS_BYPASS_PROCESS_FREEZE threads could toggle page protections mid-read. [09aa504d8cf7bc89-vuln]
11. **Force concurrent state changes.** Create a thread/timer that modifies memory or system state (page protections, allocations, file contents) while the privileged handler is processing. If the handler caches assumptions from an earlier read, the second operation may violate them. [09aa504d8cf7bc89-vuln]
12. **Corrupt handler metadata.** Use the race to overwrite handler internal structures (vtables, state fields, writer objects). XBOW corrupted a `SnapshotMinidumpMemoryWriter` to redirect virtual calls to CFG-valid targets while maintaining call/return and shadow-stack integrity. [09aa504d8cf7bc89-vuln]

## Variant hypotheses
- **Other JIT deoptimization bugs.** If Maglev has a HeapNumber identity-sharing bug, check Sparkplug, Turbofan, and Ignition for similar issues where virtual values are materialized and stored as literals without copying. [09aa504d8cf7bc89-vuln]
- **Blink detach/transfer siblings.** If WebP decoder has a TOCTOU with transferred ArrayBuffers, check ImageBitmap, OffscreenCanvas, VideoFrame, and AudioData for similar patterns where Blink caches geometry before decoding and assumes buffers remain stable. [09aa504d8cf7bc89-vuln]
- **Other crash-handler races.** If Crashpad has a freeze-bypass race, check Windows Error Reporting (WER), macOS CrashReporter, and Linux coredump handlers for similar assumptions that target process is frozen during multi-step operations. [09aa504d8cf7bc89-vuln]
- **Other Code Pointer Table attacks.** V8 isolates indirect calls via Code Pointer Tables (WCP for Wasm, IFT for JavaScript). Check if table base pointers are writable from one-write primitives, and whether signature checks can be bypassed by supplying crafted WCP entries. [09aa504d8cf7bc89-vuln]

## Pitfalls
- **Each stage has independent reliability.** A 99% reliable V8 bug + 90% reliable sandbox escape + 80% reliable renderer escape = 71% overall. Test each stage separately and measure success rates before chaining. [09aa504d8cf7bc89-vuln]
- **Heap layout dependencies are pervasive.** The XBOW exploit required exact build timestamp validation and version-specific offsets because non-PIE Windows modules use per-boot (not per-process) ASLR. Lab success does not guarantee field reliability without heap feng shui. [09aa504d8cf7bc89-vuln]
- **CFG and CET constrain gadget chains.** Cannot jump to arbitrary code; must use CFG-valid targets. Cannot arbitrarily manipulate the stack; must maintain shadow-stack integrity. XBOW's Crashpad payload redirected vtable → CopyingOutputStreamAdaptor write path → FallbackUnhandledExceptionFilter, all CFG-valid. [09aa504d8cf7bc89-vuln]
- **Sandbox escapes are threat-model bugs, not sandbox bugs.** V8 sandbox explicitly does *not* guarantee that detached ArrayBuffers are immutable to in-cage attackers. The bug is in Blink's assumption, not V8's enforcement. When reporting, frame it as a Blink bug relying on an incorrect invariant. [09aa504d8cf7bc89-vuln]

## Real-world context
XBOW built this full chain **in six days** using AI agents to audit source code. The three bugs were: Maglev deoptimization (V8), WebP TOCTOU (Blink), Crashpad freeze bypass (sandbox). Combined impact: unauthenticated RCE (calc.exe) on Windows Chrome with all default mitigations. Earned $250,000 under Google VRP. [09aa504d8cf7bc89-vuln]

The chain's construction demonstrates that full Chrome RCE is achievable with modern mitigations (V8 sandbox, CFG, CET) when multiple bugs are chained. Each stage used a single primitive (shared HeapNumber for type confusion, one WebP write for WCP overwrite, Crashpad race for vtable corruption) rather than full arbitrary-write at each boundary. [09aa504d8cf7bc89-vuln]

## Key techniques for each stage
- **V8 (in-sandbox):** Type confusion via shared mutable HeapNumber → OOB read for addrof → forge Uint8Array for arbitrary cage read/write [09aa504d8cf7bc89-vuln]
- **Blink (sandbox escape):** Maintain writable view after ArrayBuffer detach → swap WebP bytes between cached geometry and decode → geometry TOCTOU writes 64 bytes OOB → overwrite WCP table base → substitute WCP entry → jmp rcx gadget in chrome.dll [09aa504d8cf7bc89-vuln]
- **Crashpad (renderer escape):** BYPASS_PROCESS_FREEZE thread toggles page protections → Crashpad ReadUpTo() error recovery assumes stable pages → retry reads more data than requested → corrupt SnapshotMinidumpMemoryWriter vtable → redirect write path to FallbackUnhandledExceptionFilter → cmd /k calc.exe [09aa504d8cf7bc89-vuln]

## Sources
- 09aa504d8cf7bc89-vuln: https://xbow.com/labs/research/zero-to-calc-in-six-days-inside-xbow-chrome-full-chain (XBOW Chrome full-chain: Maglev + WebP + Crashpad)
