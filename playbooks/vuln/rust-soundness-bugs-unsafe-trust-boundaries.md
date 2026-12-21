---
agent: vuln
version: 1
updated: '2026-12-15'
last_confirmed: '2026-12-15'
sources: 1
claims: 58
single_source_claims: 28
uncited_claims: 30
confidence: low
from_proposal: 20261119-084925.json
---

# Rust Soundness Bugs: Trust Boundaries in Unsafe Code

## When it applies
- Auditing Rust standard library (std, core, alloc) or widely used crates with unsafe code
- Reviewing unsafe blocks that interact with safe user-provided implementations (traits, closures)
- Investigating memory-safety issues in Rust where safe code can trigger undefined behavior
- Code review of APIs that temporarily break invariants before calling user code

## Root cause patterns
Rust unsafe code creates soundness bugs when it makes incorrect trust assumptions across three boundaries:

### Pattern 1: Trusting that code won't panic during critical sections
Unsafe code breaks an invariant (uninitialized memory exists, invalid state visible) then calls user-controllable code (clone, drop, trait methods, closures) before restoring the invariant. If the user code panics, unwinding exposes the broken state to destructors or other cleanup code. [d719ba69ed956b4d-vuln]

Example: `MapWindows::clone` constructs a Buffer with start index set but uninitialized slots, then calls user `T::clone`. If clone panics, Buffer's destructor runs `drop_in_place` on uninitialized memory. [d719ba69ed956b4d-vuln]

### Pattern 2: Trusting user-provided trait implementations to behave correctly
Unsafe code calls safe trait methods assuming they follow implicit contracts (return consistent values, provide correct metadata, only return valid data). User implementations can violate these: return different values across calls, provide wrong lengths, or return arbitrary inconsistent data. [d719ba69ed956b4d-vuln]

Example: `str::replace` fast path assumes `as_utf8_pattern` returns ASCII if it returns a single byte. Custom `Pattern` implementation can return 0x80 (non-ASCII), corrupting UTF-8 continuation bytes in the resulting String. [d719ba69ed956b4d-vuln]

### Pattern 3: Trusting process-wide system state to remain stable
Unsafe code performs operations on process-global state (signal stacks, environ pointer, file descriptors) assuming no other thread or external code mutates it. Wrong lock type (read when write needed), unlocked access, or assumptions of single-threaded execution create races. [d719ba69ed956b4d-vuln]

Example: `process::exit` cleanup unmaps `MAIN_ALTSTACK` memory when called from child thread, while main thread's signal stack registration still points to that memory. Signals to main thread during exit window cause plain segfault instead of Rust's overflow handler. [d719ba69ed956b4d-vuln]

## Investigation path

### Finding panic-safety bugs (Pattern 1)
1. **Grep for unsafe blocks that call user code**: Search for `unsafe` blocks containing calls to: `clone()`, `drop()`, `next()`, closures, trait methods with default implementations. [d719ba69ed956b4d-vuln]
2. **Identify temporary invariant violations**: For each unsafe block, check if it:
   - Allocates memory without initializing it
   - Uses `ManuallyDrop`, `MaybeUninit`, or raw pointers to create temporarily invalid state
   - Sets length/size before filling the buffer
   - Temporarily violates type invariants (invalid UTF-8 in String, etc.) [d719ba69ed956b4d-vuln]
3. **Trace user code call sites**: Between the invariant-breaking operation and the restore, identify all code that can:
   - Call user-provided functions
   - Run arbitrary code (closures, trait methods)
   - Allocate or perform fallible operations that might panic [d719ba69ed956b4d-vuln]
4. **Check for panic guards**: Verify whether `ManuallyDrop` or `SetLenOnDrop` guards are constructed **before** the invariant breaks. If the guard is created after the unsafe state exists, unwinding exposes the broken state. [d719ba69ed956b4d-vuln]
5. **Write panic PoC**: Create a type whose `clone()`, `drop()`, or trait method always panics. Use it with the suspicious API and verify whether undefined behavior occurs (ASAN, Miri, or crashes). [d719ba69ed956b4d-vuln]

### Finding trait-implementation trust bugs (Pattern 2)
1. **Enumerate safe trait methods called from unsafe**: Grep for unsafe blocks calling: `as_ref()`, `borrow()`, `next()`, `size_hint()`, custom trait methods. [d719ba69ed956b4d-vuln]
2. **Check for implicit contracts**: For each trait method call, ask:
   - Does unsafe code assume the return value is consistent across calls?
   - Does it assume metadata (ExactSizeIterator length, size_hint) is accurate?
   - Does it assume returned data has specific properties (ASCII, valid UTF-8, non-null)? [d719ba69ed956b4d-vuln]
3. **Test with adversarial implementations**: Write trait implementations that:
   - Return different values on successive calls to the same method
   - Provide wrong metadata (report size 10 but yield 5 items)
   - Return edge-case data (0x80 byte when ASCII expected, null pointers when non-null assumed) [d719ba69ed956b4d-vuln]
4. **Trace the impact**: Confirm whether violating the assumed contract leads to memory corruption, invalid state, or undefined behavior. [d719ba69ed956b4d-vuln]

### Finding system-state trust bugs (Pattern 3)
1. **Grep for process-global state access**: Search for: `sigaltstack`, `munmap`, `mmap`, `environ`, `setenv`, `pthread_*`, `dup`, `fork`, file descriptor operations in `sys/pal/unix` and `sys/pal/windows`. [d719ba69ed956b4d-vuln]
2. **Check locking discipline**: For each operation on global state, verify:
   - Is the correct lock held (read vs. write)?
   - Is there a lock at all, or does code assume single-threaded execution?
   - Can another thread mutate the same state concurrently? [d719ba69ed956b4d-vuln]
3. **Enumerate external mutators**: Beyond Rust code, check if:
   - Other threads (Rust or C via FFI) can mutate the state
   - Libc functions might modify it (signal handlers, environment manipulation)
   - The kernel can invalidate assumptions (unmapping memory, changing file descriptors) [d719ba69ed956b4d-vuln]
4. **Model the race window**: Determine the time window between check and use, or between two operations that assume stable state. Test with multi-threaded PoC that races the operations. [d719ba69ed956b4d-vuln]
5. **Assess real-world exploitability**: System-state bugs often require specific threading patterns (calling `process::exit` from child thread while main thread runs). Determine how often real programs hit the vulnerable state. [d719ba69ed956b4d-vuln]

## Variant hypotheses
- **Sibling methods**: If `clone` has a panic-safety bug, audit `clone_from`, `try_clone`, and related methods in the same type. [d719ba69ed956b4d-vuln]
- **Other types with similar invariants**: If `MapWindows` has a Buffer with uninitialized memory, check other iterators that use temporary buffers: `ArrayChunks`, `Windows`, `Chunks`. [d719ba69ed956b4d-vuln]
- **Alternative code paths**: When a panic-safety fix lands, check whether all code paths are covered. Example: `join` was fixed in 2020 but a different code path remained vulnerable until 2026. [d719ba69ed956b4d-vuln]
- **Other Pattern implementations**: If `StringPattern` can violate `as_utf8_pattern` contracts, check `CharSearcher`, `MultiCharEqSearcher`, and custom implementations. [d719ba69ed956b4d-vuln]
- **Other process-global operations**: If `process::exit` has signal stack bugs, check `fork`, `exec`, `spawn`, and other APIs that manipulate process state. [d719ba69ed956b4d-vuln]
- **Crates with similar patterns**: When a soundness bug is found in std, search popular crates for the same unsafe pattern (uninitialized memory + user code call, trait method assumptions, system state races). [d719ba69ed956b4d-vuln]

## Detection ideas (for AI-assisted scanners)
- Train scanners to flag unsafe blocks that allocate `MaybeUninit` or `ManuallyDrop` followed by calls to user-provided functions before initialization is complete
- Model trait method call sites: flag when unsafe code calls safe trait methods without validating return values or assuming consistency across calls
- Encode knowledge of OS-level state: flag operations on `environ`, signal stacks, or file descriptors without appropriate locks or single-threaded assumptions
- Pattern-match SetLenOnDrop and guard constructions: alert when guards are created after the invariant is already broken

## Pitfalls
- A soundness bug is not automatically a vulnerability. Assess whether realistic safe Rust code can reach the vulnerable state (panic during clone, custom trait impl, child thread calling process::exit). [d719ba69ed956b4d-vuln]
- Not all unsafe blocks that call user code are exploitable. Check whether the invariant is actually violated at the panic point, and whether unwinding exposes it to destructors.
- System-state bugs (Pattern 3) are especially hard for static analyzers. AI agents modeling kernel/libc behavior have an advantage here. [d719ba69ed956b4d-vuln]
- Panic-safety fixes often add `ManuallyDrop` guards. Verify the guard is constructed in the right order (before the invariant breaks).
- Trait-implementation bugs depend on adversarial user code. Realistic impact assessment requires considering whether the user controls the trait impl (user crate, generic code) or not (std types only).

## Real-world examples

### MapWindows::clone panic-safety (Rust 1.97.0)
`MapWindows::clone` constructs a new `Buffer` with `self.head` as start index but leaves elements uninitialized. It then calls `T::clone` for each element to populate the buffer. If `T::clone` panics mid-copy, `Buffer`'s destructor runs `drop_in_place` on uninitialized memory, causing undefined behavior from safe code. [d719ba69ed956b4d-vuln]

**Root cause**: Invariant (all slots before `head` are initialized) broken before calling user code (`T::clone`), no panic guard to prevent destructor from seeing broken state.

**Fix approach**: Use `SetLenOnDrop` or similar guard, or perform clone before constructing the Buffer.

### str::replace Pattern trust violation (Rust 1.96.0)
`str::replace` has a fast path for single-byte patterns that assumes the byte is ASCII. The check is `if let Some(&[byte]) = self.as_utf8_pattern()`. `as_utf8_pattern` is a safe method any `Pattern` implementation can override. A custom `Pattern` returning `&[0x80]` (non-ASCII) passes the check but violates the ASCII assumption, causing `str::replace` to corrupt UTF-8 continuation bytes and create an invalid String. [d719ba69ed956b4d-vuln]

**Root cause**: Unsafe code trusts `as_utf8_pattern` to return ASCII without validation. `StringPattern` held `&[u8]` allowing arbitrary bytes.

**Fix approach**: Validate the byte is ASCII after receiving it, or restrict the method to return a type that guarantees ASCII.

### process::exit signal stack unmapping (Rust 1.98.0)
`process::exit` cleanup path disables the calling thread's alternate signal stack and unmaps `MAIN_ALTSTACK` memory. When called from a child thread, main thread's signal stack registration still points to that memory. If main thread overflows its stack during the exit window, the signal is delivered with an invalid altstack, causing a plain segfault instead of Rust's overflow message. [d719ba69ed956b4d-vuln]

**Root cause**: Process-global state (MAIN_ALTSTACK pointer) mutated without coordination. Child thread unmaps memory that main thread's signal handler expects.

**Exploitability**: Theoretical code execution via race conditions assessed as unlikely in practice, but breaks Rust's stack overflow safety.

### CommandExt::exec environ race (Rust 1.99.0)
`exec` takes `env_read_lock` but writes to process-global `environ` pointer in `do_exec`. Racing threads can see wrong environment variables or read freed memory. All triggerable from safe Rust. [d719ba69ed956b4d-vuln]

**Root cause**: Wrong lock type (read instead of write) for operation that mutates process-global state.

## Takeaways for variant hunting
- To find panic-safety bugs: grep for unsafe blocks containing calls to `clone`, `drop`, `next`, closures, or trait methods. Check if there's uninitialized memory or invalid state visible if the call panics. [d719ba69ed956b4d-vuln]
- When a panic-safety fix adds a guard (`ManuallyDrop`, `SetLenOnDrop`), verify it's constructed before the invariant breaks, not after. [d719ba69ed956b4d-vuln]
- To find trait-implementation trust bugs: identify unsafe code calling safe trait methods and check if it assumes properties not enforced by the trait bound (consistency, accuracy, valid data). Write adversarial implementations to test. [d719ba69ed956b4d-vuln]
- To find system-state bugs: grep for `sigaltstack`, `munmap`, `environ`, `setenv`, `pthread_*` in `sys/` directories. Check locking discipline and race windows. Model interactions with kernel and libc. [d719ba69ed956b4d-vuln]
- AI-assisted scanners (Hyenas, MDASH) can now model OS-level state and find Pattern 3 bugs that static analyzers miss. Prioritize hunting bugs where unsafe Rust trusts process-wide state that external code can mutate. [d719ba69ed956b4d-vuln]
- After a soundness fix in one method, audit sibling methods (`clone_from` if `clone` fixed), other types with similar invariants, and alternative code paths to the same unsafe operation. [d719ba69ed956b4d-vuln]

## Sources
- d719ba69ed956b4d-vuln: https://www.microsoft.com/en-us/security/blog/2026/11/09/forge-lab-uses-agentic-tools-to-identify-memory-safety-issues-in-rust/ (Microsoft FORGE Lab using Hyenas/MDASH AI scanner to find soundness bugs in Rust std/core: MapWindows panic-safety, str::replace Pattern trust, process::exit signal stack, CommandExt::exec environ race)