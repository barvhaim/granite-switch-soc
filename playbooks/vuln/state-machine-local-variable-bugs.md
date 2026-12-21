---
agent: vuln
version: 1
updated: '2026-11-04'
last_confirmed: '2026-11-04'
sources: 2
claims: 19
single_source_claims: 9
uncited_claims: 10
confidence: low
from_proposal: 20261104-135102.json
---

# State Machine Local Variable Bugs: Security State Lost on Re-entry

## When it applies
- Network protocol implementations using state machines with function-scoped local variables that hold security decisions
- Parsers or decoders that can be re-entered when network responses are delayed or when error conditions force early return
- Any state machine where validation occurs conditionally in an early state but is assumed to hold in later states

## Root cause pattern
A local variable holds a security-relevant decision (e.g., "hostname is safe length", "user is authenticated", "data is validated") computed in one state. When the state machine re-enters the function—due to delayed network response, partial data, or error recovery—the local variable resets to its initial value, bypassing the earlier security check. Later states that depend on the decision proceed as if validation passed.

The core bug: **security state stored in function-local scope rather than persistent struct fields, combined with a code path that causes re-entry**. [1264e75d75dd692c-vuln]

## Investigation path
1. **Identify state machines with local security flags.** Grep for function-scoped bool/flag variables with names like `verified`, `authenticated`, `resolve_local`, `validated`, `checked`. These are candidates if they control security decisions. [1264e75d75dd692c-vuln]
2. **Map re-entry paths.** Trace what causes the state-machine function to return and be called again: `NEED_MORE_INPUT`, partial reads, async waits, timeouts, early error returns. For each path, check whether local variables are re-initialized on the next call. [1264e75d75dd692c-vuln]
3. **Find dependent security checks.** Search for conditionals like `if (local_flag)` or `if (!local_flag) return error;` that gate dangerous operations (buffer writes, pointer dereferences, privilege grants). Check if those operations can execute in a later state even when the flag was never set. [1264e75d75dd692c-vuln]
4. **Diff validation and use sites.** For each security check, ask: "Which states set this flag, and which states read it?" If readers are in states reachable after re-entry, and the flag is local, the check is bypassable. [1264e75d75d75dd692c-vuln]
5. **Force delayed transitions in testing.** To reproduce: modify the network peer to delay responses (sleep before sending protocol reply), or patch the state machine to return early after the security check. Observe whether the check is bypassed on re-entry. [1264e75d75dd692c-vuln]
6. **Trace buffer operations after bypass.** Once the flag resets, follow the code path to see what happens: buffer copies without length checks, array accesses with unchecked indexes, or privilege operations without re-validation are all exploitable. [1264e75d75dd692c-vuln]

## Variant hypotheses
- **Sibling protocol handlers in the same codebase.** If SOCKS5 has this bug, check HTTP proxy, FTP, and other protocol state machines for function-scoped flags controlling validation. [1264e75d75dd692c-vuln]
- **Other security decisions as local variables.** Look for `ssl_verified`, `cert_valid`, `auth_passed`, `role_checked` as local bools. If they can be reset by re-entry, authentication and authorization are bypassable. [1264e75d75dd692c-vuln]
- **Parser state machines with length/bounds checks.** Image decoders (JPEG, PNG, WebP), archive parsers (ZIP, TAR, RAR path traversal), and serialization libraries (protobuf, msgpack) often cache geometry or lengths in local variables. Check if re-entry can reset those and allow oversized operations. [1264e75d75dd692c-vuln]
- **Error-recovery logic in crash handlers and diagnostic tools.** Crashpad's retry-after-error assumed frozen state; check other crash reporters, debuggers, and monitoring tools for similar assumptions about target process stability during multi-step operations. [63814847715665c7-vuln]

## Detection ideas
- In code review, flag function-scoped bool/int variables that are checked in conditionals guarding memory operations, then grep for `return` or `goto` statements before those operations complete. These are re-entry candidates.
- In dynamic analysis, instrument state-machine functions to log local variable values on entry and exit. Alert when a security-relevant local variable resets to a less-privileged value between two calls in the same session.
- For network protocol state machines, fuzz by injecting delays: send valid protocol headers, wait N seconds, then complete the transaction. Compare behavior against immediate completion.

## Pitfalls
- **Re-entry is not always obvious.** It may happen only under specific conditions: partial socket reads, signal interrupts, or when a callback fires during processing. Test with network latency, slow-read attacks, and signal injection.
- **Some local variables are safe.** Loop counters and temporary calculations that don't control security decisions can be local. Focus on variables whose values determine whether a check passes or an operation is allowed.
- **Fixes must persist state correctly.** Moving the flag to a struct field is necessary but not sufficient if the struct is allocated per-request and re-entry happens within the same request. Check the struct's lifetime.

## Example: libcurl SOCKS5 hostname length bypass (CVE-2023-38545)
libcurl's SOCKS5 handler used a local variable `socks5_resolve_local` to track whether a hostname was too long (>255 chars) for remote resolution. On first call, if the hostname exceeded 255 chars, the flag was set to TRUE and the code returned early. On the second call (triggered by a delayed SOCKS server hello), the local variable re-initialized to FALSE, bypassing the length check. The code then copied up to 65535 characters into a 16KB buffer, overflowing the heap. [1264e75d75dd692c-vuln]

**The fix:** The patch moved the resolution-mode decision into the connection struct (persistent across calls) so re-entry could not reset it. Additionally, it added an explicit check for the invalid state instead of assuming "need more input" was always safe. [1264e75d75dd692c-vuln]

## Sources
- 1264e75d75dd692c-vuln: https://hackerone.com/reports/2187833 (CVE-2023-38545: socks5 heap buffer overflow in libcurl)
- 63814847715665c7-vuln: https://infosec.exchange/@malwaretech.rss#a977b2fae5ac (CVE-2026-98432: Crashpad race condition via freeze-exempt thread)
