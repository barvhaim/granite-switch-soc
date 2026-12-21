---
agent: threat
version: 1
updated: '2026-12-15'
last_confirmed: '2026-12-15'
sources: 2
claims: 16
single_source_claims: 15
uncited_claims: 1
confidence: medium
from_proposal: 20261206-030649.json
---

# TLS callbacks: code that runs before the PE entry point

## When it applies
- A sample exits or behaves differently before your entry-point breakpoint is hit. [7e156685cceeff7a]
- Static disassembly of the code section looks encrypted or nonsensical, yet the sample runs. [7e156685cceeff7a]
- Related anti-debug material lives in `windows-exception-handling-anti-debug.md`; this file covers the pre-entry stage.

## Triage signals
- IMAGE_TLS_DIRECTORY present with a non-null AddressOfCallbacks. [7e156685cceeff7a]
- Callbacks calling IsDebuggerPresent, CheckRemoteDebuggerPresent or NtQueryInformationProcess, then ExitProcess(0). [7e156685cceeff7a]
- Callbacks calling VirtualProtect or writing to executable sections when dwReason == DLL_PROCESS_ATTACH. [7e156685cceeff7a]

## Investigation path (checklist)
1. Parse the TLS directory and list every callback address. [7e156685cceeff7a]
2. **Disassemble each callback statically.** Look for decryption loops, key setup, section restoration and anti-debug checks, not only debugger-detection API calls. [7e156685cceeff7a]
3. Set breakpoints on each callback before running. In x64dbg, check the TLS-callback pause setting. **`TlsCallbacksSystem` defaults to 1 in the GUI build and 0 in the headless console build**, so automated and manual runs stop in different places. Normalise it through the INI or explicit breakpoints. [c1598d498d2a580f]
4. Trace the callbacks fully, then **dump memory after DLL_PROCESS_ATTACH and diff it against the on-disk image.** The diff shows code that was decrypted or restored at runtime. [7e156685cceeff7a]
5. Remember that the loader writes AddressOfIndex at runtime. Protectors can use that difference between disk and memory to validate the environment or derive keys. [7e156685cceeff7a]
6. Only then continue to the entry point and unpack. Make the session repeatable with an x64dbg script (`-cf` with an absolute path; `{[esp+4]}` to dereference stack arguments; `-p <PID>` to attach mid-run). Memory breakpoints cover whole pages. [c1598d498d2a580f]

## Detection ideas
- YARA: TLS data directory size > 0 and anti-debug API strings. Check AddressOfCallbacks is non-null by reading the TLS directory at offset +0x18. [7e156685cceeff7a]
- To cut noise, pair TLS presence with packing indicators (entropy, packer strings, odd section names) and a baseline of legitimate TLS users such as threading runtimes. [7e156685cceeff7a]

## Pitfalls
- Many legitimate binaries have TLS callbacks; TLS alone is not malicious. [7e156685cceeff7a]
- Verify debugger release hashes before use; an x64dbg release was once withdrawn over signing and Defender false-positive issues. [c1598d498d2a580f]

## Sources
- 7e156685cceeff7a-threat: https://osintteam.blog/code-that-starts-working-sooner-than-you-think-1ee36176c1f7?source=rss----2983bc435765---4
- c1598d498d2a580f-threat: https://www.darknet.org.uk/2026/11/x64dbg-open-source-windows-debugger/
