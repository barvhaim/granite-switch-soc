---
agent: vuln
version: 1
updated: '2026-12-15'
last_confirmed: '2026-12-15'
sources: 1
claims: 38
single_source_claims: 25
uncited_claims: 13
confidence: low
from_proposal: 20261210-081902.json
---

# gVisor Sandbox Escape: Chaining systrap and DirectFS Bugs for Container-to-Host Root

## When it applies
- Auditing gVisor sandbox internals, especially systrap system-call interception and DirectFS host file operations
- Investigating container escape vulnerabilities in Kubernetes or cloud container platforms
- Reviewing sandbox components that handle system-call interception, process/thread identification, and file-system abstraction
- Assessing impact of multi-bug chains in default sandbox configurations

## Root cause pattern
gVisor sandbox escape chains multiple vulnerabilities across different components to break out of container isolation and achieve root code execution on the host. The December 2026 Xint research demonstrated a four-bug chain:

1. **systrap writable memory leak:** Helper thread setup failure leaves writable memory in place accessible to sandboxed code.
2. **systrap unchecked process identification:** Sandbox fails to validate the result when identifying newly created helper process, allowing trust boundary bypass.
3. **systrap duplicate seccomp notification handle:** Two owners can hold the same seccomp notification handle simultaneously, violating uniqueness invariants.
4. **DirectFS TOCTOU:** Opens writable handle to host file before checking file type, creating time-of-check-time-of-use window. [e0e092095812203b-vuln]

All bugs worked in gVisor's default configuration (systrap + DirectFS enabled, no special flags required). The chain achieved read/write access to host root disk. [e0e092095812203b-vuln]

## Investigation path
1. **Map sandbox component architecture.** Identify trust boundaries between sandboxed code, Sentry (gVisor userspace kernel), systrap system-call interception layer, and DirectFS host file operations. Trace how each component validates inputs from less-trusted contexts. [e0e092095812203b-vuln]
2. **Audit systrap error handling.** Grep for thread creation, process spawning, and resource allocation in systrap code. For each allocation or initialization, check what cleanup happens on failure. Look for writable memory, file handles, or references that survive error paths. [e0e092095812203b-vuln]
3. **Check process/thread identification logic.** When the sandbox needs to determine which process or thread it's interacting with, verify that the result is checked before trusting it. Look for unchecked return values from identification functions. [e0e092095812203b-vuln]
4. **Enumerate shared handle or reference-counted resources.** Find all places where handles, file descriptors, or references are created and can be duplicated or shared. Check if uniqueness is enforced when it's required (e.g., seccomp notification handles should have one owner). [e0e092095812203b-vuln]
5. **Audit DirectFS file operations for TOCTOU.** Trace code paths that open host files from sandboxed requests. Check the order of: (1) open handle, (2) check file type/permissions, (3) use handle. If (1) happens before (2), there's a TOCTOU window. [e0e092095812203b-vuln]
6. **Chain vulnerabilities in test environment.** Build a proof-of-concept that uses the first bug to gain a primitive (memory access, handle duplication), the second to escalate (bypass trust check), the third to maintain access (persistent handle), and the fourth to achieve host file access. [e0e092095812203b-vuln]
7. **Test against default configuration.** Confirm that the chain works without special flags like `--platform=systrap --file-access=shared` or similar. Default configuration is the highest-value target. [e0e092095812203b-vuln]
8. **Analyze patches for incomplete fixes.** When a component is patched (like DirectFS in release-20261116.0), re-audit the fixed code path and sibling code paths for bypasses. Researchers found a DirectFS bypass the same day the patch shipped. [e0e092095812203b-vuln]

## Variant hypotheses
- **Other systrap resource leaks.** If helper thread setup leaves writable memory, check other systrap initialization paths for leaked handles, file descriptors, shared memory, or references that survive error paths. [e0e092095812203b-vuln]
- **Other trust-boundary checks in systrap.** If process identification result is unchecked, audit all places where systrap validates the identity or authenticity of a system-call source, process, or thread. [e0e092095812203b-vuln]
- **Other reference-counted sandbox resources.** Search for file descriptors, epoll handles, inotify watches, seccomp filters, BPF programs, and other kernel resources that gVisor manages. Check if duplication or sharing violates intended ownership. [e0e092095812203b-vuln]
- **Other DirectFS operation ordering bugs.** If DirectFS opens before checking, audit other operations (read, write, stat, chmod, chown, link, unlink) for similar TOCTOU or ordering issues. [e0e092095812203b-vuln]
- **Other gVisor file-access modes.** If DirectFS has TOCTOU, check gofer, overlay, and other file-system abstraction layers for similar bugs. [e0e092095812203b-vuln]

## Exploitability
Container escape with root code execution on host. The chain works in default gVisor configuration, affecting:
- GKE Sandbox
- Google Cloud Run (first generation)
- Any gVisor deployment using systrap (default) and DirectFS (default)

Affected releases: release-20261019.0 through release-20261109.0. Fixed in release-20261130.0. [e0e092095812203b-vuln]

DirectFS patch in release-20261116.0 was bypassed the same day, indicating incomplete fix. [e0e092095812203b-vuln]

## Detection ideas
- **Monitor for systrap anomalies.** Track gVisor Sentry process behavior: unusual helper thread creation patterns, failed thread setups followed by continued execution, or unexpected seccomp notification activity.
- **Alert on DirectFS host file access outside expected paths.** If DirectFS operations target files outside the container's root filesystem, especially system directories or other container roots, flag for investigation.
- **Correlate container escape indicators.** Watch for processes running as root on the host that spawn from gVisor Sentry contexts, or for file access patterns inconsistent with container isolation.

## Pitfalls
- **Multi-bug chains have compounding reliability issues.** Each bug in the chain must succeed for the full exploit to work. Test each stage independently to understand failure modes. [e0e092095812203b-vuln]
- **Default configurations are highest-value targets.** Bugs that require special flags or non-default settings have lower real-world impact. Always test against default deployments first. [e0e092095812203b-vuln]
- **Incomplete fixes are common in complex sandbox code.** When a patch ships, variant-hunt sibling code paths and re-audit the fixed function. Researchers found a DirectFS bypass the same day the initial patch shipped. [e0e092095812203b-vuln]
- **Sandbox bypass is not guaranteed RCE.** Check what primitives the escape provides: file read/write, code execution, privilege escalation. The Xint chain achieved read/write to host root disk, enabling code execution. [e0e092095812203b-vuln]

## Real-world context
Researchers at Xint (AI-powered vulnerability discovery platform) chained four gVisor bugs to escape container isolation in GKE Sandbox and Cloud Run. The chain worked without special flags and was fixed in release-20261130.0. No CVE identifiers were assigned despite project policy that such escapes qualify for CVEs. [e0e092095812203b-vuln]

DirectFS was partially patched in release-20261116.0, but researchers bypassed the fix the same day and filed a second report still under review as of the card's publication. [e0e092095812203b-vuln]

The research demonstrates that multi-stage exploitation of default sandbox configurations is achievable when multiple bugs exist across component boundaries. [e0e092095812203b-vuln]

## Takeaways
- When auditing sandbox code, focus on resource cleanup in error paths. Grep for thread creation, process spawning, and handle allocation, then verify that failure paths unconditionally release all resources. [e0e092095812203b-vuln]
- Trust boundaries in sandboxes include not just syscall interception but also process/thread identification. Look for unchecked results when the sandbox determines which process/thread it's talking to. [e0e092095812203b-vuln]
- Reference-counted or handle-based isolation primitives can break if two contexts hold the same handle. Audit handle creation/duplication for missing uniqueness checks, especially for seccomp notifications, file descriptors, and shared memory. [e0e092095812203b-vuln]
- In file-system abstraction layers, check for TOCTOU between handle opening and type/permission checking. Writable handles opened before validation are high-value targets. [e0e092095812203b-vuln]
- When a sandbox component is patched, re-audit the fixed code path and sibling code paths for bypasses before concluding the issue is closed. Incomplete fixes are common in complex sandbox logic. [e0e092095812203b-vuln]
- Default configurations are the highest-value audit targets. Bugs that work without special flags affect the widest deployment base. [e0e092095812203b-vuln]
- To hunt variants: check systrap for other resource leaks in error paths, audit all trust-boundary checks in process/thread identification, enumerate reference-counted resources for duplication bugs, and trace DirectFS operation ordering for other TOCTOU windows. [e0e092095812203b-vuln]

## Sources
- e0e092095812203b-vuln: https://thehackernews.com/2026/12/researchers-chain-four-gvisor-flaws-to.html (gVisor sandbox escape: systrap writable memory leak, unchecked process ID, duplicate seccomp handle, DirectFS TOCTOU)
