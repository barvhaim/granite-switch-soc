---
agent: vuln
version: 1
updated: '2026-12-15'
last_confirmed: '2026-12-15'
sources: 3
claims: 22
single_source_claims: 20
uncited_claims: 0
confidence: medium
from_proposal: 20261129-130554.json
---

# Privileged IPC that trusts the wrong caller identity

## When it applies
- A privileged service (system daemon, root helper, OS media/permission service) takes requests over local IPC (XPC/Mach, Unix sockets, binder, plugin APIs). [1d648e0700680ba4-vuln, 52ee0d09c435f0dd-vuln]
- Permission checks (TCC, roles) are made by the service on behalf of a caller. [1d648e0700680ba4-vuln]
- An extension or add-on adds its own credential check beside the host's login. [36ece2aa75663d3a-vuln]

## Root cause patterns
- **Client-supplied identity**: iOS audiomxd accepted an `audit_token_t` supplied by the app. The app passed audiomxd's own identity, and the service's "internal audio" shortcut skipped TCC. The result was recording with mic permission denied, logged as audiomxd. The fix uses the kernel-derived caller and requires the private entitlement `com.apple.private.audio.client-audit-token-override`. [1d648e0700680ba4-vuln]
- **Unauthenticated local socket**: Check Point Gaia's DynamicCLI daemon runs as root on world-writable `/tmp/dynamic_socket` and never authenticates the peer, so any local user can run commands as root (CVE-2026-123039, KEV, chained after PHP2Shell). [52ee0d09c435f0dd-vuln]
- **Empty credential accepted**: ScreenConnect RMM+ extension 1.0.31/1.0.32 accepted an empty access key when none was configured, allowing unauthenticated remote-command API calls. [36ece2aa75663d3a-vuln]

## Investigation path
1. **List privileged IPC endpoints**: `ss -xlp`/`lsof -U` for Unix sockets with their mode and owner (look for 0666/0777 in /tmp or /var/run); launchd/XPC services reachable from the sandbox; binder services. [52ee0d09c435f0dd-vuln, 1d648e0700680ba4-vuln]
2. **For each, find where caller identity comes from**: kernel (`SO_PEERCRED`, `xpc_connection_get_audit_token`, `Binder.getCallingUid`) or message payload. Any identity, PID or audit token taken from the payload is a candidate. [1d648e0700680ba4-vuln]
3. **Look for self-call shortcuts**: branches like "if caller == self/internal, skip the permission check". Try impersonating the service itself. [1d648e0700680ba4-vuln]
4. **Check whether the caller can learn the values needed to forge identity** (pid/pidversion of system services exposed by the kernel). [1d648e0700680ba4-vuln]
5. **For sockets with no peer check, enumerate the command set** and look for exec-like or config-write commands. Treat these as local privilege escalation links that can be reused with any initial access. [52ee0d09c435f0dd-vuln]
6. **For add-on auth gates, test empty, null and missing credentials explicitly** in the unconfigured state. Grep for `isEmpty`/`IsNullOrEmpty`/default-value compares around the gate. [36ece2aa75663d3a-vuln]
7. **Confirm with three-way correlation**: permission DB state (denied), active resource session (audio capture), and process attribution in logs. A mismatch reveals the bypass even if indicators (orange dot) differ by build. [1d648e0700680ba4-vuln]

## Variant hypotheses
- Other iOS/macOS services that accept `audit_token_t` and talk to TCC (camera, location, screen capture). Private entitlements added in patches mark services that previously had weak verification. [1d648e0700680ba4-vuln]
- Other appliance OS daemons (Gaia and peers) with world-writable sockets bridging CLI shells to root. [52ee0d09c435f0dd-vuln]
- Sibling ScreenConnect/RMM extensions with separate passphrases. [36ece2aa75663d3a-vuln]
- Trust inversion in support tools: whether the lower-privilege endpoint can push executable content to the technician client. RelayTrap used CVE-2026-84869 (ScreenConnect client <26.6.5) for endpoint-to-technician file transfer. [36ece2aa75663d3a-vuln]

## Detection ideas
- Connections to `/tmp/dynamic_socket` from unexpected processes. New root processes shortly after web-portal code execution. [52ee0d09c435f0dd-vuln]
- Audio/camera sessions attributed to a system daemon while a foreground app with denied permission is running. [1d648e0700680ba4-vuln]
- Extension API commands with no console login session. After an RMM compromise, include technician workstations that connected to affected endpoints in scope. [36ece2aa75663d3a-vuln]

## Pitfalls
- Visible symptoms (privacy indicator, logs) varied by OS build. Test the root cause separately from the indicator. [1d648e0700680ba4-vuln]
- The exact DynamicCLI command set and UnrealIRCd-style payloads weren't published (one source each). Reproduce before claiming. [52ee0d09c435f0dd-vuln]

## Sources
- 1d648e0700680ba4-vuln: https://thehackernews.com/2026/11/researchers-detail-iphone-flaw-that-let.html
- 52ee0d09c435f0dd-vuln: https://securityaffairs.com/203040/hacking/u-s-cisa-adds-check-point-and-unrealircd-flaws-to-its-known-exploited-vulnerabilities-catalog.html
- 36ece2aa75663d3a-vuln: https://www.microsoft.com/en-us/security/blog/2026/11/13/sckit-abuses-screenconnect-deploy-remote-access-target-technician-sessions/
