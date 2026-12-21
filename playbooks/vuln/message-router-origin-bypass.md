---
agent: vuln
version: 1
updated: '2026-11-04'
last_confirmed: '2026-11-04'
sources: 1
claims: 19
single_source_claims: 16
uncited_claims: 3
confidence: low
from_proposal: 20261104-135102.json
---

# Message Router Origin Validation Bypass via Reserved Identifier

## When it applies
- Internal message routing systems (IPC, RPC, microservice meshes) that use address headers to identify message origin
- Systems with "local" or "trusted" address aliases (loopback IDs, reserved router IDs, system process identifiers) recognized by downstream components
- Architectures where network clients can send messages into internal routing fabric, especially appliances and plugin systems

## Root cause pattern
The routing system has an anti-spoofing check at ingress that rejects messages with forged source addresses. However, the check validates only the **actual** (dynamically assigned) address values, not **reserved** alias values that downstream components also treat as "local" or "trusted". An attacker forges a reserved value (e.g., router ID = 1) in the message header. The ingress check passes because it only blocks the victim's actual router ID. Downstream services see the reserved value and grant local privileges, exposing internal APIs. [b461e02d7e7652d8-vuln]

**The architectural mismatch:** Validation logic checks `if (source == ACTUAL_ID) reject;` but trust logic checks `if (source == RESERVED_ID || source == ACTUAL_ID) trust;`. The gap between the two sets enables the bypass. [b461e02d7e7652d8-vuln]

## Investigation path
1. **Enumerate trust predicates.** Find every function that makes a "is this message local?" or "is this client privileged?" decision based on message headers. In the BeyondTrust case, this was `local-address predicate FUN_0155ad40` checking `(node matches) AND (router == 1 OR router == actual_router)`. [b461e02d7e7652d8-vuln]
2. **Extract the set of accepted values.** For each predicate, list all values that result in "trusted": actual node/router IDs, loopback addresses, reserved sentinel values, system UIDs/GIDs. Record these as set **T** (trusted values). [b461e02d7e7652d8-vuln]
3. **Locate the ingress anti-spoofing check.** Find the code that validates incoming network messages before forwarding them into the internal fabric. In the BeyondTrust case, this was `FUN_01566ae0` in the brain router. Record which values it rejects as set **R** (rejected values). [b461e02d7e7652d8-vuln]
4. **Compute the bypass set.** Calculate **T \ R** (values in T but not in R). Any value in this set can be forged by a network attacker to gain local privileges. In BeyondTrust, router ID 1 was in T (trusted by local-address predicate) but not in R (only actual router ID was rejected), creating the bypass. [b461e02d7e7652d8-vuln]
5. **Test with forged headers.** Craft a message with the source address set to a bypass value. Send it from a network client that should not have local access. Observe whether internal services accept the message and grant elevated operations. [b461e02d7e7652d8-vuln]
6. **Map exposed internal services.** Once origin bypass is confirmed, enumerate which internal APIs become reachable. In BeyondTrust, this exposed the thin-scc worker's native file-transfer service, which accepted absolute file paths and MRS server addresses from "local" callers. [b461e02d7e7652d8-vuln]

## Variant hypotheses
- **Other appliances with internal routing.** Network security appliances (firewalls, WAFs, VPN gateways), IoT hubs, and enterprise collaboration platforms often have internal message buses connecting management UI, worker processes, and backend services. Check for reserved address values (0, 1, 0xFFFFFFFF, "system", "localhost") that bypass ingress validation. [b461e02d7e7652d8-vuln]
- **Microservice meshes and service proxies.** Envoy, Linkerd, Istio, and HAProxy use headers like `X-Forwarded-For`, `X-Envoy-Internal`, or custom routing metadata to identify request origin. Check if reserved values ("internal", "127.0.0.1", cluster-local IPs) are accepted by upstream services but not validated at ingress. [b461e02d7e7652d8-vuln]
- **Plugin and extension architectures.** Browser extensions, IDE plugins, and containerized apps often have IPC channels where "system" or "host" identifiers grant elevated access. Check if these identifiers can be forged in messages from untrusted contexts (content scripts, sandboxed iframes, guest containers). [b461e02d7e7652d8-vuln]
- **Process-to-process IPC.** Unix domain sockets, named pipes, D-Bus, and Windows LPC/ALPC use sender PID/UID to authorize operations. Check if PID 0 (kernel), PID 1 (init), UID 0 (root), or other reserved values bypass authentication when forged. [b461e02d7e7652d8-vuln]

## Detection ideas
- **Log origin mismatches.** Alert when a message's claimed source address (in headers) does not match the actual connection source (socket peer, TLS client cert, authenticated session). This catches forgery attempts. [b461e02d7e7652d8-vuln]
- **Flag reserved identifier use from external sources.** Monitor for messages with source addresses set to reserved values (0, 1, loopback) arriving from network interfaces (not Unix sockets, not localhost). Legitimate internal messages should not traverse external interfaces. [b461e02d7e7652d8-vuln]
- **Audit path: Correlate anti-spoofing and trust checks.** In code review, extract both rejection logic and acceptance logic into a table. For each row, verify that every value accepted by trust logic is also checked by anti-spoofing. Any unchecked value is a potential bypass. [b461e02d7e7652d8-vuln]

## Pitfalls
- **Reserved values may not be documented.** Unlike API parameters, internal address aliases are often implicit in code (hardcoded 0, 1, -1) with no specification. Grep for comparisons like `if (id == 1)` or `if (addr == 0)` in trust predicates to find them. [b461e02d7e7652d8-vuln]
- **Validation and consumption may be in different binaries.** In the BeyondTrust case, ingress validation was in `app/brain` while trust checks were in `app/thin-scc`. Auditing requires analyzing both components and confirming they agree on reserved value semantics. [b461e02d7e7652d8-vuln]
- **Some reserved values are legitimately forgeable.** For example, PID 0 in some Unix socket implementations or session ID 0 in some protocols. Confirm that the reserved value actually grants privilege before calling it a vulnerability. [b461e02d7e7652d8-vuln]

## Example: BeyondTrust Remote Support origin bypass (CVE-2026-102764)
BeyondTrust's MRS (message routing system) used node:router:handler addresses. The brain router's anti-spoofing check at `FUN_01566ae0` rejected messages where `source.router == actual_router_id`. However, downstream local-address predicate `FUN_0155ad40` trusted messages where `source.router == 1` (reserved local alias) **or** `source.router == actual_router_id`. An unauthenticated attacker forged router ID 1, bypassing ingress validation while gaining local privileges downstream. This exposed the thin-scc worker's native file-transfer service, which accepted absolute file paths and MRS server addresses from "local" callers. The attacker wrote a PHP web shell to `/app/www/public/` and achieved RCE as UID 1000. [b461e02d7e7652d8-vuln]

**Key detail:** Router ID 1 was never assigned to a network peer (it was a local-only alias), so the ingress check never tested for it. The fix must validate **both** actual IDs **and** all reserved aliases. [b461e02d7e7652d8-vuln]

## Sources
- b461e02d7e7652d8-vuln: https://www.rapid7.com/blog/post/ra-rapid7-analysis-unauthenticated-file-upload-to-rce-in-beyondtrust-remote-support-cve-2026-102764 (CVE-2026-102764: BeyondTrust Remote Support origin-validation bypass to RCE)
