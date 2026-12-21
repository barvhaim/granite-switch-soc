---
agent: vuln
version: 1
updated: '2026-12-15'
last_confirmed: '2026-12-15'
sources: 2
claims: 25
single_source_claims: 20
uncited_claims: 5
confidence: medium
from_proposal: 20261205-165115.json
---

# RPC context-handle hijack and pre-proof secret disclosure

## When it applies
- DCE/RPC, MS-RPC or other IPC services that hand out context handles. The vCenter vmdir service on TCP 2012 is the reference case [b85cc8d3d396355f].
- Challenge-response auth implementations (SRP, SPAKE, SCRAM, custom) where the server computes the shared secret before it verifies the client's proof [b85cc8d3d396355f].
- A vendor bulletin names an auth bypass in a directory service with no root cause. Example: vCenter CVE-2026-123903 in vmdir, CVSS 9.8, with no details (one low-confidence source) [f20ea21e43ecad6c].

## Root cause (CVE-2026-123890), three combined mistakes
1. **Secret returned before proof.** `Srv_rpc_srp_verifier_get_session_key` returns the SRP session key K once a verifier exists. It never checks the caller's authentication, ownership, or the csrp authenticated flag [b85cc8d3d396355f].
2. **Context lookup across connections.** `rpc_ss_ee_ctx_from_wire` resolves the supplied UUID against a process-wide table, with no comparison against the requesting connection or principal [b85cc8d3d396355f].
3. **Predictable handles.** Handles are UUIDv1 built from wall-clock time (`uuid__get_os_time`, ticks of 100 ns), and the clock sequence and node ID stay stable [b85cc8d3d396355f].

## Investigation path (code audit)
1. Grep auth servers for `*get_session_key*`, `*get_token*` and `*retrieve_secret*`. For each, confirm an `*_is_authenticated` check runs before secret material is returned [b85cc8d3d396355f].
2. Grep the RPC runtime's context lookup (ctx-from-wire). Check whether the handle is bound to the connection or principal. A recorded client used only for rundown is not an ownership check [b85cc8d3d396355f].
3. Grep handle generation for `uuid_create`, `UuidCreate` and `gettimeofday`. Time-based handles with stable clock-seq and node fields can be guessed [b85cc8d3d396355f].
4. Check interfaces registered with security callbacks against handlers that never re-check the principal [b85cc8d3d396355f].

## Reproduction (what made it confirmed)
1. Create a reference context just before the victim's login and another just after. In the PoC this bounded the target to 115,610 ticks (11.56 ms). The search stepped in 10-tick increments to match microsecond clock resolution, and recovered the handle in 5,083 queries (0.88 s) [b85cc8d3d396355f].
2. Use K to compute the SRP client proof M1 with A=2. Implementation quirks mattered: csrp serialises B without reducing it modulo N (276 bytes), and the legacy SRP OID needs non-standard token framing. The hunter angle adds that packet-protection keys come from PBKDF2-HMAC-SHA1 with 128 iterations [b85cc8d3d396355f].
3. Post-auth chain to root:
   - vmdirdbcp open/read/close on `/storage/db/vmware-vmdir/data.mdb` exports the STS signing key;
   - forge a SAML assertion (Metasploit modules exist) and call `POST /rest/com/vmware/cis/session`;
   - use the appliance API to create a superAdmin local account and enable SSH and Bash;
   - break out of the appliance CLI with PTY + `/bin/bash`;
   - `%superAdmin ALL= PASSWD: ALL` in `/etc/sudoers.d/applmgmt` gives root [b85cc8d3d396355f].

## Variant hypotheses
- Other Photon OS and VMware DCE/RPC services that use the same dcerpc runtime may have the same lookup across connections [b85cc8d3d396355f].
- CVE-2026-123890 was patched just before CVE-2026-123903, both in vmdir. Diff both fixes for a shared root cause. The threat angle in one card says 123890 was exploited in the wild from September 2026 (ARMORY CASTLE / UNC5221, BONESAW tool). Treat this as one source [f20ea21e43ecad6c].
- After any auth bypass on an appliance, look for DB-export interfaces, signing keys, account-creation and SSH-toggle APIs, and permissive sudoers.d group rules [b85cc8d3d396355f].

## Detection ideas
- Bursts of unauthenticated operation 1 on SRP helper interface c7e94609-6ab0-4767-8e92-b6485bff1649 where the handles differ only in their timestamp fields [b85cc8d3d396355f].
- The vmdird log line 'Remote DB transfer (/storage/db/vmware-vmdir/data.mdb) granted', followed by superAdmin creation, SSH/Bash enablement and a sudo to root in applmgmt and audit logs [b85cc8d3d396355f].

## Pitfalls
- SRP being a well-regarded protocol does not make the implementation safe. The server must compute K to verify the proof, so any exposure of K before the check breaks auth [b85cc8d3d396355f].
- The bulletin-only card has no root cause. Do not attribute CVE-2026-123903 to this mechanism without a diff [f20ea21e43ecad6c].

## Sources
- b85cc8d3d396355f: https://www.rapid7.com/blog/post/ra-rapid7-analysis-vmware-vcenter-srp-authentication-bypass-to-root-cve-2026-123890
- f20ea21e43ecad6c: https://securityaffairs.com/203931/security/vmware-patches-critical-vcenter-authentication-bypass-and-esx-flaws.html
