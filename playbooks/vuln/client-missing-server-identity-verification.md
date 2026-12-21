---
agent: vuln
version: 1
updated: '2026-12-15'
last_confirmed: '2026-12-15'
sources: 1
claims: 11
single_source_claims: 8
uncited_claims: 3
confidence: low
from_proposal: 20261205-221011.json
---

# Clients that don't verify server identity (SSH host keys, CWE-322)

## When it applies
- Network devices or embedded firmware ship their own outbound clients (SSH, TLS, IPsec) instead of standard libraries. [848661bb7988aaf8]

## Case
In MikroTik RouterOS 6.0.0 through 7.24, `/system ssh` and `/system ssh-exec` accept any cryptographically valid host key. There is no known_hosts check, no trust-on-first-use prompt and no pinned fingerprint. A MITM can therefore impersonate the server, capture the username and password, and return arbitrary command output that RouterOS treats as real. Fixed in 7.25 (CVE-2026-67280). [848661bb7988aaf8]

## Investigation path
1. **List every outbound client feature** in the firmware: ssh/ssh-exec, fetch/HTTPS, backups, cloud sync. [848661bb7988aaf8]
2. **Trace from key exchange to authentication.** Confirm that a mismatch against stored or pinned keys is *rejected*. If none of the three mechanisms (known_hosts, TOFU, pinning) exists, the client is vulnerable. [848661bb7988aaf8]
3. **Test dynamically.** Redirect the device's outbound SSH to a server you control that has a fresh key, via a lab DNS or route change. Confirm that:
   - the connection proceeds with no warning
   - credentials arrive at your server
   - injected output is accepted, which matters when scripts act on it. [848661bb7988aaf8]
4. **Assess impact.** Count automation scripts that rely on ssh-exec output and credentials reused elsewhere. MITM preconditions include DNS poisoning or BGP hijacking. [848661bb7988aaf8]

## Variant hypotheses
- Sibling clients in the same codebase, e.g. RouterOS HTTPS fetch and its certificate checks. This is open in one source. [848661bb7988aaf8]
- Custom SSH clients in other router, IoT or OT firmware. [848661bb7988aaf8]

## Detection ideas
- Device SSH sessions that continue after a server key change with no logged trust decision. After patching, rotate credentials used by the device's SSH automation. [848661bb7988aaf8]

## Sources
- 848661bb7988aaf8: https://cert.pl/en/posts/2026/12/CVE-2026-67280/
