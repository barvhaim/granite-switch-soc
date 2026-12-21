---
agent: vuln
version: 1
updated: '2026-12-15'
last_confirmed: '2026-12-15'
sources: 2
claims: 34
single_source_claims: 16
uncited_claims: 16
confidence: low
from_proposal: 20261205-165618.json
---

# VMware vCenter Directory Service (vmdir) authentication bypasses and the vCenter → ESXi → AD path

## When it applies
- An advisory or intrusion involves vCenter's Directory Service (vmdir), SSO, or its RPC interface on TCP 2012. [4379a42a55d21cfd-vuln, aa014f4b55f462a9-vuln]
- You are auditing authentication in virtualization management planes: non-HTTPS RPC services, SRP/SSO handshakes, signing-key stores.

## Known bugs in this surface
- **CVE-2026-123890** (exploited as a zero-day since September 2026 by ARMORY CASTLE).
  - Root cause: the Secure Remote Password (SRP) login on the vmdir RPC interface (port 2012) generates predictable, timestamp-based identifiers, so an attacker can recover the session key without the password.
  - Bug class: CWE-288, authentication bypass through an alternate path.
  - Impact: a session as administrator@vsphere.local. [4379a42a55d21cfd-vuln]
- **CVE-2026-123903** (CVSS 9.8, network-reachable auth bypass in vmdir).
  - Broadcom explicitly says it is distinct from CVE-2026-123890, not a variant, even though both sit in the same component and were found within days of each other.
  - Three independent teams reported it, which signals the surface is easy to find bugs in. The root cause is not public. [aa014f4b55f462a9-vuln]
- The same advisory cycle also fixed vmdir DoS bugs (CVE-2026-123905/123906/123907). Whether they came out of the same audits is unknown. [aa014f4b55f462a9-vuln]

## Investigation path (code / variant hunting)
1. List every vmdir entry point: the LDAP interfaces, the RPC interface on 2012, and anything else exposing the directory. Non-standard-port RPC usually gets less scrutiny than the main HTTPS API. [4379a42a55d21cfd-vuln]
2. For SRP and any challenge-response login, audit how identifiers, nonces and salts are generated:
   - timestamp or counter seeding;
   - low entropy;
   - whether values can be precomputed or replayed. [4379a42a55d21cfd-vuln]
3. Walk the whole auth state machine for alternate paths (CWE-288): error handlers, legacy or compatibility modes, upgrade paths that skip the main check. [4379a42a55d21cfd-vuln]
4. When a second CVE lands in the same component, read the vendor advisory to decide "distinct vs variant" before writing either one off as a duplicate. Diff both fixes. Look for:
   - new randomness sources;
   - validation of session identifiers;
   - checks moved earlier in the call chain. [aa014f4b55f462a9-vuln, 4379a42a55d21cfd-vuln]
5. Once you have an authenticated admin, ask which secrets that session can reach without further authorisation. data.mdb held the SAML token-signing key, so admin access became Golden SAML persistence. Admin access is not supposed to grant secret-store reads. [4379a42a55d21cfd-vuln]

## Steps after admin access (to reproduce impact or scope an intrusion)
As reported by Mandiant/GTIG via Cyble: [4379a42a55d21cfd-vuln]
1. Copy data.mdb through authenticated directory-service APIs, then extract the SAML signing key and forge admin tokens. Forged tokens bypass passwords and MFA.
2. Enable SSH through the appliance management API (`/rest/appliance/access/ssh`). Read the master encryption key and the PostgreSQL credentials from the appliance filesystem. Disable SSH again afterwards.
3. Authenticate to managed ESXi hosts as vpxuser and as root, and add SSH keys to root's authorized_keys.
4. Pull files straight from guest VM disks (a domain controller's NTDS.dit and SYSTEM hive) to dump AD hashes.
- Initial access in that campaign was a different zero-day, on a BeyondTrust Remote Support appliance that could reach vCenter's internal ports. Exfiltration went back out through that appliance. [4379a42a55d21cfd-vuln]
- The tooling's build date was about two months before observed exploitation, so assume the exposure window began before the first detection. [4379a42a55d21cfd-vuln]

## Detection ideas
- Connections to vCenter port 2012 from hosts other than documented management tools. Also internal scanning for 443, 2012, 5480 and 9080. [4379a42a55d21cfd-vuln]
- New SSO admin accounts in vsphere.local that asset management doesn't know about. [4379a42a55d21cfd-vuln]
- PUT requests to `/rest/appliance/access/ssh` with an enable followed shortly by a disable. [4379a42a55d21cfd-vuln]
- Changes to root authorized_keys on ESXi hosts. vpxuser logins that don't come from vCenter's normal operations. [4379a42a55d21cfd-vuln]

## Pitfalls
- Two auth bypasses in one component within days are not necessarily variants. Rely on the vendor's statement and the fix diffs. [aa014f4b55f462a9-vuln]
- Patching vmdir does not revoke forged SAML tokens. Rotate the SAML signing key and the appliance secrets, and check ESXi for SSH keys. [4379a42a55d21cfd-vuln]
- The exact SRP weakness (timing oracle, replay, or direct computation) is not public. Treat the mechanism details as a lead. [4379a42a55d21cfd-vuln]

## Sources
- 4379a42a55d21cfd-vuln: https://cyble.com/blog/cve-2026-123890-vcenter-zero-day-patching/ (CVE-2026-123890 vmdir SRP bypass, ARMORY CASTLE chain)
- aa014f4b55f462a9-vuln: https://thehackernews.com/2026/11/vmware-vcenter-hit-by-another-critical.html (CVE-2026-123903, separate vmdir bypass, three independent reporters)
