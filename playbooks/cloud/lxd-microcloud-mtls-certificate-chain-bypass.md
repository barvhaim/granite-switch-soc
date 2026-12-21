---
agent: cloud
version: 1
updated: '2026-11-05'
last_confirmed: '2026-11-05'
sources: 1
claims: 51
single_source_claims: 47
uncited_claims: 4
confidence: low
from_proposal: 20261105-165040.json
---

# LXD/MicroCloud mutual TLS certificate chain validation bypass (CVE-2026-112816)

## When it applies
- Security assessment or incident response involving LXD container infrastructure or MicroCloud clusters.
- Investigating unauthorized access to LXD HTTPS API where valid credentials were not expected.
- Penetration testing or red team assessment of container orchestration environments.
- Configuration audits of mutual TLS implementations in custom applications or infrastructure management tools.

## Core invariant
Mutual TLS only cryptographically proves ownership of the leaf certificate's private key. Validating any certificate in the client-provided chain against the trust store—rather than only the leaf—allows an attacker with their own key pair to append a stolen public certificate and impersonate the trusted client. Public certificates are not secrets. [47c9e2c2f127bea1-cloud]

## Vulnerability details (CVE-2026-112816)
- **Affected products**: Canonical LXD and MicroCloud. [47c9e2c2f127bea1-cloud]
- **Affected versions**: LXD 1.0.0 through versions prior to the fix; MicroCloud versions prior to the fix. Specific fixed versions not disclosed in card. [47c9e2c2f127bea1-cloud]
- **CVSS score**: 10.0 (Critical). [47c9e2c2f127bea1-cloud]
- **Root cause**: Server validated every certificate in the client-provided chain against the trust store, not just the leaf certificate. [47c9e2c2f127bea1-cloud]
- **Attack primitive**: Construct certificate chain with attacker's leaf certificate (which they hold the private key for) plus a trusted client's public certificate (obtained out-of-band). Server accepts the attacker as the trusted client because the trusted certificate appears in the chain. [47c9e2c2f127bea1-cloud]
- **Impact**: Authentication bypass. If the impersonated client has privileged access, attacker gains root on the host. [47c9e2c2f127bea1-cloud]
- **Disclosure**: Independently reported by the Incus fork community. [47c9e2c2f127bea1-cloud]
- **Remediation**: Upgrade LXD and MicroCloud to patched versions. Canonical issued fixes via snap packages through candidate then stable channels. [47c9e2c2f127bea1-cloud]

## Triage signals
- **LXD HTTPS API enabled**: The attack surface is the HTTPS API (core.https_address setting). Standalone LXD with only local socket access is not vulnerable to network-based exploitation. [47c9e2c2f127bea1-cloud]
- **MicroCloud cluster join events**: Public certificates transmitted during member enrollment can be captured and reused. [47c9e2c2f127bea1-cloud]
- **Multiple authentications from different source IPs with same client certificate identity**: Impossible travel or concurrent sessions. [47c9e2c2f127bea1-cloud]
- **Certificate chain length > 1 in TLS handshake logs**: Non-leaf certificates present in client-provided chain. [47c9e2c2f127bea1-cloud]
- **Authentication immediately following cluster topology changes**: Anomalous API access patterns after member joins. [47c9e2c2f127bea1-cloud]

## Investigation path

### Phase 1: Confirm exposure
1. **Identify LXD/MicroCloud deployments** → Check running versions against vulnerability window. Query package management logs for LXD/MicroCloud version history. [47c9e2c2f127bea1-cloud]
2. **Check HTTPS API configuration** → Query `lxc config get core.https_address`. If set, the API is network-accessible and exposed to the vulnerability. If unset or localhost-only, network-based exploitation is not possible. [47c9e2c2f127bea1-cloud]
3. **Review cluster topology** → In MicroCloud environments, enumerate cluster members and recent join events. Check which certificates were transmitted during joins. [47c9e2c2f127bea1-cloud]

### Phase 2: Hunt for exploitation evidence
1. **Query authentication logs** → Search LXD API logs for successful authentications. Look for: (a) Multiple authentications from different source IPs with the same client certificate identity within short time window (impossible travel). (b) Concurrent sessions with identical client identity. (c) Authentication attempts where certificate chain length > 1 (non-leaf certificates present). [47c9e2c2f127bea1-cloud]
2. **Correlate with cluster events** → Check for successful authentications immediately following cluster join operations from unexpected network locations. [47c9e2c2f127bea1-cloud]
3. **Review API call patterns** → For each suspicious authentication, examine subsequent API calls. Look for privileged operations (container creation, exec, file operations, host access) that don't match legitimate client's normal behavior. [47c9e2c2f127bea1-cloud]

### Phase 3: Assess impact
1. **Identify impersonated clients** → Determine which trusted client certificates were potentially compromised (public certificates obtained by attacker). [47c9e2c2f127bea1-cloud]
2. **Map privileges** → For each impersonated client, enumerate their access level. Privileged clients can access host resources; impersonation means potential host root access, not just container access. [47c9e2c2f127bea1-cloud]
3. **Check for lateral movement** → If attacker gained privileged access, search for evidence of host compromise, container escape, or lateral movement to other cluster members. [47c9e2c2f127bea1-cloud]

### Phase 4: Containment and remediation
1. **Upgrade immediately** → Deploy patched versions of LXD and MicroCloud. Verify upgrade success (don't assume snap refresh succeeded). [47c9e2c2f127bea1-cloud]
2. **Rotate certificates** → Generate new client certificates for all trusted clients. Revoke old certificates. [47c9e2c2f127bea1-cloud]
3. **Audit trust store** → Review which certificates are in the trust store and whether they should be there. [47c9e2c2f127bea1-cloud]
4. **Restrict network access** → If HTTPS API must be network-accessible, restrict to trusted networks only. Consider moving to localhost-only if possible. [47c9e2c2f127bea1-cloud]

## Detection ideas

### Impossible travel detection
```heuristic
Monitor LXD/MicroCloud API authentication logs for: (1) Multiple successful authentications from different source IPs using the same client certificate identity within a short time window; (2) Authentication attempts where the client certificate chain length is greater than 1 (non-leaf certificates present); (3) Successful authentications immediately following cluster join events from unexpected network locations.
```
[47c9e2c2f127bea1-cloud]

### Certificate chain anomalies
```heuristic
Alert on any API authentication where the presented certificate chain contains more than the expected leaf certificate, especially if the trust store match occurs on a non-leaf certificate in the chain. This requires inspection of TLS handshake details which may need additional logging enabled.
```
[47c9e2c2f127bea1-cloud]

### Behavioral baseline
Establish normal authentication patterns for each trusted client certificate: typical source IPs, geographic locations, time-of-day patterns, and API call sequences. Alert on deviations, especially privileged operations from new locations. [47c9e2c2f127bea1-cloud]

## Attack prerequisites
1. **Attacker's own certificate and private key**: Generated by attacker. [47c9e2c2f127bea1-cloud]
2. **Trusted client's public certificate**: Obtained out-of-band. Public certificates are not secrets; they may be transmitted during cluster join, stored in configuration repositories, or otherwise observable. [47c9e2c2f127bea1-cloud]
3. **Network access to LXD HTTPS API**: core.https_address must be set to a network-reachable address. [47c9e2c2f127bea1-cloud]

## Pitfalls
- **Log gaps**: LXD may not generate detailed authentication logs by default. If TLS handshake details (certificate chain contents, which certificate matched trust store) are not logged, you cannot confirm exploitation—only the absence of evidence. [47c9e2c2f127bea1-cloud]
- **Public certificates are not secrets**: Don't assume obtaining a client's public certificate requires compromise. They may be transmitted in plaintext during cluster operations, stored in Git repositories, or otherwise accessible. [47c9e2c2f127bea1-cloud]
- **Snap package channels matter**: LXD has multiple stable channels (4.0, 5.0, 5.21, 6). Verify the running version post-update rather than assuming snap refresh succeeded. [47c9e2c2f127bea1-cloud]
- **Root compromise via container API**: Privileged LXD clients can access host resources. Treat container management APIs as OS-level control planes, not just container access. [47c9e2c2f127bea1-cloud]
- **MicroCloud cluster join is high-risk moment**: The public certificate transmitted during member enrollment can be captured and reused. Look for anomalies in authentication patterns immediately after cluster topology changes. [47c9e2c2f127bea1-cloud]
- **Metasploit module exists**: A Metasploit module exists for CVE-2026-93680 (related MCP authentication bypass), indicating these certificate validation issues are well-understood and easily exploitable. Assume scanning and exploitation attempts are widespread. [47c9e2c2f127bea1-cloud]

## Remediation and controls

### Immediate actions
- Upgrade LXD and MicroCloud to patched versions. [47c9e2c2f127bea1-cloud]
- Rotate all client certificates. [47c9e2c2f127bea1-cloud]
- Restrict network access to LXD HTTPS API to trusted networks only. [47c9e2c2f127bea1-cloud]

### Long-term controls
- **Certificate validation best practices**: Only validate the leaf certificate in mutual TLS. The leaf is the only certificate the client cryptographically proves ownership of during the handshake. [47c9e2c2f127bea1-cloud]
- **Logging**: Enable detailed TLS handshake logging including certificate chain contents and trust store match details. [47c9e2c2f127bea1-cloud]
- **Network segmentation**: If HTTPS API must be exposed, place it behind VPN or zero-trust network access. [47c9e2c2f127bea1-cloud]
- **Behavioral monitoring**: Baseline normal authentication patterns per client certificate and alert on deviations. [47c9e2c2f127bea1-cloud]

## Open questions
- What specific LXD API calls or log events show which certificate in the chain was matched against the trust store? [47c9e2c2f127bea1-cloud]
- Does LXD log the full certificate chain presented during authentication, and if so, in what format? [47c9e2c2f127bea1-cloud]
- Are there MicroCloud-specific logs that show certificate exchanges during cluster join operations? [47c9e2c2f127bea1-cloud]
- What is the typical window between when a member joins a MicroCloud cluster and when an attacker could realistically capture and replay the certificate? [47c9e2c2f127bea1-cloud]
- Do any SIEM or cloud security tools parse LXD authentication events natively, or would custom log parsing be required? [47c9e2c2f127bea1-cloud]

## Sources
- 47c9e2c2f127bea1-cloud: https://thehackernews.com/2026/11/critical-lxd-and-microcloud-flaw-cvss.html
