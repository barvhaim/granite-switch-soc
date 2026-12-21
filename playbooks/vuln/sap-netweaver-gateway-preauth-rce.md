---
agent: vuln
version: 1
updated: '2026-12-15'
last_confirmed: '2026-12-15'
sources: 1
claims: 46
single_source_claims: 24
uncited_claims: 22
confidence: low
from_proposal: 20261128-075455.json
---

# SAP NetWeaver ICM/Gateway Pre-Authentication RCE

## When it applies
- Auditing SAP NetWeaver Application Server ABAP, SAP Gateway, SAP Web Dispatcher, or other SAP network-facing components
- Investigating pre-authentication remote code execution in load balancers, reverse proxies, or gateway components
- Variant hunting after SAP security updates, especially those branded by security researchers (ICM2SHELL, PROXYGATE)
- Reviewing trust boundaries between external and internal networks in enterprise middleware

## Root cause patterns

### 1. Memory corruption in HTTP/protocol handling (ICM2SHELL)
SAP's Internet Communication Manager (ICM) and Web Dispatcher components process HTTP traffic before authentication. Memory corruption vulnerabilities in request parsing, header handling, or protocol processing provide pre-authentication remote code execution primitives. CVE-2026-76964 (ICM) and CVE-2026-89126 (Web Dispatcher) were collectively tracked as ICM2SHELL, suggesting shared code or similar patterns. [4864fb36b4782d0a-vuln]

### 2. Broken access control in gateway/proxy components (PROXYGATE)
Components that bridge external and internal networks (like SAP Gateway) often make trust assumptions about traffic origin. CVE-2026-89103 (PROXYGATE) is a broken access control flaw allowing unauthenticated external attackers to impersonate internal application servers, achieving full system compromise with installation account privileges. [4864fb36b4782d0a-vuln]

### 3. Missing authentication in SAML/SSO handlers
Authentication framework components like SAML2 Service Provider in NetWeaver may have optional code paths or edge cases where authentication checks are incomplete. CVE-2026-120017 is a missing authentication vulnerability in the SAML2 component. [4864fb36b4782d0a-vuln]

## Investigation path

### For memory corruption in network-facing components
1. **Identify HTTP/protocol parsing code in network-facing SAP components**: ICM, Web Dispatcher, Gateway. These run before authentication and are exposed by design. [4864fb36b4782d0a-vuln]
2. **Audit request parsing for memory safety bugs**: Look for buffer handling in HTTP header parsing, body processing, protocol state machines. Check for integer overflows in size calculations, buffer overflows in copies, use-after-free in connection handling.
3. **Check sibling components for variants**: When a memory corruption is found in ICM, immediately audit Web Dispatcher for the same bug class. Shared code patterns or copy-paste often replicate vulnerabilities. [4864fb36b4782d0a-vuln]
4. **Reproduce without authentication**: Stand up a vulnerable SAP instance, craft malicious HTTP requests, confirm code execution before any authentication step.

### For broken access control in gateway/proxy
1. **Map trust boundaries in SAP Gateway**: Identify where external traffic is forwarded to internal application servers. Document authentication and authorization checks at each boundary. [4864fb36b4782d0a-vuln]
2. **Check for origin validation**: Does the gateway verify that requests claiming to come from internal services actually originate from trusted IPs/networks? Look for missing checks on source IP, authentication tokens, or mutual TLS.
3. **Test impersonation**: From an external position, craft requests that claim to be from internal app servers. Check if the gateway accepts them without proper authentication. [4864fb36b4782d0a-vuln]
4. **Enumerate privileged operations**: What can an attacker do after successfully impersonating an internal server? Full system access, data exfiltration, configuration changes?

### For missing authentication in SAML/SSO
1. **Enumerate all entry points processing external assertions**: SAML handlers, OAuth endpoints, SSO integration points. [4864fb36b4782d0a-vuln]
2. **Check authentication bypass paths**: Look for optional code paths, error handlers, or fallback logic that might skip validation.
3. **Test with malformed/missing credentials**: Send SAML assertions without signatures, with expired timestamps, or with manipulated attributes. Verify that all are rejected.

## Variant hypotheses
- When ICM or Web Dispatcher has a memory corruption bug, check other SAP components that parse HTTP or network protocols: SAP Message Server, SAP Router, SAP Cloud Connector. [4864fb36b4782d0a-vuln]
- If PROXYGATE-style broken access control exists in Gateway, check other SAP components that bridge networks or trust boundaries: SAP Process Integration, SAP Process Orchestration. [4864fb36b4782d0a-vuln]
- Audit other enterprise middleware and gateway products for similar patterns: Oracle WebLogic, IBM WebSphere, Apache HTTP Server with reverse proxy modules.
- When a SAML2 missing authentication bug is disclosed, check other SSO integration points in SAP: Kerberos, OAuth, OpenID Connect handlers.

## Detection ideas
- Monitor SAP Gateway logs for unauthorized registration attempts or anomalous trust relationships. Alert when external IPs appear to be internal application servers. [4864fb36b4782d0a-vuln]
- Alert on HTTP requests to SAP components with malformed headers, unusual lengths, or patterns associated with memory corruption exploits (large repeating strings, null bytes in headers).
- Track network traffic from SAP service accounts to unexpected destinations (reverse shells, C2 infrastructure).
- Monitor SAP patch releases for exploitation within 72 hours - CVE-2026-58231 was weaponized days after patch. [4864fb36b4782d0a-vuln]
- Cross-reference discovered SAP vulnerabilities against CISA KEV catalog to prioritize variant hunting: 14 SAP CVEs have been exploited since 2021, three tied to ransomware. [4864fb36b4782d0a-vuln]

## Pitfalls
- 10/10 CVSS scores with "no user interaction" and "unauthenticated" mean the bug is in protocol handling before authentication. Don't waste time auditing authenticated endpoints when hunting variants. [4864fb36b4782d0a-vuln]
- SAP security updates often don't disclose technical details. Use patch diffing (compare vulnerable vs fixed binaries) to identify root causes when vendor advisories are vague. [4864fb36b4782d0a-vuln]
- Vendor-assigned research names like ICM2SHELL and PROXYGATE signal bug classes that security firms consider significant. Use them as starting points for variant analysis. [4864fb36b4782d0a-vuln]
- Gateway/proxy components may have multiple authentication layers (network, TLS client cert, application token). A bug in one layer doesn't necessarily bypass all of them - verify end-to-end exploitation.

## Exploitation context
All four CVEs patched in November 2026 allow unauthenticated remote code execution without user interaction:
- CVE-2026-76964 (ICM memory corruption): 10/10 CVSS, pre-auth RCE [4864fb36b4782d0a-vuln]
- CVE-2026-89126 (Web Dispatcher memory corruption): 10/10 CVSS, pre-auth RCE [4864fb36b4782d0a-vuln]
- CVE-2026-89103 (Gateway broken access control, PROXYGATE): 10/10 CVSS, allows external attacker to impersonate internal app servers [4864fb36b4782d0a-vuln]
- CVE-2026-120017 (SAML2 missing authentication): 10/10 CVSS, unauthorized access [4864fb36b4782d0a-vuln]

**Attack surface**: All vulnerabilities target network-facing SAP components that are exposed by design. No authentication or user interaction required.

## Takeaways
- When auditing load balancers, reverse proxies, and gateway components, prioritize memory corruption in HTTP parsing and request handling - they are network-facing by design and reachable without authentication. [4864fb36b4782d0a-vuln]
- In gateway or proxy components that bridge external and internal networks, check every trust boundary crossing for proper authentication and origin validation - broken access control here means external attackers can impersonate internal services. [4864fb36b4782d0a-vuln]
- When a memory corruption is found in one component of a suite (ICM), immediately check sibling components with similar responsibilities (Web Dispatcher) for variants - shared code patterns or copy-paste often replicate the same bug. [4864fb36b4782d0a-vuln]
- In authentication frameworks like SAML2, missing authentication checks are often in optional code paths or edge cases - audit every entry point that processes external assertions or tokens for complete validation. [4864fb36b4782d0a-vuln]
- Network-facing SAP components (ICM, Web Dispatcher, Gateway) are high-value targets for pre-auth RCE - when patch diffing SAP updates, prioritize these components for variant hunting. [4864fb36b4782d0a-vuln]
- Track vendor-assigned research names like ICM2SHELL and PROXYGATE - they signal bug classes that security firms consider significant enough to brand, making them good starting points for variant analysis. [4864fb36b4782d0a-vuln]
- A 10/10 CVSS score with 'no user interaction' and 'unauthenticated' means the bug is in protocol handling or parsing before authentication - focus on early-stage request processing when hunting similar issues. [4864fb36b4782d0a-vuln]

## Open questions
- What is the exact memory corruption root cause in ICM and Web Dispatcher (buffer overflow, integer overflow, use-after-free)?
- What specific input triggers the memory corruption in ICM2SHELL - HTTP headers, body, protocol handling?
- How does PROXYGATE bypass authentication - is it a confused deputy, missing origin check, or trust assumption on internal traffic?
- What are the specific Gateway protocol handlers or registration mechanisms that fail to validate authentication?
- Are ICM and Web Dispatcher vulnerabilities the same bug class in shared code or independent variants?
- What primitives does the memory corruption provide - arbitrary write, control flow hijack, information leak?
- What is the nature of the SAML2 missing authentication bug - is it a signature bypass, assertion injection, or disabled check?

## Sources
- 4864fb36b4782d0a-vuln: https://www.bleepingcomputer.com/news/security/sap-patches-four-maximum-severity-security-vulnerabilities/ (SAP November 2026 security updates: CVE-2026-76964, CVE-2026-89126 ICM2SHELL, CVE-2026-89103 PROXYGATE, CVE-2026-120017)
