---
agent: threat
version: 1
updated: '2026-12-15'
last_confirmed: '2026-12-15'
sources: 1
claims: 38
single_source_claims: 12
uncited_claims: 26
confidence: low
from_proposal: 20261119-053741.json
---

# Web API broken access control (IDOR/BOLA) vulnerability research

## When it applies
- You are conducting security research or penetration testing on multi-tenant web APIs, SaaS platforms, or cloud service APIs.
- Investigating incidents where unauthorized access to another user's data, device configurations, or cryptographic secrets occurred through API abuse.
- Analyzing mobile app or IoT device pairing flows that communicate with backend management APIs.
- Reports of users accessing other tenants' resources by modifying identifiers in API requests.

## Triage signals
- API endpoints that accept tenant/project/organization identifiers as parameters (URL path, query string, request body) without apparent authorization checks.
- Management consoles or developer portals that expose tenant identifiers in UI, page source, or API responses.
- Device pairing or enrollment flows that require API communication during setup.
- API documentation showing resource access patterns with substitutable IDs (e.g., `/v1/projects/{project_id}/devices/{device_id}`).
- Reports of OAuth tokens with broad service scopes that work across multiple resource types or tenants.

## Investigation path
1. **Create test accounts representing different tenants/users in the target system.** For Google Fast Pair, this was creating victim and attacker accounts with separate GCP projects via the Fast Pair Developer Console. Each user should have isolated resources that should not be accessible to the other. [35d12532a06b727f-threat]

2. **Identify the tenant/project/user identifiers used by the API.** These may be visible in developer consoles, API responses during normal operations, or encoded in tokens. For Google Fast Pair, each user received a unique GCP Project Number when creating devices. [35d12532a06b727f-threat]

3. **Set up an HTTP proxy (Burp Suite, OWASP ZAP, mitmproxy) and configure Burp Suite Match and Replace rules to systematically swap tenant identifiers.** This automates testing: configure rules to replace your attacker account's project number with the victim's project number in all request bodies, URL paths, and query parameters. This is faster and more thorough than manual request editing. [35d12532a06b727f-threat]

4. **Test CRUD operations (Create, Read, Update, Delete) on the victim's resources using the attacker's authentication token and modified identifiers.** For nearbydevices-pa.googleapis.com, swapping the project number in API requests allowed full access to victim's device list, device details, and device secrets with no access control checks. [35d12532a06b727f-threat]

5. **Prioritize testing for access to cryptographic secrets, private keys, certificates, or other high-impact data.** For Google Fast Pair, IDOR access to Anti-Spoofing Private Keys was the critical finding—these keys enable device impersonation and MITM attacks on Bluetooth connections. Programs pay more for key compromise than metadata access. [35d12532a06b727f-threat]

6. **If device pairing or enrollment flows are involved, proxy that traffic to discover information disclosure.** Legitimate pairing processes often leak tenant identifiers that can be used to exploit separate IDOR bugs. For Google Fast Pair, proxying phone traffic during Pixel Buds pairing revealed that the GetObservedDevice gRPC endpoint leaked both Model ID and Project Number in response protobuf—providing the identifiers needed to construct IDOR attacks against any Fast Pair device. [35d12532a06b727f-threat]

7. **When standard protobuf decoding tools fail, use API debugging parameters and content-type negotiation to map field IDs.** For nearbydevices-pa.googleapis.com, adding `$outputDefaults=1` query parameter and `Content-Type: application/json+protobuf` header caused the API to return JSON with field IDs, enabling hand-decoding of only the required fields using the wire format spec. [35d12532a06b727f-threat]

8. **Assess the real-world exploitability and impact.** For hardware device APIs, determine whether 'secret keys' provide real security or just obfuscation. Google acknowledged Fast Pair Anti-Spoofing Private Keys are often stored unencrypted in firmware and only some devices can receive firmware updates to rotate compromised keys—meaning the entire key-based trust model is compromised for many devices. [35d12532a06b727f-threat]

9. **Test whether OAuth tokens with broad service scopes can access management APIs with weaker authorization than the console UI.** REST and gRPC endpoints may have different authorization logic than web UIs. Test these directly with valid but low-privilege tokens. [35d12532a06b727f-threat]

10. **Document the complete attack chain and impact.** For disclosure, show: (1) how identifiers are obtained (reconnaissance), (2) how IDOR is exploited (PoC requests), (3) what sensitive data is accessed (secrets, keys, PII), (4) real-world impact (device impersonation, MITM, data breach). [35d12532a06b727f-threat]

## Detection ideas (for defenders)
- Alert when API requests contain project/tenant/user identifiers that don't match the authenticated user's owned resources. This requires backend correlation of auth identity (OAuth subject, API key owner) to resource ownership—log both for every request and flag mismatches. [35d12532a06b727f-threat]
- Monitor for unusual access patterns: single authentication token accessing resources across multiple tenants/projects, especially if the token's owning user has no legitimate cross-tenant role.
- Flag API requests with substituted identifiers: if a user's normal requests use project ID `12345` but a new request from the same token uses project ID `67890`, investigate.
- For device/IoT APIs, alert when device secret material (private keys, certificates, PSKs) is accessed via API by any identity other than the device owner or a privileged service account.

## Response checks (for vendors)
- Implement proper authorization checks on all API endpoints: verify that the authenticated user/service account owns or has explicit permission to access the requested resource.
- Avoid exposing tenant/project identifiers unnecessarily in API responses, UI, or during pairing flows. If disclosure is required, ensure separate endpoints enforce authorization before sensitive operations.
- Review OAuth token scopes: ensure tokens with broad scopes (e.g., cloud platform read/write) cannot access management APIs without additional authorization.
- For hardware device APIs, implement defense in depth: even if keys are extractable from firmware, enforce certificate pinning, device attestation, or other controls that make stolen keys less useful.
- When cryptographic secrets are compromised, assess: (1) which devices can receive firmware updates to rotate keys, (2) which devices are permanently vulnerable, (3) whether the trust model needs fundamental redesign.

## Pitfalls
- **IDOR testing requires multiple test accounts.** A single account cannot discover access control flaws—you need at least two tenant/user accounts to verify isolation.
- **Absence of authorization errors is not proof of proper access control.** The API may return HTTP 200 for any authenticated request; verify you are actually accessing another tenant's data, not an empty result set scoped to your own account.
- **Identifier obfuscation (UUIDs, hashes) is not authorization.** Even if tenant IDs are not sequential integers, IDOR is still exploitable if authorization checks are missing.
- **Information disclosure during legitimate flows (pairing, enrollment) enables IDOR exploitation.** Chain these together: reconnaissance via info disclosure, then exploitation via IDOR.
- **Hardware 'secret keys' distributed in consumer products are often extractable from firmware.** If keys cannot be rotated (no firmware update mechanism), the security model is fundamentally broken for those devices. Document this for disclosure. [35d12532a06b727f-threat]
- **OAuth tokens with broad scopes may have access to APIs not visible in UI.** REST/gRPC endpoints may be less hardened than web UIs—test them directly.

## Open questions
- What proportion of multi-tenant APIs have proper authorization checks vs. relying on identifier obscurity?
- How common is information disclosure of tenant identifiers during pairing/enrollment flows across IoT ecosystems?
- For compromised device keys (like Fast Pair Anti-Spoofing keys), what proportion of deployed devices can receive firmware updates vs. those permanently vulnerable?
- What is the relationship between VRP bounty amounts and the severity of IDOR findings—does accessing cryptographic secrets command higher payouts than metadata?

## Sources
- 35d12532a06b727f-threat: https://feed.bugs.xdavidhu.me/bugs/0004
