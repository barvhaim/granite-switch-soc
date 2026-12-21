---
agent: vuln
version: 1
updated: '2026-12-15'
last_confirmed: '2026-12-15'
sources: 1
claims: 19
single_source_claims: 19
uncited_claims: 0
confidence: low
from_proposal: 20261129-125803.json
---

# Signed-token purpose confusion and wildcard tenant filters (key injection, cross-tenant secret leak)

## When it applies
- Multi-tenant services that issue their own signed tokens (JWT-style) and also expose endpoints that manage the trusted signing keys: container registries, artifact stores, identity brokers. [83f9d15e0e3302c8-vuln]
- Any data-access layer that builds SQL `LIKE` patterns, globs or regexes from tenant- or user-chosen names (namespaces, orgs, projects). [83f9d15e0e3302c8-vuln]

## Root cause patterns
1. **A valid signature is treated as authorization.** A key-management endpoint (Quay key server, `/keys`) accepted any token signed by a trusted key with the expected issuer and audience. It never checked that the token was issued for key rotation. The token endpoint (`/v2/auth`) hands out anonymous tokens and lets the caller choose the audience, so anyone could get a qualifying token and plant a signing key with no expiry. They could then forge read/write tokens for every repository. The flaw had been present since the first public commit (CVE-2026-123710). [83f9d15e0e3302c8-vuln]
2. **LIKE wildcard injection across tenants.** Robot-account listing built a `LIKE` pattern from the namespace name without escaping `_` and `%`. An attacker-created namespace with underscores in the right places matched victim namespaces and returned their robot accounts with decrypted tokens (CVE-2026-110697). [83f9d15e0e3302c8-vuln]

## Investigation path
1. **List every endpoint that changes trusted crypto material** (signing keys, certificates, JWKS, trust configuration). For each one, write down which token claims it checks: signature, expiry, issuer, audience, scope or purpose, and subject privileges. Missing scope or purpose plus subject checks is the bug. [83f9d15e0e3302c8-vuln]
2. **Find who controls the claims.** If the token issuer lets the requester choose the audience or scope, treat that as a privilege-escalation smell. Check whether anonymous access is on, which it often is by default; that decides whether you need an account at all. [83f9d15e0e3302c8-vuln]
3. **Test end to end:** get an anonymous or low-privilege token with an audience you choose, call the key-add endpoint, then forge a token with your key for a repository you have no access to. Confirm both pull and push. Note whether the planted key has no expiry and survives restarts. [83f9d15e0e3302c8-vuln]
4. **Check key deletion too.** If you can delete keys, that is a denial-of-service primitive against the whole registry. [83f9d15e0e3302c8-vuln]
5. **Audit tenant filters:** grep the data-access layer for `LIKE` combined with string concatenation or format strings. Also grep `ilike`, `startswith` filters, unanchored regexes and case-insensitive comparisons. Check that `_`, `%` and the escape character are escaped, or that the code uses equality. [83f9d15e0e3302c8-vuln]
6. **Test cross-tenant reach:** register a name whose wildcards match another tenant's name, call the listing API, and check whether secrets come back decrypted. [83f9d15e0e3302c8-vuln]

## Variant hypotheses
- Other registries and artifact stores (Harbor, GitLab registry, Nexus) and token services that serve their own JWKS. Check whether key or trust management accepts general-purpose tokens. [83f9d15e0e3302c8-vuln]
- Any "service key" or "rotate key" API in internal microservices that checks only the signature. [83f9d15e0e3302c8-vuln]
- Other tenant-scoped listings (teams, webhooks, robot/service accounts, API keys) that use the same pattern-building helper as the vulnerable query. [83f9d15e0e3302c8-vuln]

## Detection ideas
- Search audit logs for key-rotate and key-delete events with a null expiration date. In Quay these are `service_key_rotate` / `service_key_delete`. [83f9d15e0e3302c8-vuln]
- Block or restrict the key endpoint at the proxy as a stopgap. [83f9d15e0e3302c8-vuln]
- Alert when a new namespace's name, with wildcards expanded, matches existing namespaces, especially if robot-account listing follows. Baseline normal robot-token use and flag pulls or pushes outside that baseline. [83f9d15e0e3302c8-vuln]

## Pitfalls
- Planted keys outlive the patch. Delete them in the same change that deploys the fix, or the attacker can add them again. [83f9d15e0e3302c8-vuln]
- In registries, impact is supply chain. Overwritten images and stolen robot tokens feed CI/CD (e.g. OpenShift), so scope downstream consumers. [83f9d15e0e3302c8-vuln]
- One source (news write-up of the researcher's disclosure). The exact claims checked and the shape of the fix (parameterized query or escaping) are not stated. [83f9d15e0e3302c8-vuln]

## Sources
- 83f9d15e0e3302c8-vuln: https://thehackernews.com/2026/11/critical-red-hat-quay-flaw-lets.html (Red Hat Quay CVE-2026-123710 key injection, CVE-2026-110697 LIKE wildcard robot token leak)
