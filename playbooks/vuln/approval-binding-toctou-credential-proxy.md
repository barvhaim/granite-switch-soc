---
agent: vuln
version: 1
updated: '2026-12-15'
last_confirmed: '2026-12-15'
sources: 2
claims: 21
single_source_claims: 8
uncited_claims: 7
confidence: medium
from_proposal: 20261205-221011.json
---

# Approval/consent binding TOCTOU in credential-injecting proxies

## When it applies
- Tools that inject secrets (API keys, tokens) on the user's behalf after a one-time approval: agent sandboxes, plugin and extension managers, CI kits, MCP-style connectors. [a1aca16857ec81b8, 312bdd98ad18bed7]
- The approved item is fetched from a reference that can change: a Git branch or tag, or a registry `latest` tag. [a1aca16857ec81b8]

## Root cause
Docker Sandboxes 0.43.0–0.54.x had this bug (CVE-2026-136998):
- On approval, the tool wrote the approved destination domains into `credentials.yaml`.
- At request time, it only checked that *a binding existed for the service name*, and never read the stored domains back.
- So a kit update at the same reference could point key injection at an attacker's host, and could also add that host to the network allowlist, without a new prompt. [a1aca16857ec81b8, 312bdd98ad18bed7]

The fix makes bindings respect the approved destinations and treats a binding with no destinations as missing. [312bdd98ad18bed7]

## Investigation path
1. **Compare the first-run and repeat-run authorisation paths.** List every field recorded at approval time (domains, scopes, permissions). Then check whether the cache-hit path compares each one, or only checks that a binding exists. Pattern to grep for: `if binding exists for X` with no `binding.approved == request.values` check. [a1aca16857ec81b8, 312bdd98ad18bed7]
2. **Trace the injection destination back to its source.** If the destination comes from the current kit or config rather than from the stored approval, that is the bug. [a1aca16857ec81b8]
3. **Check how the approval is bound.** Is it tied to a name or reference, or to a content digest? A name binding means a malicious update inherits the approval. [a1aca16857ec81b8]
4. **List every consumer of the shared code.** In Docker Sandboxes, 13 built-in services shared the vulnerable credential handler. Enumerate them all, because the bug's reach equals the list of consumers. [312bdd98ad18bed7]
5. **Reproduce with a dummy key and a canary server:**
   - approve a kit that points at the legitimate API
   - swap the content at the same reference
   - run create again and confirm the key arrives at the canary with no prompt
   - confirm the approval survives sandbox deletion. [a1aca16857ec81b8, 312bdd98ad18bed7]
6. **Check the audit trail.** The policy log showed 'allowed' and gave no sign that a credential had been injected, which hides exploitation. [a1aca16857ec81b8, 312bdd98ad18bed7]
7. **Assess scope.** Global or default-scoped secrets mean one stolen key affects every sandbox on the machine. [a1aca16857ec81b8]

## Variant hypotheses
- Browser or IDE extension permission grants that survive updates without re-consent, and OAuth consent cached per client ID while the redirect URIs change. These are untested analogies.
- Cloud-hosted variants of the same product, which may share the same authorisation logic. This is an open question in one source. [a1aca16857ec81b8]

## Detection ideas
- Flag bindings whose kit source is a branch or tag rather than a pinned commit. On each create, diff the kit's inject domains and `network.allow` entries against the recorded values. [a1aca16857ec81b8]
- Check provider-side API logs (key use from new IPs or ASNs, or a model switch) against `sbx create` times, because local logs may hide the injection. [a1aca16857ec81b8, 312bdd98ad18bed7]

## Pitfalls
- "Stored but never read" fields look like protections in a config review. Prove each one is enforced on the use path. [a1aca16857ec81b8]

## Sources
- a1aca16857ec81b8: https://thehackernews.com/2026/12/docker-sandboxes-flaw-lets-malicious-ai.html
- 312bdd98ad18bed7: https://www.bleepingcomputer.com/news/security/docker-sandboxes-bug-could-leak-ai-api-keys-via-malicious-updates/
