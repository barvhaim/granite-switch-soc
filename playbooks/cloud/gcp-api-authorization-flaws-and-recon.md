---
agent: cloud
version: 1
updated: '2026-12-15'
last_confirmed: '2026-12-15'
sources: 3
claims: 27
single_source_claims: 24
uncited_claims: 1
confidence: medium
from_proposal: 20261205-221729.json
---

# GCP / Google API authorization flaws and API reconnaissance

## When it applies
- You suspect cross-tenant data exposure from a managed GCP API, or you are assessing (VRP-style) whether a Google Cloud API enforces tenant or project ownership. [fb7d7e8e9ab49f11-cloud, 5c179dd4f6ada2de-cloud]
- An investigation turns up API keys, project numbers, or `ya29.*` / Android `aas_et/` tokens being used against Google APIs from unexpected sources. [443181d2dca55ecd-cloud]
- OAuth phishing investigations where the attacker may have enumerated a target's OAuth consent screens (brands) first. [5c179dd4f6ada2de-cloud]

## Recurring flaw patterns
- **Generic long-running operations (LRO) endpoints with no tenant scoping**: Speech-to-Text `v1/operations` list with *no parameters* returned operation IDs from other customers. `operations/get` on those IDs returned full transcripts, confidence scores and timestamps, including business-financial content. The fix was later reverted and found again. [fb7d7e8e9ab49f11-cloud]
- **Documented permission check that isn't enforced**: `clientauthconfig.googleapis.com /v1/brands/lookupkey/brand/[project_number]` returned the full OAuth brand using only the public Cloud Console API key, including Workspace-internal brands (`isOrgInternal: true`) that are hidden behind a 403 during OAuth flows. The discovery document said read permission was required. Google closed it as intended behaviour. [5c179dd4f6ada2de-cloud]
- **Project-number oracle**: calling a *disabled* API with any API key returns an error that leaks the key's project number. That feeds IDORs keyed on project number. [5c179dd4f6ada2de-cloud, 443181d2dca55ecd-cloud]

## Investigation / testing path
1. Identify the stable identifiers the API keys on (project number, operation ID, brand ID). If you only have an API key, get the project number by calling a disabled API. [5c179dd4f6ada2de-cloud]
2. Call list/enumerate endpoints with no parameters, minimal parameters and empty filters. Treat a foreign-ID leak from list plus a `get` without an ownership check as one linked chain (BOLA). [fb7d7e8e9ab49f11-cloud]
3. Check LRO endpoints separately on every async service (Speech, Translation, Video Intelligence and similar). They often have weaker authorization than the primary resources. [fb7d7e8e9ab49f11-cloud]
4. Work out whether IDs are sequential or random. Sequential IDs mean the whole set can be enumerated; random IDs limit exposure to what list leaks. Then work out whether metadata alone leaks or full content does. [fb7d7e8e9ab49f11-cloud]
5. Compare actual behaviour with the permission requirements in the API Discovery Document. A mismatch is a repeatable way to find bugs. [5c179dd4f6ada2de-cloud]
6. Map the hidden surface: `/$discovery/rest` on private `*-pa.googleapis.com` and staging `*.sandbox.googleapis.com` (staging docs may hold developer comments, and some accept API keys only with the right Referer). Add `?labels=` visibility labels (for example PANTHEON) to discovery requests. [443181d2dca55ecd-cloud]
7. When discovery is blocked, read the scopes and gRPC service name out of `WWW-Authenticate` on 403 insufficient_scope responses. Get the full field schema by sending `Content-Type: application/json+protobuf` with an integer array `[1..30]` and reading the ESP type-mismatch errors. [443181d2dca55ecd-cloud]
8. Identity tricks to account for: the `oauth_token` cookie from `accounts.google.com/EmbeddedSetup` can be exchanged at `android.googleapis.com/auth` for an Android refresh token without a real device, then for bearer tokens in any Android app's project context. `X-Goog-Spatula` (a base64 protobuf holding the package name and SHA1 signature hash) can be forged because the DroidGuard value wasn't validated. [443181d2dca55ecd-cloud]
9. Retest "fixed" issues. One authorization fix was reverted by a later deployment. [fb7d7e8e9ab49f11-cloud]

## Detection ideas (all reconstructed)
- Cloud Audit Logs: a caller's project ID that differs from the project that owns the accessed resource (LRO get or list). Normal is a match. [fb7d7e8e9ab49f11-cloud]
- Sequential or brute-forced `operations/get` IDs with a non-zero success rate on IDs the caller doesn't own. [fb7d7e8e9ab49f11-cloud]
- Many project-number lookups (more than 5 unique projects or more than 10 requests per hour) on `brands/lookupkey` from one source, or numeric IDs in googleapis URIs from sources outside the Console. [5c179dd4f6ada2de-cloud]
- Repeated 403 insufficient_scope across more than 3–5 APIs in 10 minutes from one principal. [443181d2dca55ecd-cloud]
- Android token minting (`service=ac2dm&add_account=1`, or `service=oauth2:` with firstparty/internal scopes) from browser user agents or datacenter IPs. [443181d2dca55ecd-cloud]
- Staging or discovery access with a labels parameter from outside Google; json+protobuf integer-array requests followed by 400 fieldViolations. [443181d2dca55ecd-cloud]
- API keys seen in audit logs that belong to a first-party web app's project but come without matching web traffic to that Referer domain suggest replay. API keys and bearer tokens taken from browser DevTools or stolen sessions connect to the browser specialist's cases. [443181d2dca55ecd-cloud]

## Pitfalls
- Legitimate gcloud ADC bearer tokens are enough to exploit missing authorization checks. No special tooling shows up in logs. [fb7d7e8e9ab49f11-cloud]
- Token format can't tell forged Android tokens from real ones. Correlate with device registration and mobile user agents. [443181d2dca55ecd-cloud]
- Google may treat metadata such as OAuth brands as public even when the docs say otherwise. Don't count on vendor fixes. [5c179dd4f6ada2de-cloud]
- Whether Cloud Audit Logs record enough detail to show cross-tenant LRO access is unconfirmed. Data Access logs may be off. [fb7d7e8e9ab49f11-cloud]
- Each pattern rests on one researcher write-up. Treat them as leads.

## Sources
- fb7d7e8e9ab49f11-cloud: https://www.dcine.com/2020/01/12/information-disclosure-vulnerability-in-the-google-cloud-speech-to-text-api/
- 5c179dd4f6ada2de-cloud: https://feed.bugs.xdavidhu.me/bugs/0009
- 443181d2dca55ecd-cloud: https://brutecat.com/articles/decoding-google
