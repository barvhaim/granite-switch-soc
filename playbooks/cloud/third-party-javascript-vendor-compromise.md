---
agent: cloud
version: 1
updated: '2026-11-04'
last_confirmed: '2026-11-04'
sources: 1
claims: 16
single_source_claims: 8
uncited_claims: 8
confidence: low
from_proposal: 20261103-160711.json
---

# Compromise of a third-party JavaScript vendor (session-riding drainers)

## When it applies
- A site loads scripts from a vendor (analytics, performance monitoring, chat). Users see unauthorized actions inside their legitimate sessions.
- Example: on 2026-10-29 the DebugBear performance-monitoring script on polymarket.com was replaced with a drainer that sold positions and moved funds using active sessions. Reimbursement was $3.9M. [7d461fad5857dccb-cloud]

## Triage signals
- High-value actions (sells, withdrawals, transfers) from valid sessions and normal IPs, clustered in a time window, with no failed logins. [7d461fad5857dccb-cloud]
- Vendor-side signs: the vendor's DNS or registrar changed, or its email stopped receiving mail. DebugBear's preliminary finding was a registrar-level compromise, not yet confirmed. [7d461fad5857dccb-cloud]
- CSP violation reports or SRI failures for third-party origins; script hash drift.

## Investigation path
1. List every script the affected pages load, with each origin and current hash. Compare against the known-good version. [7d461fad5857dccb-cloud]
2. Set the exposure window: when the script content changed (CDN, vendor and CSP report logs) and when it was removed.
3. Pivot to the vendor's infrastructure: registrar account, DNS record history, MX changes, certificate issuance (CT logs) for the vendor domain. A registrar takeover lets the attacker re-point the script host without breaching the vendor internally.
4. Correlate application logs for trading or withdrawal actions in that window, per session, and scope victims from transaction or on-chain data. [7d461fad5857dccb-cloud]
5. Contain: remove the script, pause sensitive actions, invalidate all active sessions (confirm the token-revocation scope), and redeploy with SRI or self-hosted, pinned copies plus continuous integrity checks. [7d461fad5857dccb-cloud]
6. Ask whether other customers of the vendor were affected. DebugBear says one site was targeted. [7d461fad5857dccb-cloud]

## Detection ideas
- Continuous hash monitoring of third-party scripts; a CSP report-uri; SRI on vendor tags where versions can be pinned.
- Alert on a sudden spike in withdrawals or sells across many accounts that share no common login anomaly.
- Monitor vendor domains for registrar, NS and MX changes.

## Pitfalls
- Separate what the vendor has confirmed from what is preliminary (registrar entry point, "no internal compromise"). [7d461fad5857dccb-cloud]
- SRI breaks vendor scripts that update dynamically. Self-host or pin versions for sensitive pages.

## Sources
- 7d461fad5857dccb-cloud: https://therecord.media/polymarket-returning-funds-to-customers-after-site-compromise
