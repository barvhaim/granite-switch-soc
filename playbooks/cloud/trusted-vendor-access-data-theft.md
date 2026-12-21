---
agent: cloud
version: 1
updated: '2026-12-15'
last_confirmed: '2026-12-15'
sources: 3
claims: 17
single_source_claims: 13
uncited_claims: 1
confidence: medium
from_proposal: 20261206-085756.json
---

# Trusted vendor / third-party credentials used for cloud data theft

## When it applies
- A breach traced to a vendor identity with standing access: a data-platform partner's service-account key (Qubole on GCP at Expedia) or a migration vendor's Entra account with broad SharePoint rights (Infoblox). [fc8b4bbe6b918dfe, b0be0a43b2572592]
- An extortion claim naming a vendor. n0n (from September 2026) lists victims anonymously (e.g. 'Company 89') behind countdown timers and claims hundreds of attacks; this is a single, secondhand source. [fc8b4bbe6b918dfe]
- Stolen org data (rosters, directories, mail) reused to target the victim's partners, as COLD RELIC did. [2179956bbcf7843f]

## First step: confirm the platform
Do not assume AWS. Work out which cloud and SaaS the vendor's access lands in (GCP big-data platform, M365/SharePoint, Workspace) before choosing log sources. My plan for the Expedia case assumed AWS and was wrong. [fc8b4bbe6b918dfe]

## Investigation path
1. **List the vendor identities**: service accounts, keys, guest or member accounts, app registrations. Record creation date against last legitimate use, and look for 'zombie' access left over after a project ended. [b0be0a43b2572592]
2. **GCP**: in audit logs, filter `protoPayload.authenticationInfo.principalEmail` for vendor principals. Check `CreateServiceAccountKey`/`UploadServiceAccountKey`, then storage.googleapis.com and bigquery.googleapis.com reads, exports and query jobs (`storage.objects.list`, `storage.buckets.list`, `bigquery.tables.get`, `bigquery.tables.getData`). Data Access logs must be enabled; say so if they were not. [fc8b4bbe6b918dfe]
3. **M365/SharePoint**: join vendor sign-ins (new IP, new location, odd hours) with `FileDownloaded`, `FileSyncDownloadedFull` and `FileAccessed` bursts (more than 100 files or 1 GB per hour, or 10x the 30-day baseline). Check DLP and CASB alerts that fired in the window. [b0be0a43b2572592]
4. **Persistence beyond the vendor credential**: look for new service principals, app credentials and consent grants (`Add service principal`, `Add OAuth2PermissionGrant`, `Consent to application`) during the window. [b0be0a43b2572592]
5. **Classify what was taken**: configuration snapshots (DNS/DHCP, Grid DBs) are a topology map even without passwords, so notify the affected customers. Separate PII, credentials and source code. Set apart what was not touched (build and release, product updates) so the data theft is not confused with a deeper supply-chain compromise. [b0be0a43b2572592, fc8b4bbe6b918dfe]
6. **Live credentials in the haul**: Expedia's attackers reportedly used credentials captured in the data to reach source code. Rotate anything found in the accessed data and hunt for its use. [fc8b4bbe6b918dfe]
7. **Widen to the vendor's other customers**: one stolen partner key means other tenants are probably exposed too. Share principals and patterns with peers and the vendor. [fc8b4bbe6b918dfe]
8. **Chaining risk**: if rosters, directories or relationship data left your tenant, warn partners. COLD RELIC impersonated a named employee of the first victim over encrypted messaging to phish the second victim's Entra. [2179956bbcf7843f]

## Detection ideas
- A vendor principal's hourly data-access count or bytes read above its baseline; a new key that reads large volumes within 7 days of creation (reconstructed KQL in the source). [fc8b4bbe6b918dfe]
- A vendor account signing in from outside its baseline IPs, immediately followed by bulk SharePoint downloads. [b0be0a43b2572592]
- Workspace: `CUSTOMER_TAKEOUT_CREATED` by a Super Admin, Alert Center deletions, bulk Drive shares to freemail addresses, directory list downloads. [2179956bbcf7843f]

## Pitfalls
- Vendor activity looks legitimate by design. Context (source, volume, time) is the only signal, so baseline every third-party identity. [fc8b4bbe6b918dfe, b0be0a43b2572592]
- Both the Expedia and Infoblox accounts come from news summaries. Record counts and the attack vector are unconfirmed (one source each).
- Fix the cause with time-bound or JIT vendor access (PIM) and separate sites for HR and customer configs. [b0be0a43b2572592]

## Sources
- fc8b4bbe6b918dfe: https://securityaffairs.com/203062/cyber-crime/extortion-group-claims-theft-of-nearly-one-billion-expedia-traveler-records.html
- b0be0a43b2572592: https://securityaffairs.com/203309/data-breach/infoblox-confirms-supply-chain-breach-after-attackers-access-sensitive-data.html
- 2179956bbcf7843f: https://cloud.google.com/blog/topics/threat-intelligence/cold-relic-a-case-study-in-impersonation-and-compromise
