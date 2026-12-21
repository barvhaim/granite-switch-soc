---
agent: hunter
version: 1
updated: '2026-12-15'
last_confirmed: '2026-12-15'
sources: 1
claims: 29
single_source_claims: 28
uncited_claims: 1
confidence: low
from_proposal: 20261214-171740.json
---

# Identity verification service data breach investigation (dark web marketplace discovery, timestamp correlation)

## When it applies
- Dark web marketplaces advertising large volumes (100M+) of government-issued identity documents (drivers licenses, passports, medical cards, CAC) with high-resolution scans including infrared and ultraviolet images [6df08faed0b3ab6a].
- Third-party identity verification services (idscan.net, IDology, Jumio, Socure, Onfido) used by rental car companies, marijuana dispensaries, age-gated retail, hotels, or financial institutions [6df08faed0b3ab6a].
- Leaked records include precise timestamps allowing correlation with transaction logs to identify breach source among multiple service providers [6df08faed0b3ab6a].
- Continuous exfiltration over months or years at scale (400K+ records per day) rather than single dump [6df08faed0b3ab6a].

## Triage signals
- Security researcher or dark web monitoring service reports new identity document marketplace advertising specific record counts (e.g., 153M U.S./Canadian licenses) with preview capability [6df08faed0b3ab6a].
- Sample leaked records match known scanning technology signatures: front/back scans in normal, infrared, and ultraviolet indicating specialized ID verification hardware [6df08faed0b3ab6a].
- Record timestamps cluster within seconds for multiple victims at same physical location (e.g., rental car counter), indicating real-time scanning breach rather than database dump [6df08faed0b3ab6a].
- Leaked data includes specialized document types revealing service provider niche: marijuana dispensary cards, CDL (commercial drivers license), CAC (Common Access Card) [6df08faed0b3ab6a].
- FBI or law enforcement investigation opened targeting specific vendor or geographic region (e.g., New Orleans for idscan.net) [6df08faed0b3ab6a].
- Vendor acknowledgement of investigation but no substantive disclosure of breach scope or timeline [6df08faed0b3ab6a].

## Investigation path (ordered)
1. **Dark web marketplace discovery or monitoring alert** → Review and enumerate marketplace interface *(via Dark web marketplace interface access, security researcher reports)* → Document total record count claimed, geographic scope (U.S./Canadian split), document types offered (licenses, medical cards, travel docs), preview/search functionality, and pricing structure. In Nexus case: 153M+ claimed, ~172M records total (11.5M pages × 15), ~1.1M Canadian subset [6df08faed0b3ab6a].

2. **Sample leaked record retrieval** → Obtain sample records for timestamp and metadata analysis *(via Marketplace preview function, law enforcement coordination, victim self-search)* → Extract all metadata fields: timestamp (precise to second if available), scan type (normal/IR/UV), document annotations (dispensary card, CDL, CAC), image quality, and any embedded vendor identifiers. Record format indicates scanning technology capability (UV/IR = physical in-person scanning hardware) [6df08faed0b3ab6a].

3. **Victim interview and transaction correlation** → Cross-reference leaked record timestamps with personal calendar, travel records, and transaction logs *(via Victim interviews, personal calendar/email, credit card statements, rental car receipts, hotel confirmations, dispensary loyalty programs)* → For each victim, enumerate all events where ID was presented around the leaked timestamp (±24 hours). Rule out venues that don't scan IDs (TSA passport checks). Identify common venue across multiple victims. In researcher's case: timestamp matched Hertz rental (not TSA airport), confirmed by mother's record seconds apart at same counter [6df08faed0b3ab6a].

4. **Venue-to-vendor mapping** → Identify identity verification technology vendor used by suspected venue *(via Vendor press releases, public client lists, venue operator interviews, payment processor documentation)* → Search for vendor relationships via press releases ("exclusive agreement"), vendor trust pages listing clients, and direct venue contact. For Planet13 dispensary: 2022 press release confirmed idscan.net exclusive agreement. For Hertz: idscan.net lists them on client page with 20K+ locations, 21M verifications/month [6df08faed0b3ab6a].

5. **Vendor capability and exposure confirmation** → Validate vendor technology matches leaked data characteristics *(via Vendor documentation, product specifications, scanning hardware specs)* → Confirm vendor hardware supports UV/IR scanning (matches leaked data), processes volume matching breach scale, and serves identified venue types. Check vendor's other clients to scope potential additional victims [6df08faed0b3ab6a].

6. **Law enforcement coordination and vendor notification** → Report findings and coordinate investigation *(via FBI field office (jurisdiction based on vendor HQ location), vendor security contact, affected venue operators)* → Provide evidence package: sample leaked records, timestamp correlation analysis, vendor identification, victim count estimates. In idscan.net case: FBI New Orleans opened official investigation same day based on vendor HQ location [6df08faed0b3ab6a].

7. **Breach scope and timeline estimation** → Analyze leaked record timestamps to determine exfiltration period *(via Timestamp distribution analysis across leaked records, vendor transaction volume data)* → Calculate earliest and latest timestamps, records per day, total volume, and compare against vendor's stated verification volumes. Nexus showed continuous year-long harvest with ~400K new records per day [6df08faed0b3ab6a].

8. **Exposure hunting for affected individuals** → Identify all individuals who used affected vendor during breach window *(via Venue transaction logs, rental car systems, dispensary POS, loyalty program databases)** → Query rental car systems (Hertz, Enterprise, etc.), dispensary POS logs for customers whose IDs were scanned during identified breach period. Prioritize high-risk individuals: federal employees (CAC holders), cleared personnel, domestic violence survivors, witnesses in protection programs [6df08faed0b3ab6a].

## Detection ideas
- **query (reconstructed)**: Hunt for sustained bulk exfiltration from identity verification platforms over weeks/months. Adjust thresholds based on legitimate backup/analytics jobs. Would break if attacker uses multiple compromised accounts or rate-limits to stay under threshold [6df08faed0b3ab6a].
```query
SELECT user_id, COUNT(DISTINCT record_id) as exfil_count, MIN(timestamp) as first_seen, MAX(timestamp) as last_seen
FROM id_verification_logs
WHERE (action = 'export' OR action = 'bulk_download' OR action = 'api_query') AND record_count > 10000
GROUP BY user_id
HAVING exfil_count > 100000 AND DATEDIFF(day, first_seen, last_seen) > 30
```
- **heuristic (reconstructed)**: Requires pre-existing behavioral baseline. Focus on third-party identity verification vendors processing IDs for rental cars, dispensaries, age-gated retail. False positives from migration projects and new analytics integrations [6df08faed0b3ab6a].
```heuristic
Baseline normal export volumes and API call patterns for each service account in identity verification systems (idscan.net, IDology, Jumio, etc.). Alert on: (1) exports containing >1000 records by accounts that historically export <100; (2) API queries returning full image sets (normal + IR + UV) outside maintenance windows; (3) database queries with no WHERE clause limiting geography/timeframe
```
- **kql (reconstructed)**: Statistical anomaly detection for identity verification SaaS apps. Requires CloudAppEvents or equivalent SaaS audit logs. Tune HighVolumeThreshold based on false-positive rate; 5 standard deviations is aggressive. Would miss slow-and-low exfiltration under statistical noise [6df08faed0b3ab6a].
```kql
let BaselineWindow = 30d;
let AlertWindow = 1d;
let HighVolumeThreshold = 5;
let IDVerificationApps = dynamic(['idscan', 'veriscan', 'jumio', 'idology']);
let Baseline = CloudAppEvents
| where Timestamp between (ago(BaselineWindow) .. ago(AlertWindow))
| where Application in (IDVerificationApps)
| where ActionType in ('FileDownloaded', 'APIQuery', 'BulkExport')
| summarize BaselineCount = count() by AccountObjectId, bin(Timestamp, 1d)
| summarize AvgDaily = avg(BaselineCount), StdDev = stdev(BaselineCount) by AccountObjectId;
CloudAppEvents
| where Timestamp > ago(AlertWindow)
| where Application in (IDVerificationApps)
| where ActionType in ('FileDownloaded', 'APIQuery', 'BulkExport')
| summarize CurrentCount = count() by AccountObjectId
| join kind=inner Baseline on AccountObjectId
| where CurrentCount > (AvgDaily + (HighVolumeThreshold * StdDev))
| project AccountObjectId, CurrentCount, AvgDaily, Threshold = (AvgDaily + (HighVolumeThreshold * StdDev))
```

## Pitfalls
- **This is a data breach investigation, not an endpoint compromise**: the expert was investigating exposed database accessible via dark web, not responding to an alert in their own network. Investigation pivots are victim interviews, timestamp correlation, and vendor identification—not endpoint forensics, process trees, or network logs [prediction miss].
- **Timestamp correlation is the highest-value forensic technique**: when leaked records include precise timestamps, cross-reference with transaction logs (rental returns, dispensary visits, hotel check-ins) across victim base to identify common venue/timeframe. Multiple victims' records clustering within seconds (mother/son at same Hertz counter) fingerprints the breach source [6df08faed0b3ab6a].
- **UV/IR scan presence narrows breach source to physical scanning hardware**: infrared and ultraviolet image sets indicate specialized ID verification hardware at in-person verification points (rental counters, dispensary POS), not online KYC flows or airport security. Use this to scope log review to on-premises devices, not web applications [6df08faed0b3ab6a].
- **Third-party vendor pivot expands victim scope exponentially**: when one client is confirmed breached, enumerate the vendor's entire client base (idscan.net → Hertz, Target, FedEx, Caesars, Planet13) and hunt for similar exfiltration patterns. Single vendor breach affects dozens of downstream clients [6df08faed0b3ab6a].
- **Continuous exfiltration over months/years is fundamentally different from single database dump**: 400K records per day for a year indicates persistent access to live production systems, not ex-filtration of a backup. Hunt for long-running API sessions, service accounts with sustained query activity, or compromised maintenance/analytics credentials [6df08faed0b3ab6a].
- **Data retention policies are a blind spot**: affected companies may no longer be vendor clients, yet vendor retained scans indefinitely. When scoping exposure, check whether victim company is still a client or if breach includes historical data from terminated contracts [6df08faed0b3ab6a].
- **CAC (Common Access Card) and federal credential leakage requires specialized response**: military and cleared personnel IDs in criminal hands enable physical access attacks and targeted social engineering against federal facilities. Prioritize notification to security offices for DoD/cleared victims [6df08faed0b3ab6a].
- **Identity verification vendor telemetry is sparse in most SIEM**: these are often SaaS platforms with minimal logging. If organization uses these services, demand API audit logs showing who queries the database, with what parameters, and retrieve volumes—then ingest into SIEM before the next year-long exfiltration [6df08faed0b3ab6a].

## Sources
- 6df08faed0b3ab6a-hunter: https://krebsonsecurity.com/2026/09/fbi-probes-service-selling-153m-drivers-licenses/
