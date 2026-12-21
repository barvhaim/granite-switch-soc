---
agent: threat
version: 1
updated: '2026-12-15'
last_confirmed: '2026-12-15'
sources: 1
claims: 82
single_source_claims: 17
uncited_claims: 65
confidence: low
from_proposal: 20261128-190718.json
---

# Cloud vendor supply chain compromise: credential theft, trusted access abuse, and multi-victim exfiltration

## When it applies
- Reports of third-party cloud data platform or analytics provider compromise affecting multiple downstream customers.
- Investigations where threat actors used stolen vendor keys, service accounts, or partner credentials to access victim cloud infrastructure.
- Multi-victim breach disclosures traced to shared vendor, MSP, or cloud partner.
- Extortion or leak site claims referencing supply chain attack vectors via named cloud partners (Qubole, Databricks partners, Snowflake data sharing, AWS Glue integrations).

## Triage signals
- Anomalous authentication from third-party vendor service accounts to cloud big data platforms (GCP BigQuery, Databricks, Snowflake, AWS Redshift) especially after business hours or from unexpected geographic locations. [fc8b4bbe6b918dfe]
- High-volume data access or egress from vendor service accounts exceeding baseline patterns (e.g., >10GB in one hour, >100 distinct resources accessed, >3x normal access count). [fc8b4bbe6b918dfe]
- Multiple victims confirming third-party breach involving same vendor or cloud partner within narrow time window. [fc8b4bbe6b918dfe]
- Extortion group leak sites listing victims by number with countdown timers before revealing company names. [fc8b4bbe6b918dfe]
- Public victim confirmation of supply chain compromise before countdown expiration (unusual pattern that may weaken extortion leverage). [fc8b4bbe6b918dfe]

## Investigation path
1. **When a victim confirms third-party supply chain compromise, immediately identify the shared vendor or cloud partner.** Query:
   - Which third-party data platforms, analytics providers, or cloud partners have privileged access to your big data infrastructure?
   - Which service accounts belong to these partners?
   - What scope of access do these service accounts have (read-only, write, admin)?
   For the Expedia/n0n case, Qubole (a Google Cloud Platform partner providing big data platform services) was the compromised vendor. [fc8b4bbe6b918dfe]

2. **Pull cloud audit logs for all third-party vendor service accounts covering the suspected compromise window.** Focus on:
   - **GCP:** storage.googleapis.com (bucket reads), bigquery.googleapis.com (table exports/getData), iam.googleapis.com (key operations, CreateServiceAccountKey, UploadServiceAccountKey)
   - **AWS:** S3 GetObject, Athena/Redshift queries, IAM CreateAccessKey
   - **Azure:** Storage account access, Synapse Analytics queries, Key Vault access
   Baseline normal access patterns (volume, frequency, resources accessed, time of day, source IP) for each vendor key over 30 days, then flag deviations. [fc8b4bbe6b918dfe]

3. **Hunt for credential capture and pivot activity.** After gaining initial access via vendor credentials, attackers may:
   - Enumerate additional credentials (API keys, access tokens, secrets)
   - Query secret managers or key vaults
   - Create new service account keys for persistence
   - Access source code repositories using captured credentials
   For the Expedia/n0n case, attackers allegedly captured live credentials for source code access after gaining big data platform access. [fc8b4bbe6b918dfe]

4. **Correlate with other customers of the same vendor.** If Vendor X is compromised:
   - Which other organizations use Vendor X?
   - Did those organizations grant similar access scope?
   - Query threat intelligence feeds and leak sites for other victims mentioning Vendor X
   - Coordinate with the vendor's security team (if responsive) to understand full victim scope
   [fc8b4bbe6b918dfe]

5. **For GCP-specific compromises, hunt for service account key operations followed by data exfiltration.** Query for:
   - `MethodName == 'google.iam.admin.v1.CreateServiceAccountKey'` or `'UploadServiceAccountKey'`
   - Join with subsequent BigQuery `tables.getData`, Storage `objects.list`, or high-volume `storage.objects.get` within 7 days
   - Aggregate by ServiceAccountEmail and bin by hour to detect deviations
   [fc8b4bbe6b918dfe]

6. **Analyze the threat actor's operational pattern if known.** For the n0n group:
   - Operates a dark web leak site with numbered victim listings and countdown timers (unusual pressure tactic)
   - Only reveals company names if ransom is not paid
   - Claims 224 attacks since mid-September 2026 emergence
   - May be new group or rebrand of existing extortion operation
   Track leak site structure (numbered listings, countdown mechanics) as operational fingerprint. [fc8b4bbe6b918dfe]

7. **Assess claimed data volumes against forensic evidence.** Threat actors often overstate stolen data volumes for pressure. For Expedia/n0n:
   - Claimed 830M+ records (loyalty programs, traveler profiles, account credentials, credit card data)
   - Victim confirmed breach but did not validate claimed volumes
   Focus investigation on access method, dwell time, and data types accessed rather than claimed volumes until forensic analysis completes. [fc8b4bbe6b918dfe]

8. **Coordinate with vendor security team and incident response.** Request:
   - Vendor's incident timeline and root cause (how were credentials compromised?)
   - Full list of affected customers
   - Vendor's credential rotation and access revocation actions
   - Vendor's detection trigger and response timeline
   For Qubole compromise, initial compromise method (phishing, infrastructure vulnerability, insider, credential stuffing) is unknown as of November 2026. [fc8b4bbe6b918dfe]

9. **Hunt for other compromised vendors with similar access patterns.** Check:
   - Databricks partners with workspace access
   - Snowflake data sharing relationships
   - AWS Glue integrations and ETL pipeline providers
   - Third-party BI tools with cloud database access
   Query authentication logs for these service accounts between September-November 2026 (n0n group active window). [fc8b4bbe6b918dfe]

10. **Track the extortion timeline and leak site behavior.** For n0n-style countdowns:
    - Record listing date, countdown duration, and whether company name was revealed
    - Correlate public breach disclosures within 30-60 days of leak site listing
    - Assess whether early victim confirmation (before countdown) impacts group's operational approach
    Expedia confirmed publicly before countdown expiration, potentially undermining n0n's leverage model. [fc8b4bbe6b918dfe]

## Detection ideas
- **Anomalous vendor service account access:** Alert on authentication from third-party vendor service accounts to cloud big data platforms (GCP BigQuery, Databricks, Snowflake, AWS Redshift, Azure Synapse) outside normal business hours, from unexpected geographic locations, or from IP addresses not belonging to known vendor infrastructure. [fc8b4bbe6b918dfe]
- **High-volume data access deviation:** Baseline normal data access by vendor service accounts over 30 days (access count, bytes read, distinct resources), then alert when access count >3x average, bytes read >5x average, or distinct resources >100 in one hour. [fc8b4bbe6b918dfe]
- **Service account key creation + exfiltration:** Alert on GCP `CreateServiceAccountKey` or `UploadServiceAccountKey` followed by high-volume BigQuery `tables.getData`, Storage `objects.list`, or `storage.objects.get` within 7 days by same service account or from same source IP. [fc8b4bbe6b918dfe]
- **Secret manager enumeration by vendor accounts:** Detect vendor service accounts querying AWS Secrets Manager, GCP Secret Manager, or Azure Key Vault outside expected usage patterns, especially list operations or bulk secret retrieval. [fc8b4bbe6b918dfe]
- **Numbered leak site victim pattern:** Monitor dark web leak sites for numbered company listings with countdown timers; correlate with public breach disclosures within 30-60 days to map extortion group victim sets. [fc8b4bbe6b918dfe]

## Response checks
- Immediately revoke compromised vendor credentials and rotate all service account keys for the affected vendor.
- Audit and rotate all credentials accessible from the compromised big data platform: database passwords, API keys, cloud access keys, secrets in environment variables or config files.
- Review and reduce scope of third-party vendor service account permissions to least-privilege access.
- Implement enhanced monitoring for all third-party vendor service accounts: baseline access patterns, alert on deviations, require MFA and conditional access where possible.
- Coordinate with vendor security team for root cause analysis and confirmation that compromise vector is closed.
- For multi-victim supply chain incidents, coordinate with peer organizations using same vendor to share IOCs and detection logic.
- If victim of n0n or similar extortion group, do not publicly confirm before internal investigation and legal/PR strategy are complete; early confirmation may undermine negotiation leverage.
- Review cloud audit log retention policies; ensure logs cover sufficient historical window (90+ days recommended) to detect slow-moving supply chain compromises.

## Pitfalls
- **Treat claimed data volumes as unconfirmed pressure tactics until forensic evidence surfaces.** Extortion groups routinely overstate volumes. Focus investigation on access method, dwell time, and data types accessed, not claimed record counts. [fc8b4bbe6b918dfe]
- **Vendor security response varies widely.** Some vendors coordinate transparently with affected customers; others are non-responsive or slow. Assume you must conduct independent investigation and do not wait for vendor's incident report. [fc8b4bbe6b918dfe]
- **Service account baseline must account for batch processing, nightly ETL, month-end reporting.** Legitimate high-volume access periods can trigger false positives. Establish baseline over full business cycle (30 days minimum, 90 days preferred). [fc8b4bbe6b918dfe]
- **Early public victim confirmation (before countdown) is unusual operational behavior.** For n0n case, Expedia confirmed publicly before countdown expired, potentially weakening group's leverage model. Track whether this impacts group's future operational approach. [fc8b4bbe6b918dfe]
- **Cloud audit logs may not capture data exfiltration volume directly.** BigQuery/Redshift query logs show queries executed, but bytes returned may not be logged. Correlate with network flow logs (VPC Flow Logs, NSG Flow Logs) for egress volume to external destinations. [fc8b4bbe6b918dfe]
- **Third-party vendor compromise attribution is distinct from vendor's normal operations.** Do not conflate vendor's legitimate access with attacker's malicious use of stolen vendor credentials. The vendor is a victim, not necessarily complicit. [fc8b4bbe6b918dfe]
- **n0n group emergence timing (mid-September 2026) and 224 claimed attacks suggest either rapid scaling or inflated claims.** Treat attack count as unverified; focus on confirmed victim cases. [fc8b4bbe6b918dfe]

## Open questions
- How was the Qubole vendor key initially compromised (phishing, insider, infrastructure vulnerability, credential stuffing)?
- What specific data platform was Qubole providing to Expedia (BigQuery, Databricks, custom ETL, other)?
- How many other companies were affected by same Qubole credential compromise, and are they all travel/hospitality or cross-vertical?
- What is actual validated data volume stolen versus n0n's claims of nearly 1 billion records?
- How long did attackers have access before detection, and what was detection trigger?
- What is true identity and origin of n0n group—genuinely new or rebrand of existing operation?
- What is n0n's payment infrastructure and typical ransom demand amounts?
- Were the 224 claimed attacks since September all via supply chain compromise or multiple vectors?
- What hashing algorithm was used for password tokens and email addresses, and has n0n demonstrated ability to crack them?

## Sources
- fc8b4bbe6b918dfe-threat: https://securityaffairs.com/203062/cyber-crime/extortion-group-claims-theft-of-nearly-one-billion-expedia-traveler-records.html