---
agent: threat
version: 2
updated: '2026-12-15'
last_confirmed: '2026-12-15'
sources: 1
claims: 67
single_source_claims: 25
uncited_claims: 42
confidence: low
from_proposal: 20261130-180508.json
---

# Cloud IAM role abuse via third-party provider compromise: credential theft and multi-tenant data exfiltration

## When it applies
- Multiple high-value organizations announce "third-party incidents" within the same timeframe involving shared cloud services.
- Ransomware groups claim breaches of cloud analytics, marketing, or data-processing providers with downstream customer impacts.
- Cloud control-plane logs show unusual AssumeRole activity from service provider accounts during suspected compromise windows.
- Security vendor reports (Sentra, Wiz, etc.) identify cloud data platform breaches before public disclosure.
- Financial services, payment processors, or other regulated industries report customer data exposure via vendor relationships.

## Triage signals
- Multiple unrelated companies announce third-party incidents with overlapping timelines (days/weeks). [c3a9fb72b6dce4b4]
- Ransomware leak sites publish data claiming petabyte-scale exfiltration from customer networks via compromised provider. [c3a9fb72b6dce4b4]
- Cloud analytics or data platform providers (Qubole, Databricks, Snowflake, etc.) appear in breach disclosures affecting regulated industries. [c3a9fb72b6dce4b4]
- Security vendor advisories detail technical compromise of cloud data platforms before victim public statements. [c3a9fb72b6dce4b4]
- IAM AssumeRole events from third-party service accounts with spike in S3/database API calls, high data transfer volumes, or access to new resources. [c3a9fb72b6dce4b4]
- Data transfer volumes exceeding 10GB per hour from assumed roles, or operation counts exceeding 1000 API calls per hour. [c3a9fb72b6dce4b4]

## Investigation path
1. **When multiple companies announce third-party incidents in the same timeframe, treat as likely shared infrastructure compromise.** Query for common service providers across affected organizations, prioritizing cloud analytics, marketing platforms, data warehouses, and BI tools. Qubole breach affected Chase, Visa, Mastercard simultaneously; this pattern indicates supply-chain pivot. [c3a9fb72b6dce4b4]

2. **Triangulate technical details from three sources: ransomware leak sites → security vendor reports → victim company statements.** Check leak site claims for volume metrics, timeframes, and technical details (n0n claimed 53.9 GB from Qubole + nearly 1 PB from customers). Cross-reference with security vendor research (Sentra and Wiz independently detailed Qubole attacks before n0n's public leak). Correlate with official company breach notifications (Chase, Visa, Mastercard all confirmed third-party incidents with Visa specifying Asia Pacific region provider). This triangulation validates attacker claims and provides timeline. [c3a9fb72b6dce4b4]

3. **Map IAM trust relationships between third-party provider and customer AWS environments.** Query CloudTrail for AssumeRole events where the role session comes from provider service accounts. Document which customer resources the provider role can access, what data it can retrieve, and whether external IDs or IP condition keys limit access. For Qubole: pre-configured IAM roles allowed lateral movement from compromised provider credentials to multiple customer AWS environments. [c3a9fb72b6dce4b4]

4. **Reconstruct the attack timeline from multiple data sources:**
   - Attacker's claimed compromise dates (n0n: Oct 14-26, 2026)
   - Security vendor disclosure dates (Sentra/Wiz: before Nov 16)
   - Victim company notification dates (Chase/Visa/Mastercard: Nov 2026)
   - Ransomware leak site publication (n0n: Nov 16, 2026)
   The gap between compromise and leak (2-3 weeks) suggests negotiation/extortion period. [c3a9fb72b6dce4b4]

5. **Analyze CloudTrail AssumeRole patterns during compromise window.** Filter by provider service account principal IDs or role ARNs. Look for:
   - AssumeRole events from unexpected source IPs or geographic locations
   - Access patterns outside normal service operation hours
   - AssumeRole followed by high-volume S3 GetObject, ListBucket, database queries
   - Access to customer resources not historically accessed by provider
   - Role session names that differ from baseline provider patterns
   Hunt specifically in the RequestParameters.roleSessionName field for vendor-embedded identifiers. [c3a9fb72b6dce4b4]

6. **Chain decisive log sequence for data exfiltration confirmation:** AssumeRole event timestamp → S3/database API calls → DataTransfer/egress events. Measure dwell time (Oct 14-26 = 12 days sustained access) and exfiltration volume. Query VPC Flow Logs, CloudWatch Logs, S3 access logs for data transfer metrics during the AssumeRole sessions. [c3a9fb72b6dce4b4]

7. **Hunt for credential theft artifacts that enabled initial provider compromise.** Check threat intelligence for:
   - Phishing campaigns targeting provider employees
   - Infostealer malware samples with provider domains in exfiltration logs
   - Exposed API keys, service account credentials in public repositories
   - Credential stuffing against provider authentication endpoints
   For Qubole: initial compromise method unknown; this is the missing link. [c3a9fb72b6dce4b4]

8. **Scope impact across all customers using the compromised provider service.** The same IAM trust relationships exist for all customers; if one was accessed, assume full customer base was at risk. Query:
   - Which customers used the same provider service
   - Which IAM roles had trust relationships with provider
   - Which customer data was accessible from those roles
   - Whether any other customers show similar AssumeRole anomalies during timeframe
   [c3a9fb72b6dce4b4]

9. **For ransomware double-extortion cases, track negotiation timeline.** Measure time between compromise window end, attacker first contact with victims, and public leak. n0n pattern: compromise ends Oct 26, leak published Nov 16 = ~3 week negotiation window before public exposure. This timing can indicate when downstream customers were privately notified. [c3a9fb72b6dce4b4]

10. **Correlate with other compromises by the same ransomware group.** Check leak site history, track TTPs across operations, identify patterns in targeting (supply-chain vs. direct), demanded ransoms, and leak timing. Build a profile of the group's operational patterns to predict future targeting. [c3a9fb72b6dce4b4]

## Detection ideas
- **AssumeRole anomaly detection:** Alert when third-party vendor service accounts assume roles with access counts >50/hour, unique resources accessed >10/hour, or access outside historical baseline time windows. Baseline vendor API patterns by time-of-day and volume; alert on 2-3 standard deviations above normal or off-hours access. [c3a9fb72b6dce4b4]

- **Data exfiltration volume thresholds:** Flag S3 GetObject, ListBucket, database query operations from assumed roles where total bytes transferred exceeds 10GB/hour or operation counts exceed 1000/hour. Correlate with VPC Flow Logs for egress spikes. [c3a9fb72b6dce4b4]

- **AssumeRole from unusual sources:** Alert when AssumeRole events originate from IP addresses not in vendor's known ranges, geographic locations inconsistent with vendor operations, or source IPs with no prior AssumeRole history. [c3a9fb72b6dce4b4]

- **Role session name anomalies:** Monitor RequestParameters.roleSessionName field in AssumeRole events for deviations from vendor's normal session naming patterns. Many vendors embed identifiers or request IDs; changes suggest compromised credentials used outside normal tooling. [c3a9fb72b6dce4b4]

- **Customer resource access breadth:** Flag when provider role accesses customer resources not previously accessed, or when access breadth suddenly increases (number of unique buckets, databases, resources in a session). [c3a9fb72b6dce4b4]

- **Multiple customer access from same source:** When one provider role accesses multiple distinct customer environments from the same source IP/session within hours, treat as supply-chain compromise indicator. [c3a9fb72b6dce4b4]

## Response checks
- Immediately revoke IAM roles with trust relationships to compromised provider; create new roles with updated external IDs and IP condition keys.
- Rotate all credentials accessible from resources the provider role could reach: database passwords, API keys, service account keys, encryption keys.
- Review and enforce IAM trust policy best practices: require external IDs (unique per customer), enforce source IP conditions, require MFA for sensitive operations, use time-limited session tokens.
- Coordinate with provider for forensic details: what credentials were compromised, what customer accounts were accessed, what data was retrieved, what timestamps correlate with anomalies.
- Audit all third-party service provider IAM roles across the organization; identify overly permissive access and implement least-privilege policies.
- Implement CloudTrail log analysis automation for AssumeRole monitoring; baseline normal vendor behavior and alert on deviations.
- For ransomware cases: engage law enforcement, threat intelligence teams, and incident response firms; coordinate with other affected customers via ISACs or industry groups.
- Review cyber insurance policies for supply-chain breach coverage; notify insurers promptly.

## Pitfalls
- **Exfiltration volume claims by attackers are often exaggerated.** n0n claimed "nearly one petabyte" from customer networks but this is unverified. Use CloudTrail/VPC Flow Logs to measure actual data transfer; treat attacker claims as upper bounds. [c3a9fb72b6dce4b4]

- **Absence of IAM trust controls (external IDs, IP conditions) explains why lateral movement succeeded.** When investigating, document which controls were missing; this is root cause, not just attacker sophistication. [c3a9fb72b6dce4b4]

- **Provider compromise method is often unknown at time of disclosure.** Focus investigation on what can be determined (access patterns, data accessed, customer impact) rather than waiting for provider forensics to complete. [c3a9fb72b6dce4b4]

- **Multiple companies announcing incidents does not prove shared provider until confirmed.** Correlate timing, geographies, industries, and explicitly named providers before concluding supply-chain compromise. [c3a9fb72b6dce4b4]

- **Detection requires cloud control-plane logs, not endpoint telemetry.** Traditional malware detection is irrelevant when attackers use valid cloud credentials. Invest in CloudTrail analysis, not more EDR. [c3a9fb72b6dce4b4]

- **AssumeRole events alone do not indicate compromise.** Baseline normal vendor activity first; deviations from baseline (volume, timing, resources accessed) are the signals. [c3a9fb72b6dce4b4]

- **Provider security assessments and vendor risk management processes likely missed this risk.** Use incidents as case studies to improve third-party IAM access reviews and continuous monitoring requirements in vendor contracts. [c3a9fb72b6dce4b4]

## Open questions
- What was the initial compromise vector for Qubole credentials—phishing, infostealer, exposed API keys, insider threat?
- How did n0n ransomware identify Qubole as a high-value supply-chain target with access to major financial institutions?
- What security controls did Qubole and its customers have for monitoring IAM role usage, and why didn't they detect 12 days of sustained access?
- How many total Qubole customers were affected beyond Chase, Visa, Mastercard?
- What was the specific extortion demand amount from n0n ransomware?
- Did attackers establish persistence mechanisms in customer AWS environments beyond the initial IAM role access?
- Were there other third-party data analytics providers compromised using similar techniques in the same timeframe?
- What proportion of Qubole's customer base used IAM roles with insufficient access controls (no external IDs, no IP conditions)?

## Sources
- c3a9fb72b6dce4b4-threat: https://www.bleepingcomputer.com/news/security/vendor-data-breach-exposes-chase-visa-mastercard-customer-info/
