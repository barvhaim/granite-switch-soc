---
agent: hunter
version: 1
updated: '2026-12-15'
last_confirmed: '2026-12-15'
sources: 1
claims: 26
single_source_claims: 26
uncited_claims: 0
confidence: low
from_proposal: 20261212-053613.json
---

# vCenter authentication bypass vulnerability exposure hunting (CVE-2026-123890, CVE-2026-59309)

## When it applies
- Critical authentication bypass vulnerabilities in VMware vCenter Server that allow unauthenticated remote attackers to gain Administrator-level access [ef2aad4e7e8b2da3].
- Pre-disclosure exploitation by state-sponsored actors, requiring retrospective hunting from disclosure date backward [ef2aad4e7e8b2da3].
- Vendor states 'no workaround available' and 'emergency change required' for network-accessible authentication bypass [ef2aad4e7e8b2da3].
- Multiple related CVEs in same product (CVE-2026-123890 exploited September-November 2026, CVE-2026-59309 from earlier advisory) creating patching confusion [ef2aad4e7e8b2da3].

## Triage signals
- Successful vCenter Administrator authentication events from unexpected source IPs, especially external or previously unseen internal IPs during pre-disclosure exploitation window [ef2aad4e7e8b2da3].
- Administrator session creation events lacking corresponding password authentication log entries, indicating authentication bypass via alternate path [ef2aad4e7e8b2da3].
- VMware Directory Service access from unusual sources or via non-standard authentication flows [ef2aad4e7e8b2da3].
- vCenter systems running versions below fixed builds: 6.2.4-25556-8, 7.1.1-42962-7, 7.2-64570-4, 7.2.1-69057-6, 7.2.2-72806-1 [ef2aad4e7e8b2da3].

## Investigation path (ordered)
1. **Asset exposure identification**: Query asset inventory or vulnerability management systems for all vCenter installations; identify versions below patched builds per branch (6.2.4-25556-8, 7.1.1-42962-7, 7.2-64570-4, 7.2.1-69057-6, 7.2.2-72806-1). Prioritize systems with network accessibility (internet-exposed, DMZ, or accessible from compromised network segments) [ef2aad4e7e8b2da3].
2. **Pre-disclosure exploitation window hunting**: For each vulnerable vCenter instance, scope authentication log analysis to the pre-disclosure exploitation timeframe. For CVE-2026-123890, ARMORY CASTLE activity dated to September 2026 with public disclosure November 19, 2026—hunt backward from disclosure date through at least September, not forward [ef2aad4e7e8b2da3].
3. **Authentication anomaly detection**: Query vCenter audit logs for Administrator session creation events from unexpected source IPs during exploitation window. Baseline known legitimate admin access sources (jump boxes, admin workstations, VPN endpoints) first to reduce noise. Focus on external IPs, previously unseen internal IPs, or access patterns that deviate from established baselines [ef2aad4e7e8b2da3].
4. **Alternate authentication path analysis**: Search for Administrator session creation events lacking corresponding password authentication log entries in VMware Directory Service logs. CWE-288 alternate path/channel bypass allows authentication without password validation; look for sessions established via non-standard paths [ef2aad4e7e8b2da3].
5. **Correlation with CVE-2026-59309**: Check whether systems were patched for earlier CVE-2026-59309 authentication bypass but remain vulnerable to CVE-2026-123890. Organizations may have false sense of security after patching first vulnerability. If exploitation indicators exist, determine which CVE was exploited by comparing authentication flow and log patterns [ef2aad4e7e8b2da3].
6. **Post-exploitation activity scoping**: For confirmed compromise, hunt for Administrator actions during suspected exploitation window: privilege escalation, credential harvesting (vCenter SSO domain, ESXi root credentials), lateral movement to managed ESXi hosts, VM access, configuration changes, or persistence mechanisms. State actors with 2+ month pre-disclosure window (September to November) had extended time for post-exploitation [ef2aad4e7e8b2da3].
7. **Network-level indicator analysis**: If available, review network traffic to vCenter management interface during exploitation window for specific HTTP requests, URI patterns, or TLS fingerprints associated with exploitation attempts. Rapid7 mentions 'unauthenticated vulnerability check' capability; external scanning to identify exposed instances may reveal exploitation infrastructure [ef2aad4e7e8b2da3].

## Detection ideas
- **heuristic (reconstructed)**: Hunt for successful vCenter Administrator authentication events from unexpected source IPs during pre-disclosure exploitation window (September 2026 to November 19, 2026 for CVE-2026-123890). Baseline known legitimate admin access sources first (jump boxes, admin workstations, VPN endpoints). High false-positive risk without source IP baseline; will miss exploitation from compromised internal admin systems [ef2aad4e7e8b2da3].
- **heuristic (reconstructed)**: Query vCenter audit logs for Administrator session creation events lacking corresponding password authentication log entries. Targets CWE-288 alternate path/channel bypass where authentication succeeds without password validation. Cross-reference with VMware Directory Service access logs for alternate path usage. Requires detailed vCenter authentication logging enabled; may miss exploitation if logging was insufficient during window [ef2aad4e7e8b2da3].
- **kql (reconstructed)**: Exposure hunt for vCenter systems during pre-disclosure exploitation window. Requires vCenter syslog forwarding to SIEM. Update VulnerableVersions list and ExploitWindow dates per environment. Correlate hits with asset inventory to confirm vulnerable versions were present. Only detects authentication activity, not exploitation itself [ef2aad4e7e8b2da3].
```kql
// Hunt for vCenter exploitation exposure window
let VulnerableVersions = dynamic(['7.0', '8.0 U0', '8.0 U1', '8.0 U2', '8.0 U3', '9.0.0', '9.0.1', '9.1.0', '9.1.1']);
let ExploitWindow = datetime(2026-09-01)..datetime(2026-11-19);
CommonSecurityLog
| where TimeGenerated between (ExploitWindow)
| where DeviceProduct contains 'vCenter' or DestinationHostName contains 'vcenter'
| where Activity contains 'login' or Activity contains 'authentication'
| where DestinationUserName contains 'Administrator' or DestinationUserName contains 'admin'
| where Activity contains 'success'
| summarize FirstSeen=min(TimeGenerated), LastSeen=max(TimeGenerated), Count=count() by SourceIP, DestinationHostName, DestinationUserName
| where Count > 1
// Correlate with known legitimate admin sources
```
- **sql (reconstructed)**: Asset exposure hunt for vulnerability management systems. Identifies vCenter systems running vulnerable versions below patched builds. Adjust version string matching based on specific asset inventory schema. Prioritize these assets for immediate exploitation hunting. This is a scoping query, not evidence of compromise [ef2aad4e7e8b2da3].
```sql
-- Asset exposure hunt: identify vCenter systems still vulnerable
SELECT asset_id, hostname, ip_address, product_version, last_scan_date
FROM assets
WHERE product_name LIKE '%vCenter%'
  AND (
    (product_version LIKE '7.0%' AND product_version NOT LIKE '7.0%patched%')
    OR (product_version LIKE '8.0%' AND product_version NOT LIKE '%U3m%')
    OR (product_version LIKE '9.0%' AND product_version NOT LIKE '%9.0.2.0200%')
    OR (product_version LIKE '9.1%' AND product_version NOT LIKE '%9.1.1.0200%')
  )
ORDER BY last_scan_date DESC;
```

## Pitfalls
- For critical authentication bypass vulnerabilities in centralized management platforms (vCenter, SCCM, domain controllers), assume pre-disclosure exploitation and hunt backward from disclosure date, not forward. CVE-2026-123890 had a September-to-November 2026 exploitation window (2+ months); standard 90-day lookback may miss initial access [ef2aad4e7e8b2da3].
- When vendor states 'no workaround available' and 'emergency change required' for network-accessible authentication bypass, prioritize asset exposure hunting over detection development. Find the vulnerable assets first (inventory query for versions below patched builds), then hunt for exploitation on exactly those systems during the pre-disclosure timeframe to reduce noise and improve signal [ef2aad4e7e8b2da3].
- vCenter authentication bypass creates Administrator-level access without password use; hunt for Administrator session creation without corresponding password auth events, or Admin activity from unusual source IPs. Baseline legitimate admin sources (jump boxes, specific admin workstation IPs, VPN endpoints) before running hunt to separate signal from noise [ef2aad4e7e8b2da3].
- When post states vulnerability is 'distinct from' another CVE in same product (CVE-2026-123890 distinct from CVE-2026-59309), note both CVE numbers for correlation: organizations may have patched the first but not the second, creating false sense of security. Check if exploitation indicators differ between the two to determine which was exploited [ef2aad4e7e8b2da3].
- CWE-288 alternate path/channel authentication bypass indicates multiple code paths exist where only some enforce authentication. When building detection variants, enumerate all entry points to VMware Directory Service component, not just the discovered path. Future bypasses may target different unauthenticated entry points [ef2aad4e7e8b2da3].
- State-sponsored actors with 2+ month pre-disclosure window (ARMORY CASTLE September-November 2026) had extended time for post-exploitation. When investigating confirmed compromise, hunt for persistence mechanisms, credential theft (vCenter SSO domain, ESXi root credentials), lateral movement to managed ESXi hosts, VM access, and configuration changes—not just initial authentication [ef2aad4e7e8b2da3].
- Cumulative updates may not cover all authentication bypass vectors; when correlating multiple CVEs in same product, check whether customers who patched the first remain vulnerable to the second and hunt for exploitation on systems that only had partial fixes [ef2aad4e7e8b2da3].

## Sources
- ef2aad4e7e8b2da3-hunter: https://www.rapid7.com/blog/post/etr-cve-2026-123890-critical-authentication-bypass-vmware-vcenter
