---
agent: hunter
version: 2
updated: '2026-12-15'
last_confirmed: '2026-12-15'
sources: 2
claims: 42
single_source_claims: 32
uncited_claims: 0
confidence: medium
from_proposal: 20261209-115932.json
---

# OT/ICS refrigeration system attacks via exposed interfaces with weak credentials (European supermarket campaigns)

## When it applies
- Coordinated attacks on commercial refrigeration systems (supermarkets, food processing) across multiple countries using internet-exposed administration interfaces [d1a73fe7e36496a6].
- Attackers change temperature setpoints and defrost schedules to spoil food or cause equipment damage (e.g., ammonia leaks) [d1a73fe7e36496a6].
- ANSSI or similar authorities assess that attackers used weak passwords on exposed admin interfaces RATHER THAN exploiting known CVEs [d1a73fe7e36496a6].
- Affected equipment: Danfoss AK-SM/AK-SC controllers, Copeland systems, Dixell XWEB platforms [d1a73fe7e36496a6][6600de72e664f6f5].

## Triage signals
- Reported refrigeration failures at supermarkets in multiple countries within short timeframe (e.g., Belgium, Luxembourg, Netherlands, Sweden, Ireland, Estonia on Nov 2-3, 2026) [d1a73fe7e36496a6].
- Temperature or defrost setpoint changes outside normal operational ranges or maintenance windows [d1a73fe7e36496a6][6600de72e664f6f5].
- Authentication to refrigeration management interfaces from external IP addresses, especially after multiple failed login attempts or using default/common credentials [d1a73fe7e36496a6].
- Administrative actions (setpoint changes, defrost schedule modifications) shortly after authentication from new source IP [d1a73fe7e36496a6].
- Incidents involving external refrigeration maintenance providers, suggesting third-party remote access as possible entry vector [d1a73fe7e36496a6].
- Equipment damage or safety events (ammonia leaks, food spoilage at scale) with no mechanical failure explanation [d1a73fe7e36496a6][6600de72e664f6f5].
- Internet-wide scans showing declining exposed controller counts (6,695 on October 9 to 3,124 on November 5) indicating both remediation and ongoing residual exposure [6600de72e664f6f5].

## Investigation path
1. **Reported refrigeration failures at supermarkets across multiple countries** → Correlate with prior incidents *(via Public reporting, chronological analysis)* → Map pattern of similar attacks: 2022 Russian/Israeli stores via Danfoss, 2024 LA meat processor (DOJ attributed to CARR), August 2026 US military commissaries, October 2026 French supermarkets (~700 stores), November 2026 seven-country European campaign [d1a73fe7e36496a6][6600de72e664f6f5].
2. **French supermarket incidents from October 11-13, 2026** → **Review ANSSI director testimony to French Senate** *(via October 21, 2026 French Senate hearing testimony)* → **Key finding: ANSSI assessed attackers used exposed administration interfaces with weak passwords RATHER THAN previously publicized CVEs** (Claroty-documented auth bypass and command injection in Danfoss controllers). This prioritizes credential-based detection over CVE-focused hunts [d1a73fe7e36496a6].
3. **CERT-FR alert identifying affected equipment** → Catalogue vulnerable systems *(via CERT-FR October 12-13 advisories)* → Enumerate Danfoss AK-SM and AK-SC controllers, Copeland systems, and Dixell XWEB platforms deployed across organization; identify internet-exposed instances lacking VPN or IP allowlist protection [d1a73fe7e36496a6][6600de72e664f6f5].
4. **Cross-border incident correlation and European coordination** → **National cybersecurity authorities and internet-wide scanning** *(via ENISA, Greek National Cybersecurity Authority, Censys scanning)* → November 2026 campaign affected Belgium, Netherlands, Sweden, Ireland, Estonia, Luxembourg in addition to France. Greek NCSA identified 300+ exposed controllers in Greece alone. Censys scanning showed internet-accessible controllers declined from 6,695 to 3,124 (53% reduction) but significant exposure persists [6600de72e664f6f5].
5. **Attribution hypotheses** → **Analyze actor precedent and claims** *(via DOJ indictments from December 9, 2025, multinational advisory, Telegram archives)* → Russian-aligned groups CARR, NoName057(16), and Z-Pentest have documented OT disruption history; **Z-Pentest specifically claimed refrigeration intrusion at Spanish supermarket**; DOJ previously attributed 2024 LA incident to CARR; however, no definitive evidence links these groups to European incidents—treat as credible suspects, not confirmed attribution [d1a73fe7e36496a6].
6. **Portugal and Germany incident details** → Examine third-party access patterns *(via Operator statements)* → Multiple incidents appeared to involve external refrigeration maintenance providers, suggesting third-party remote access as possible common entry vector; determine whether single compromised provider accounts for multiple sites or if separate compromise events occurred [d1a73fe7e36496a6].
7. **Independent monitoring system case study** → **EFS blood bank incident analysis** *(via French Blood Establishment operational reports)** → Attackers modified temperature and defrost settings through external service provider access, but independent out-of-band monitoring systems detected manipulation before blood products were damaged. This demonstrates value of redundant verification systems separate from controller telemetry [6600de72e664f6f5].
8. **All affected sites** → Review authentication logs for refrigeration management interfaces *(via Controller logs, VPN logs, remote access system logs)* → Identify external authentication attempts, especially those from unexpected geolocations, after multiple failed login attempts, or using default/common credentials; correlate successful authentications with subsequent administrative actions [d1a73fe7e36496a6].
9. **Sites with setpoint changes** → Analyze setpoint deviation timeline *(via Controller configuration logs, SCADA historian data)* → Quantify temperature setpoint changes from baseline (>5°C deviations), defrost cycles initiated outside scheduled maintenance, and timing (overnight, outside business hours); cluster by target type (food spoilage vs equipment damage) [d1a73fe7e36496a6][6600de72e664f6f5].
10. **Attribution and infrastructure analysis** → Correlate source IPs, timing, and configuration change sequences across incidents *(via Access logs, threat intelligence)* → Determine whether common source infrastructure, authentication timing patterns, or configuration change sequences link incidents across countries; distinguish between coordinated campaign and opportunistic copycats [d1a73fe7e36496a6].

## Detection ideas
- **heuristic (reconstructed)**: Alert on authentication to OT/ICS management interfaces from external IP addresses, especially: (1) Danfoss AK-SM/AK-SC controllers, Copeland, Dixell XWEB systems on public IPs; (2) Multiple failed authentication attempts followed by success; (3) Logins using default or common credentials; (4) Administrative actions (setpoint changes, defrost schedule modifications) shortly after authentication from new source IP. Baseline legitimate maintenance provider IPs first. FP risk from legitimate remote technicians; requires knowing authorized maintenance windows and source addresses. Evaded by compromised maintenance provider credentials from expected IPs [d1a73fe7e36496a6][6600de72e664f6f5].
- **heuristic (reconstructed)**: Alert on refrigeration setpoint changes outside normal operational ranges or defrost schedule modifications outside maintenance windows, especially: (1) Temperature setpoint changes >5°C from baseline; (2) Defrost cycles initiated outside scheduled maintenance; (3) Multiple equipment units affected simultaneously; (4) Changes occurring overnight or outside business hours. Requires establishing per-site baselines for normal setpoint ranges and defrost schedules. Low FP rate if ranges are properly configured. Could be evaded by slower, incremental changes within alert thresholds [d1a73fe7e36496a6][6600de72e664f6f5].
- **heuristic (reconstructed)**: **Implement independent monitoring with out-of-band temperature sensors that alert when measured conditions diverge from controller-reported values by defined thresholds**. Cross-validate controller status displays against independent physical measurements at regular intervals. This catches Manipulation of View attacks (T0832) where attackers modify both setpoints and displayed values. Requires additional hardware investment. Would break if attackers compromise both primary and independent monitoring systems [6600de72e664f6f5].
- **kql (reconstructed)**: Hunt for exposed OT systems authenticating from unexpected geolocations. Requires populating known maintenance provider IPs and expected countries. High FP potential without proper baseline. Would miss attacks from compromised maintenance provider infrastructure [d1a73fe7e36496a6].
```kql
// Hunt for exposed OT systems authenticating from unexpected geolocations
let MaintenanceIPs = dynamic(['<known_provider_ips>']);
let BaselineCountries = dynamic(['<expected_countries>']);
CommonSecurityLog
| where DeviceVendor in ('Danfoss', 'Copeland', 'Dixell') or DeviceProduct contains 'refrigeration'
| where Activity contains 'login' or Activity contains 'authentication'
| where SourceIP !in (MaintenanceIPs)
| extend GeoInfo = geo_info_from_ip_address(SourceIP)
| where GeoInfo.country !in (BaselineCountries)
| project TimeGenerated, SourceIP, DestinationIP, DeviceProduct, Activity, GeoInfo
| summarize AuthCount=count(), FirstSeen=min(TimeGenerated), LastSeen=max(TimeGenerated) by SourceIP, GeoInfo
```
- **kql (reconstructed)**: Hunt for unexpected network connections to industrial controllers from non-whitelisted sources. Requires visibility into OT network traffic and asset classification. Must baseline legitimate remote maintenance patterns first. Would break if attackers use compromised trusted maintenance systems or VPNs [6600de72e664f6f5].
```kql
DeviceNetworkEvents
| where RemoteIP !in (trusted_maintenance_ips)
| where DeviceType has_any ('refrigeration', 'HVAC', 'ICS', 'SCADA', 'PLC')
| where ActionType in ('ConnectionSuccess', 'InboundConnectionAccepted')
| where RemotePort in (502, 47808, 102, 20000, 44818) // Modbus, BACnet, S7, DNP3, EtherNet/IP
| summarize ConnectionCount=count(), UniqueRemoteIPs=dcount(RemoteIP) by DeviceName, bin(TimeGenerated, 1h)
| where ConnectionCount > baseline_threshold or UniqueRemoteIPs > 3
```

## Takeaways
- **OT/ICS internet exposure is the primary vulnerability**: Query for refrigeration controllers (Danfass AK-SM/AK-SC, Copeland, Dixell XWEB) and similar SCADA/supervisory systems on public IPs. Most valuable detection is at the exposure point itself before exploitation. Coordinate with asset owners to baseline legitimate remote access first [d1a73fe7e36496a6][6600de72e664f6f5].
- **ANSSI assessment that weak passwords (not CVEs) were the entry vector changes detection priority**: Hunt patterns: new external IP + default/weak creds + immediate configuration change. Validate this pattern against OT authentication logs. Do not assume CVE exploitation without evidence; credential abuse of exposed interfaces is operationally simpler for attackers [d1a73fe7e36496a6].
- **Third-party remote access is a high-value pivot**: When investigating OT incidents, immediately scope all maintenance provider remote access credentials, VPN accounts, and jump hosts. Single compromised MSP can provide access to dozens of victim sites. Hunt for authentication from maintenance accounts outside service windows [d1a73fe7e36496a6].
- **Setpoint deviation alerting catches post-compromise manipulation**: For environments with OT telemetry, alert on configuration changes to critical operational parameters (temperature setpoints, defrost schedules, safety thresholds) outside normal ranges or maintenance windows. Requires per-site baseline but has strong signal value with low FP rate [d1a73fe7e36496a6][6600de72e664f6f5].
- **Independent verification systems are the most reliable defense against Manipulation of View attacks**: Hunt for critical OT environments (cold storage, medical facilities, manufacturing) where controller telemetry is the only monitoring source—these lack resilience against T0832. The French Blood Establishment case shows out-of-band sensors detecting manipulation before damage occurred. Recommend this as compensating control for high-value assets [6600de72e664f6f5].
- **Internet-wide scanning tracks both exposure and remediation progress**: The 53% reduction in exposed controllers (6,695 to 3,124) within 26 days shows rapid remediation is possible when incidents create urgency. Use Shodan/Censys searches for Danfoss/Copeland/Dixell controllers to measure your own exposure and track closure progress. Query monthly to ensure new deployments don't reintroduce exposure [6600de72e664f6f5].
- **Cross-border correlation is essential for understanding campaign scope**: When investigating OT incidents, check threat intelligence feeds and ISAC reports for similar targeting patterns—a single facility incident may be part of broader infrastructure targeting. National cybersecurity authorities (CERT-FR, Greek NCSA, ENISA) coordinate European OT incident sharing [6600de72e664f6f5].
- **Geolocation and timing correlation for attribution**: For exposed OT systems, cross-reference authentication source IPs with geo-lookup and time-of-day analysis. Maintenance providers typically authenticate from known countries during business hours; anomalies (Eastern European IPs, overnight access) are strong hunt pivots [d1a73fe7e36496a6].
- **Attribution ambiguity in hacktivist OT attacks**: Multiple actors can use the same simple techniques (credential abuse of exposed interfaces) and make opportunistic claims. Don't conflate similar TTPs with single campaign without infrastructure or access-log correlation. Focus detection on behavior, not attribution. Document actor claims (Z-Pentest Spanish supermarket, CARR LA 2024) but treat as leads, not proof [d1a73fe7e36496a6].
- **Log preservation is critical for OT forensics**: Controller configuration logs and authentication records are often overwritten quickly. For OT incidents, immediately preserve logs before recovery actions. Hunt retrospectively for configuration change timestamps, source IPs, and account names in archived logs [d1a73fe7e36496a6].

## Pitfalls
- Vendor-published mitigations for CVEs may not apply when the actual entry vector is weak credentials on exposed interfaces. Always check authoritative assessments (ANSSI testimony, CERT-FR alerts) for the confirmed attack method before deploying CVE-focused detections [d1a73fe7e36496a6].
- Default credentials in OT are pervasive. Joint advisory assumption is to treat default credentials as already compromised. Hunt posture should be 'assume breach' for any OT system that ever had default creds, not just 'look for suspicious auth' [d1a73fe7e36496a6].
- Actor attribution from claims (Telegram posts, forum activity) is low-confidence without corroborating infrastructure or access-log evidence. Document claims as investigative leads, not facts [d1a73fe7e36496a6].
- Legitimate maintenance providers authenticate from known IPs but those providers can be compromised. Baseline is a starting point, not an allow-list; investigate anomalies even from expected sources [d1a73fe7e36496a6].
- When building OT detection rules, baseline legitimate remote maintenance patterns first (timing, source IPs, frequency, change types) before alerting on anomalies. Without baseline, parameter change alerts will be too noisy to operationalize. Track maintenance windows in CMDB/asset system [6600de72e664f6f5].
- Remote access through managed service providers creates blind spots: the affected organization may not log or see the administrative actions taken through provider accounts. Hunt for third-party remote access tools (TeamViewer, AnyDesk, VNC) connecting to OT networks, and ensure provider actions are logged to customer SIEM [6600de72e664f6f5].

## Sources
- d1a73fe7e36496a6-hunter: https://www.sentinelone.com/labs/defrost-and-disrupt-an-assessment-of-europe-s-refrigeration-attacks/
- 6600de72e664f6f5-hunter: https://hackernoon.com/europes-refrigeration-cyberattacks-expose-a-bigger-problem-with-technological-dependence?source=rss
