---
agent: cloud
version: 1
updated: '2026-12-15'
last_confirmed: '2026-12-15'
sources: 1
claims: 47
single_source_claims: 28
uncited_claims: 19
confidence: low
from_proposal: 20261210-083657.json
---

# Cloud incident response: threat landscape trends (M-Trends-style aggregate analysis)

## When it applies
- Annual or quarterly threat landscape reviews to update detection priorities based on observed attacker behavior shifts.
- Validating security investment decisions against real-world IR data: which initial access vectors, persistence mechanisms, and targets are trending.
- Benchmarking your cloud security program against aggregated incident statistics from major IR providers.
- Understanding operational tempo changes: attacker speed, hand-off windows, dwell times, and automation adoption.

## Key findings from 2025 IR data (500,000+ hours, Mandiant) [0c426cf71145882f-cloud]

### Initial access vector shifts
1. **Voice phishing (vishing) surged to 11%** of intrusions (second-most common), while **email phishing dropped to 6%**. Attackers call IT help desks to bypass MFA, then harvest OAuth tokens and session cookies for SaaS access. [0c426cf71145882f-cloud]
2. **Exploits remained #1 at 32%**: Espionage groups exploit zero-days in edge devices (VPNs, routers) with **mean time to exploit of -7 days** (before patch release). [0c426cf71145882f-cloud]
3. **Prior compromise ranked third at 10% globally, 30% in ransomware cases**: Initial access brokers sell access to secondary operators. **Median hand-off time collapsed from 8+ hours (2022) to 22 seconds (2025)**—secondary operator tooling is now pre-staged during initial infection. [0c426cf71145882f-cloud]

### Identity and SaaS attacks
- **MFA bypass via help desk targeting**: Voice phishing operators call IT help desks to reset MFA, then steal long-lived OAuth tokens and session cookies from SaaS applications. [0c426cf71145882f-cloud]
- **Third-party SaaS vendor compromise**: Attackers compromise SaaS vendors to steal hard-coded API keys and personal access tokens, pivoting into downstream customer environments. [0c426cf71145882f-cloud]
- **AD Certificate Services (AD CS) misconfiguration abuse**: Ransomware groups exploit misconfigured AD CS templates (client authentication + no manager approval) to create admin accounts that bypass password rotation. [0c426cf71145882f-cloud]

### Ransomware evolution: backup destruction and cloud storage deletion
- **Systematic backup infrastructure targeting**: REDBIKE/Akira and AGENDA/Qilin ransomware groups actively **delete backup objects from cloud storage** (S3, Azure Blob) and target on-premises backup servers, virtualization management planes, and AD Certificate Services. [0c426cf71145882f-cloud]
- **Hypervisor-level attacks**: Attackers exploit Tier-0 hypervisors to bypass guest-level defenses, targeting virtualization storage layers or encrypting hypervisor datastores to render all VMs inoperable simultaneously. [0c426cf71145882f-cloud]
- **Domain-joined backup environments**: Organizations persist in domain-joining backup infrastructure, creating attack paths from initial access to backup destruction. Backup environments should be isolated. [0c426cf71145882f-cloud]

### Espionage: edge device persistence and 400-day dwell times
- **Edge devices (VPNs, routers) as blind spots**: Espionage groups like UNC6201 and UNC5807 target edge devices that lack EDR, deploying custom in-memory malware like **BRICKSTORM achieving 400-day persistence** that survives reboots and standard remediation. [0c426cf71145882f-cloud]
- **Native packet capture for credential theft**: Attackers leverage native packet-capture functionality on compromised edge devices to intercept sensitive data and plaintext credentials as they transit the network. [0c426cf71145882f-cloud]
- **Median dwell time for espionage: 122 days** (also applies to North Korean IT workers). Standard 90-day log retention leaves organizations blind to initial access. [0c426cf71145882f-cloud]

### AI tooling in malware
- **QUIETVAULT credential stealer**: Checks for local AI CLI tools and executes prompts to search configuration files. [0c426cf71145882f-cloud]
- **PROMPTFLUX and PROMPTSTEAL**: Query LLMs mid-execution to evade detection. [0c426cf71145882f-cloud]

## Investigation priorities based on trends

### 1. Voice phishing → SaaS compromise
**When you see help desk MFA reset or authentication bypass events in IdP logs:**
- Check for OAuth token or session cookie creation within 5 minutes.
- Pivot to SaaS provider API logs for bulk data access or unusual geographic access patterns.
- Look for long-lived tokens being used from new locations days or weeks after issuance.

**Detection:**
```heuristic
Alert on OAuth token or session cookie creation following help desk authentication bypass events. Correlation: Authenticate event from non-standard location + OAuth token issuance within 5 minutes + SaaS API access from different IP within 15 minutes.
```
[0c426cf71145882f-cloud]

### 2. Backup infrastructure as ransomware target
**Treat backup environments as primary targets. Check:**
- CloudTrail/Azure logs for DeleteObject calls against backup buckets from non-standard accounts.
- S3 Object Lock or Azure immutable blob policies enabled.
- Domain membership of backup infrastructure (should be isolated, not domain-joined).

**Detection:**
```kql
// Detect ransomware destroying cloud-based backup infrastructure
AWSCloudTrail
| where EventName == "DeleteObject"
| where RequestParameters contains "backup" or RequestParameters contains "vault"
| where UserIdentityType != "AWSService"
| summarize DeleteCount=count() by UserIdentityArn, bin(TimeGenerated, 1h)
| where DeleteCount > 10
```
[0c426cf71145882f-cloud]

### 3. 22-second hand-off window
**Initial malware alerts are now high-priority:**
- Don't wait for interactive behavior—assume secondary operators are pre-staged.
- Check for tunneling tools (Ngrok, Chisel) or remote access software deployed alongside initial compromise within seconds, not hours.

**Detection:**
```heuristic
Baseline normal time delta between initial malware alert and secondary tooling deployment. Alert when secondary implant or tunneling tool appears within <5 minutes of initial compromise, indicating pre-staged hand-off.
```
[0c426cf71145882f-cloud]

### 4. Edge device blind spots
**VPNs, routers, network appliances lack EDR. When investigating espionage with long dwell times (120+ days):**
- Forward network device application and admin logs to centralized SIEM.
- Look for memory-resident processes, packet capture configurations enabled, or SSH access from internal IPs not tied to NetOps teams.

**Detection:**
```heuristic
Alert on anomalous access to edge device management interfaces (VPN admin consoles, router SSH) from internal IPs not associated with network operations team. Monitor for changes to packet capture configurations or memory-resident processes.
```
[0c426cf71145882f-cloud]

### 5. AD CS template misconfiguration
**Ransomware persistence vector:**
- In AD audit logs, look for certificate enrollment requests using templates with client authentication and no manager approval.
- Check if followed by new privileged account creation.
- These accounts bypass password rotation.

**Detection:**
```heuristic
Alert on AD Certificate Services certificate requests using templates with overly permissive enrollment rights (e.g., client authentication + no manager approval). Cross-reference with newly created privileged accounts.
```
[0c426cf71145882f-cloud]

### 6. Extend log retention beyond 90 days
**A 400-day BRICKSTORM dwell time means standard retention leaves you blind to initial access.**
- Prioritize long-term storage for: IdP sign-in logs, CloudTrail, network device logs, hypervisor access logs.
- These are the sources that reveal multi-year intrusions.

## Takeaways for cloud specialists
- **Voice phishing is now 11% of intrusions**: When you see help desk authentication bypass events, immediately hunt for OAuth token creation and SaaS API access from new locations within minutes. [0c426cf71145882f-cloud]
- **Backup infrastructure is a primary ransomware target**: Monitor for DeleteObject calls against backup buckets. Check if S3 Object Lock or Azure immutable blob policies are enabled. Verify backup environments are isolated, not domain-joined. [0c426cf71145882f-cloud]
- **22-second hand-off window**: Initial malware alerts are high-priority. Check for tunneling tools deployed alongside initial compromise within seconds—don't wait for interactive behavior. [0c426cf71145882f-cloud]
- **Edge devices are blind spots for EDR**: Forward VPN/router logs to SIEM. Look for memory-resident processes, packet capture configs, or SSH access from internal IPs not tied to NetOps. [0c426cf71145882f-cloud]
- **AD CS template misconfiguration enables ransomware persistence**: In AD audit logs, alert on certificate requests using templates with client auth + no manager approval, especially when followed by privileged account creation. [0c426cf71145882f-cloud]
- **Extend log retention beyond 90 days**: A 400-day dwell time for espionage means standard retention leaves you blind. Prioritize long-term storage for IdP sign-in, CloudTrail, network device, and hypervisor logs. [0c426cf71145882f-cloud]
- **OAuth tokens stolen from SaaS vendors enable downstream pivots**: When a vendor breach is disclosed, check your CloudTrail/Entra logs for API calls using vendor-issued tokens from unexpected IPs or unusual times. [0c426cf71145882f-cloud]
- **Hypervisor-level ransomware attacks bypass guest defenses**: Check for privileged operations on vCenter/ESXi, datastore encryption events, or VM snapshot deletions from unexpected accounts. [0c426cf71145882f-cloud]

## Open questions
- What specific SaaS provider APIs or logs show the transition from a stolen OAuth token to bulk data exfiltration? Which API calls indicate abnormal volume? [0c426cf71145882f-cloud]
- Which cloud storage APIs (AWS, Azure, GCP) are used to delete backup objects, and are these deletions logged in CloudTrail/Azure Activity Log with sufficient detail to differentiate legitimate from malicious deletion? [0c426cf71145882f-cloud]
- What baseline metrics distinguish legitimate hypervisor datastore access from ransomware encryption? Are there specific ESXi/vCenter API calls that indicate malicious activity? [0c426cf71145882f-cloud]
- How can organizations detect memory-resident malware on edge devices that lack EDR? What network-based or flow-level anomalies correlate with BRICKSTORM-like persistence? [0c426cf71145882f-cloud]
- What is the visibility gap for OAuth token theft from third-party SaaS vendors? Do downstream customers receive logs when their hard-coded keys are accessed from vendor environments? [0c426cf71145882f-cloud]
- For the -7 day mean time to exploit, which edge device vulnerabilities were exploited as zero-days, and what telemetry exists to detect exploitation before CVE publication? [0c426cf71145882f-cloud]

## Sources
- 0c426cf71145882f-cloud: https://cloud.google.com/blog/topics/threat-intelligence/m-trends-2026
