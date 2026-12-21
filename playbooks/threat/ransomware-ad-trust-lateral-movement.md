---
agent: threat
version: 1
updated: '2026-12-15'
last_confirmed: '2026-12-15'
sources: 1
claims: 57
single_source_claims: 35
uncited_claims: 22
confidence: low
from_proposal: 20261212-075034.json
---

# Ransomware campaigns exploiting shared credentials and AD trust across enterprise groups

## When it applies
- Ransomware attacks targeting multi-subsidiary enterprise groups or corporate conglomerates.
- Lateral movement from one legal entity to sister companies within the same corporate parent.
- Credential spray or credential testing against VPN/firewall infrastructure of related organizations.
- BYOVD (Bring Your Own Vulnerable Driver) used to disable EDR before encryption.
- LocalAccountTokenFilterPolicy registry modifications on many endpoints enabling pass-the-hash.

## Triage signals
- LocalAccountTokenFilterPolicy set to 1 on dozens/hundreds of computers within a short time window (hours). [e841c8458d38d4da]
- VPN authentication attempts from internal corporate networks targeting sister companies or subsidiaries. [e841c8458d38d4da]
- Firewall admin interface login attempts from non-administrative internal networks, especially cross-subsidiary. [e841c8458d38d4da]
- Multiple accounts with identical passwords tested against external authentication portals (VPN, firewall). [e841c8458d38d4da]
- Driver load events for old legitimate signed drivers (e.g., KSLDriver.sys from 2011) on endpoints. [e841c8458d38d4da]
- Tunneling tools (Chisel, NetBird, Cloudflare Tunnel) on endpoints outside IT/DevOps teams. [e841c8458d38d4da]
- Rapid sequential commands: shadow copy deletion, backup directory deletion, system restore disable, event log clearing, service stops (SQL, Exchange, backup agents), followed by encryption binary execution. [e841c8458d38d4da]
- Encryption events across multiple legal entities within minutes of each other. [e841c8458d38d4da]

## Investigation path
1. **When you detect LocalAccountTokenFilterPolicy modifications on many endpoints, immediately check the timeline distribution and pivot to credential abuse.** Pull registry change events (Sysmon Event ID 13 or equivalent EDR telemetry) and count how many systems were modified within what timeframe. In the Emperador case, 98 computers had LocalAccountTokenFilterPolicy set to 1 within four hours on October 25, enabling pass-the-hash attacks. This is preparation for lateral movement, not the final stage. [e841c8458d38d4da]

2. **Map enterprise group credential infrastructure: shared VPN portals, domain trusts, common admin accounts, unified IT management.** When investigating a ransomware attack in a subsidiary, enumerate all sister companies under the same parent and identify: shared authentication systems, common domain forests, VPN portals that authenticate to multiple entities, shared IT service accounts, and imaging/configuration management that deploys identical local admin passwords. These are lateral movement highways between legal entities that look separate on paper. [e841c8458d38d4da]

3. **Hunt for credential testing activity in authentication logs (VPN, firewall, domain controllers).** Look for: multiple failed authentication attempts with the same password but different usernames, authentication attempts from internal IP ranges that should not be accessing those services, and authentication patterns that cross organizational boundaries (Company A IPs → Company B VPN). In the Emperador case, a script from the compromised financial services company attempted to log into the manufacturer's GlobalProtect VPN with 6 accounts using the same password, plus 5 credential pairs tested against the Palo Alto firewall admin interface. [e841c8458d38d4da]

4. **Correlate network reconnaissance activity with domain trust enumeration.** Check for: enumeration of domain controllers across multiple domains, security product inventory scans, domain trust relationship queries (nltest /domain_trusts, PowerView Get-DomainTrust), and lateral movement tool deployment. In the Emperador case, the attacker enumerated domain controllers, security products, and domain trust relationships on November 8, then deployed credential theft tools. [e841c8458d38d4da]

5. **Identify tunneling tool deployment as C2 preparation.** When tunneling tools (Chisel, NetBird client, Cloudflared) appear on endpoints days before encryption, the attacker is building covert command-and-control infrastructure and testing exfiltration paths. Pull process creation and network connection telemetry for these tools; hunt for outbound connections to tunnel services from non-IT assets. In the Emperador case, Chisel appeared on the manufacturer's endpoints on November 12, confirming successful pivot four days after the credential testing phase. [e841c8458d38d4da]

6. **Analyze BYOVD EDR disablement tools.** When you recover binaries like SystemKiller or DefenderKiller: (a) extract the vulnerable driver component (e.g., KSLDriver.sys), (b) extract the process termination target list (hash table or plaintext names), (c) map coverage across security vendors, and (d) check if your EDR's tamper protection blocked the attack. SystemKiller contained 1,210 process name hashes targeting 30+ security vendors; 138 hashes were decoded. The tool checked every 5 seconds to terminate and prevent restart of security processes. [e841c8458d38d4da]

7. **Reconstruct the pre-encryption preparation sequence.** Look for the characteristic pattern: (1) BYOVD driver load and security process termination, (2) shadow copy deletion (vssadmin delete shadows /all /quiet), (3) backup directory deletion, (4) system restore point deletion or disablement, (5) event log clearing (wevtutil cl), (6) service stops (SQL Server, Exchange, backup agents, database services), (7) encryption binary execution. In the Emperador case, both companies (financial services and manufacturing) were encrypted within one minute of each other on November 12-13 after this preparation sequence. [e841c8458d38d4da]

8. **Correlate encryption timing across organizational boundaries to confirm coordinated attack.** When multiple legal entities are encrypted simultaneously or within minutes, treat as a single coordinated campaign rather than separate incidents. Pull encryption start times from EDR telemetry, file modification timestamps, and ransom note creation times. Near-simultaneous encryption indicates the attacker had pre-staged access and credentials across all targets. [e841c8458d38d4da]

9. **Hunt for data exfiltration before encryption.** Check for: large file transfers to external destinations, recursive copy operations, compression/archival activity, and use of file transfer tools (Rclone, FileZilla, WinSCP, curl, wget). Correlate with the attacker's leak site claims. In the Emperador case, the leak site claimed 51 GB (360,000 files) from one victim with an $80M ransom demand, though victim confirmation is disputed. [e841c8458d38d4da]

10. **Trace the dwell time and operational phases.** From the Emperador timeline: October 25 (LocalAccountTokenFilterPolicy changes), November 8 (credential testing and reconnaissance), November 12 (Chisel deployment confirming pivot), November 12-13 (encryption). This 18-day dwell time with distinct phases (preparation → testing → pivot → encryption) allows detection if you monitor cross-company authentication anomalies, driver loads, and tunneling tool deployment. [e841c8458d38d4da]

## Detection ideas
- **LocalAccountTokenFilterPolicy mass modification:** Alert when >20 endpoints have LocalAccountTokenFilterPolicy set to 1 within 24 hours. EDR query: `DeviceRegistryEvents | where RegistryKey has "LocalAccountTokenFilterPolicy" and RegistryValueData == "1" | summarize Count=count() by DeviceName, Timestamp | where Count > 20`. [e841c8458d38d4da]
- **Cross-subsidiary VPN authentication from internal networks:** Flag VPN authentication attempts where source IP belongs to internal corporate network of a different subsidiary or sister company. Baseline which internal networks should authenticate to which VPN portals. [e841c8458d38d4da]
- **Firewall admin interface authentication from non-administrative sources:** Alert on firewall admin console login attempts from IP ranges outside approved administrative networks, especially when source is another subsidiary's network. [e841c8458d38d4da]
- **Credential spray pattern detection:** Multiple authentication failures with same password but different usernames within short timeframe; especially high signal when pattern crosses organizational boundaries. [e841c8458d38d4da]
- **BYOVD driver load:** Alert on driver load events for KSLDriver.sys with 2011 compilation timestamp and Microsoft signature, or other known vulnerable legitimate drivers. Enable Microsoft's vulnerable driver blocklist. [e841c8458d38d4da]
- **SystemKiller/DefenderKiller process behavior:** Monitor for processes that repeatedly enumerate and terminate security product processes on a timer (every 5 seconds observed). Check for cyclic process termination patterns targeting AV/EDR. [e841c8458d38d4da]
- **Tunneling tool deployment:** Alert on Chisel, NetBird client, Cloudflared, or similar tunneling tools appearing on endpoints outside IT/DevOps teams. Hunt for outbound connections to tunnel service infrastructure. [e841c8458d38d4da]
- **Pre-ransomware preparation sequence:** Detect rapid sequential commands within 10-minute window: shadow copy deletion + backup directory deletion + system restore disable + event log clearing + service stops (SQL, Exchange, backup agents) followed by new executable launch. [e841c8458d38d4da]
- **Near-simultaneous encryption across entities:** Correlate file encryption start times across organizational boundaries; alert when encryption events in multiple legal entities occur within 5-minute window. [e841c8458d38d4da]

## Response checks
- Immediately isolate affected endpoints when LocalAccountTokenFilterPolicy mass modification is detected; this is preparation for pass-the-hash lateral movement, not the final stage.
- Rotate all shared credentials across the enterprise group: shared local administrator passwords (deploy Windows LAPS to generate unique passwords per machine), domain service accounts, VPN credentials, firewall admin accounts, and any accounts with cross-subsidiary access.
- Review and restrict authentication flows between subsidiaries: enforce network segmentation between legal entities, require MFA for all VPN/firewall admin access, audit which internal IP ranges can authenticate to which services.
- Enable Microsoft's vulnerable driver blocklist and ensure HVCI/memory integrity is active on all endpoints to prevent BYOVD attacks. Audit tamper protection status on EDR solutions.
- Audit domain trust relationships across the enterprise group: document which trusts are operationally necessary, remove unnecessary trusts, and monitor trust enumeration activity.
- Review backup architecture: ensure offline or air-gapped backups exist that cannot be deleted via network-accessible paths. Attackers will delete on-network backups before encryption.
- Hunt for persistence mechanisms beyond the encryption event: SSH authorized_keys additions, scheduled tasks, service installations, registry run keys, backdoor accounts, and tunneling tool configurations.
- Coordinate incident response across all subsidiaries simultaneously, even if only one shows encryption activity. If the attacker had credentials for sister companies, treat all as potentially compromised.

## Pitfalls
- LocalAccountTokenFilterPolicy=1 on many endpoints in short timeframe is not the attack itself—it's preparation for pass-the-hash lateral movement. Detecting this gives you a window (days to weeks) before encryption if you respond immediately. [e841c8458d38d4da]
- Shared local administrator passwords deployed via imaging/configuration management create a single credential that unlocks many endpoints once LocalAccountTokenFilterPolicy is modified. Windows LAPS solves this by generating unique passwords per machine. [e841c8458d38d4da]
- BYOVD attacks bypass signature-based EDR by loading legitimate old signed drivers. KSLDriver.sys from 2011 is Microsoft-signed and still loads on modern Windows if driver signature enforcement or vulnerable driver blocklist is not active. [e841c8458d38d4da]
- Credential testing from already-compromised internal hosts (spray from Company A toward Company B's VPN) blends with legitimate administrative traffic if you don't baseline which internal networks should authenticate to which services. [e841c8458d38d4da]
- SystemKiller's 5-second check loop means persistent process termination—tamper protection in EDR matters, but offline/air-gapped backups matter more because on-network backups will be deleted. [e841c8458d38d4da]
- Encryption timing within one minute across separate legal entities indicates pre-staged access and coordination. Treat as a single campaign with one threat actor, not separate incidents by separate actors. [e841c8458d38d4da]
- The initial access vector for Emperador (how they first compromised the financial services company) is not described in the available reporting. Assume credential compromise, phishing, or exposed service until further evidence. [e841c8458d38d4da]
- The Nestlé victim claim (51 GB / 360k files, $80M ransom) is disputed and may not be related to the Asia enterprise group case. Keep confirmed victims separate from leak-site claims pending confirmation. [e841c8458d38d4da]

## Open questions
- What was the initial access vector into the financial services company? How did Imperialis first compromise the environment?
- Which specific credential pair successfully authenticated to the manufacturer's network—VPN or firewall admin, domain account or local account?
- Did the attacker exfiltrate data before encryption, or was this purely an encryption-for-ransom operation?
- What is the actual victim confirmation status for Nestlé? Is this the same Imperialis campaign or a separate operation?
- How many other subsidiaries within the enterprise group were accessible with the stolen credentials but not targeted? Was this selective or did the attacker compromise all reachable entities?
- What is the malware family lineage of Emperador? First activity traced to August 2026 (or 2024?), 60+ claimed victims by November—what code or infrastructure overlaps exist with known ransomware families?
- Why did SystemKiller fail to disable Symantec's product? What specific tamper-protection mechanism blocked the kernel-mode termination that worked against 30+ other vendors?
- Were the same local administrator passwords deployed across both companies, or were they cracked independently?
- What percentage of the enterprise group's subsidiaries share the same VPN/authentication infrastructure?

## Sources
- e841c8458d38d4da-threat: https://medium.com/@ho-tsung-yen/%E4%BD%95%E5%AE%97%E8%AB%BA-andy-%E5%8B%92%E7%B4%A2%E8%BB%9F%E9%AB%94%E8%B7%A8%E5%85%AC%E5%8F%B8%E5%85%A5%E4%BE%B5-%E5%BE%9E-emperador-%E4%BA%8B%E4%BB%B6%E7%9C%8B%E9%9B%86%E5%9C%98%E4%BC%81%E6%A5%AD%E5%B8%B3%E8%99%9F%E4%BA%92%E4%BF%A1%E9%A2%A8%E9%9A%AA-2de4511208d9