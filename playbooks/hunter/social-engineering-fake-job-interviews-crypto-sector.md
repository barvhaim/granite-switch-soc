---
agent: hunter
version: 4
updated: '2026-12-15'
last_confirmed: '2026-12-15'
sources: 2
claims: 46
single_source_claims: 40
uncited_claims: 6
confidence: medium
from_proposal: 20261214-134536.json
---

# Social engineering via fake job interviews targeting cryptocurrency sector developers (North Korean tradecraft)

## When it applies
- Multi-month campaigns targeting cryptocurrency exchange engineers, blockchain platform developers, or teams with access to wallet infrastructure via fake job offers and multi-stage interview processes [26f44aa9103d4148].
- Compromise involves malicious code repositories, AI tooling, or developer assignments delivered during interview stages, leading to credential theft and unauthorized cryptocurrency transactions [26f44aa9103d4148].
- Attackers use stolen credentials to trigger internal wallet signing services and conduct mass transactions across multiple blockchains [26f44aa9103d4148].
- **Vishing campaigns with SSO/credential phishing** where phone calls and fake sign-in pages capture credentials and MFA factors, with infrastructure registration preceding victim listings on data leak sites by 1-28 days [97b4a8e5dcc5ee88].

## Triage signals
- Large unauthorized cryptocurrency transfers detected ($400M+), especially across 50+ transactions on multiple blockchains within short timeframes [26f44aa9103d4148].
- Software engineers or developers downloading code repositories, AI coding tools, or IDE extensions during external interview processes, especially from unfamiliar sources or during second/third interview stages [26f44aa9103d4148].
- HR reports of recruitment contacts for engineers with wallet access, combined with subsequent endpoint compromise or credential misuse [26f44aa9103d4148].
- Device replacement events for compromised developer machines, followed by continued attacker access or lateral movement to other team members [26f44aa9103d4148].
- Wallet signing service showing credential-based authorizations from developers outside normal usage patterns (unusual times, devices, transaction volumes) [26f44aa9103d4148].
- Cryptocurrency transactions appearing legitimate to automated controls but initiated from compromised credentials after multi-month reconnaissance period [26f44aa9103d4148].
- **Authentication attempts to SSO-themed lookalike domains (okta, login, sso, auth keywords) registered within 90 days, especially with legal-themed patterns, fronted by Cloudflare** [97b4a8e5dcc5ee88].
- **Help desk password reset requests preceded by user reporting call from "support", followed within 24 hours by authentication from new location/device** [97b4a8e5dcc5ee88].

## Investigation path
1. **Large unauthorized cryptocurrency transfers detected** → Alert triage and initial incident response *(via Transaction monitoring systems, blockchain analysis)* → Quantify total value, number of transactions, blockchains involved, and wallet rotation patterns (e.g., 25-second intervals, thousands of wallets) [26f44aa9103d4148].
2. **Active incident requiring containment** → Forensic timeline reconstruction of compromise *(via Endpoint logs, security tool telemetry, authentication records)* → **Scope lookback to June or earliest compromise date**: identify initial reconnaissance events (malicious AI tool downloads, device compromise) that occurred months before breakthrough; 90-day lookback alone may miss June initial events when breakthrough happened in September [26f44aa9103d4148].
3. **June initial compromise and September breakthrough identified** → Employee activity and social engineering vector analysis *(via HR records, email logs, employee interviews)* → Systematically review HR records for all engineers with wallet access to identify fake recruitment contacts; correlate interview timelines with code repository downloads, especially during second/third interview stages when malicious assignments are delivered [26f44aa9103d4148].
4. **Compromised engineer device from September breakthrough** → **Device replacement detail investigation** *(via IT asset management, device provisioning logs, endpoint telemetry)* → Check whether compromised devices were replaced; if yes, determine what reconnaissance data (team structure, communication patterns, development workflows) attackers obtained before replacement and how access persisted or re-established [26f44aa9103d4148].
5. **June and September compromise events** → **Lateral movement milestone identification** *(via Network logs, authentication records, device access patterns)* → **Identify exact dates attackers controlled additional devices**: in this case, October 20 for two additional devices, October 29 for wallet tool access; timeline precision is critical for scoping data retention and correlation [26f44aa9103d4148].
6. **Compromised credentials and wallet access by October 29** → Transaction authorization chain analysis *(via Wallet signing service logs, API logs, authentication audit trails)* → Trace how stolen credentials triggered internal wallet signing service; identify authorization patterns that deviated from employee baselines (device, time, volume, velocity) [26f44aa9103d4148].
7. **Wallet signing service abuse identified** → Blockchain laundering analysis *(via Blockchain transaction tracing, wallet cluster analysis)* → Map the 50+ transactions across blockchains; trace fund movement through wallet rotation (e.g., 12,000 wallets at 25-second intervals); identify mixer or laundering services used [26f44aa9103d4148].
8. **Post-incident** → Credential rotation and authorization control review *(via Identity and access management, wallet service configuration)* → Rotate all credentials accessible by compromised engineers; review wallet signing service authorization controls for rate limits, anomaly detection, multi-party approval; check if specialized incident response procedures had to be developed on the fly versus pre-prepared playbooks [26f44aa9103d4148].
9. **For vishing/SSO phishing variants** → **Infrastructure registration timeline correlation** *(via WHOIS, domain registration data, data leak site monitoring)* → Track phishing domain registrations with target-specific naming or SSO-themed keywords; domains typically registered 1-28 days before victim listings appear on data leak sites. Monitor for newly registered domains (< 90 days) with SSO/legal themes and correlate with subsequent authentication anomalies [97b4a8e5dcc5ee88].
10. **SSO credential phishing detected** → **Direct victim interviews to understand attack flow specifics** *(via Incident response interviews, help desk ticketing systems)* → Document what credentials and MFA factors were captured (username, password, OTP, push approvals); identify which identity providers were targeted; **explicitly confirm that phishing-resistant authentication (FIDO2, passkeys) prevented compromise** where deployed [97b4a8e5dcc5ee88].
11. **Phishing infrastructure identified** → **Analyze phishing kit adaptability for different identity providers** *(via Phishing site analysis, kit reverse engineering)* → Determine if kit uses adaptable templates for Okta, Azure AD, Google Workspace, or other IdPs beyond domain-level mimicry; assess how kit handles different MFA challenges [97b4a8e5dcc5ee88].

## Detection ideas
- **heuristic (reconstructed)**: Monitor for cryptocurrency developers receiving unsolicited job interview requests that require downloading code repositories or developer tools during interview process. Alert on: (1) Developer role employee downloads code from external source during non-work hours or from unfamiliar repository, (2) Interview-related downloads that trigger code execution, (3) Downloads of AI tooling or IDE extensions from non-official sources. High false positive rate during legitimate job search periods; requires baseline of developer behavior and correlation with HR-confirmed interview processes [26f44aa9103d4148].
- **sigma (reconstructed)**: Suspicious wallet signing service activity. Targets transaction authorization events in internal wallet signing service logs; threshold should be tuned based on normal business operations. Useful for crypto exchanges and platforms with centralized wallet authorization systems [26f44aa9103d4148].
```sigma
title: Suspicious Wallet Signing Service Activity
status: experimental
logsource:
  product: custom
  service: wallet-signing
detection:
  selection:
    event_type: 'transaction_authorization'
  filter:
    transaction_volume: '>100000000'  # >$100M
    time_window: '60m'
  condition: selection and filter
falsepositives:
  - Legitimate large-scale treasury operations
  - Scheduled bulk transfers
level: critical
```
- **kql (reconstructed)**: Detect interview-related malicious downloads. Correlates file creation events (interview/assignment/coding-challenge archives) with subsequent git clone or package install commands. Requires defining engineering_team scope; high FP during legitimate hiring periods; correlate with HR systems [26f44aa9103d4148].
```kql
DeviceFileEvents
| where ActionType == "FileCreated"
| where FileName has_any ("interview", "assignment", "coding-challenge", "take-home")
| where FileName endswith ".zip" or FileName endswith ".tar.gz" or FileName endswith ".git"
| where InitiatingProcessCommandLine contains "download" or InitiatingProcessCommandLine contains "curl" or InitiatingProcessCommandLine contains "wget"
| join kind=inner (DeviceProcessEvents
  | where ProcessCommandLine contains "git clone" or ProcessCommandLine contains "npm install" or ProcessCommandLine contains "pip install"
  | where Timestamp >= ago(10m)) on DeviceId
| where AccountUpn in (engineering_team)
| project Timestamp, DeviceId, AccountUpn, FileName, FolderPath, InitiatingProcessCommandLine
```
- **kql (reconstructed)**: Detect rapid download-execute pattern characteristic of malicious interview assignments. Aggregates repo downloads + command execution within 1-hour windows; tune thresholds based on developer baseline [26f44aa9103d4148].
```kql
DeviceNetworkEvents
| where RemoteUrl has_any ("github.com", "gitlab.com", "bitbucket.org")
| where ActionType == "ConnectionSuccess"
| where InitiatingProcessFileName in~ ("git.exe", "git", "curl.exe", "wget.exe")
| join kind=inner (DeviceProcessEvents
  | where ProcessCommandLine has_any ("install", "setup", "build")
  | where Timestamp between (ago(30m) .. now())) on DeviceId
| summarize repo_downloads=dcount(RemoteUrl), commands_executed=count() by DeviceId, AccountUpn, bin(Timestamp, 1h)
| where repo_downloads >= 3 and commands_executed >= 5
| where AccountUpn in (developer_roles)
```
- **heuristic (reconstructed)**: Lateral movement detection for cryptocurrency infrastructure. Alert when authentication from employee device accesses wallet infrastructure AND (1) Access originates from device not previously used for wallet operations in past 90 days, OR (2) Multiple devices authenticate using same credential within 15-minute window, OR (3) Authentication occurs outside employee's established work pattern (time/location). Exclude: IT administration accounts with documented multi-device usage. Requires behavioral baseline per employee; crypto infrastructure lateral movement is uncommon and should trigger immediate investigation [26f44aa9103d4148].
- **query (reconstructed)**: Hunt for authentication to newly registered SSO-themed domains. Requires domain age enrichment capability. Multiple users accessing same suspicious domain indicates broader campaign. Infrastructure registration precedes victim listing by 1-28 days [97b4a8e5dcc5ee88].
```query
proxy_logs
| where timestamp >= datetime(2024-10-21)
| where url contains "okta" or url contains "login" or url contains "sso"
| where destination_domain !in (approved_sso_domains)
| extend domain_age = domain_registration_age(destination_domain)
| where domain_age < 90
| summarize access_count = count(), unique_users = dcount(user_id) by destination_domain
| where unique_users >= 2
```
- **heuristic (reconstructed)**: Correlate help desk password reset requests with subsequent authentication anomalies. Requires correlation between help desk ticketing systems, identity provider logs, and baseline user behavior [97b4a8e5dcc5ee88].
```heuristic
Alert on help desk password reset requests that:
1. Are preceded by user reporting a call from "support"
2. Involve MFA reset or new MFA enrollment
3. Are followed within 24 hours by authentication from a new location/device
4. User account shows authentication to applications not typically accessed by that user
```

## Pitfalls
- **Fast attack cycles challenge traditional detection**: 5-day development-to-production escalation (in reference case Chainstack) is much faster than typical manual intrusions. Reduce detection latency by monitoring dev-to-prod lateral movement patterns within hours, not days. In this North Korean case, June reconnaissance → September breakthrough → October lateral movement (20th) → October wallet access (29th) shows multi-month patience followed by rapid exploitation [26f44aa9103d4148].
- When a compromised developer device is replaced, assume attacker has team structure, communication patterns, and development workflows. Hunt for social engineering targeting identified team members in subsequent 90 days; the June device replacement did not stop the campaign [26f44aa9103d4148].
- Endpoint security evasion is documented: malware successfully evaded endpoint protection tools through unknown techniques. Detection must layer behavioral analytics on wallet signing services, authentication patterns, and network telemetry, not rely solely on endpoint AV [26f44aa9103d4148].
- Developer-targeted malware increasingly weaponizes legitimate workflow (AI tools, coding assignments, IDE extensions). Maintain asset inventory of approved developer tooling sources and alert on installations from external/unverified publishers, even if signed [26f44aa9103d4148].
- Transaction velocity at 25-second wallet rotation suggests automated laundering infrastructure. Hunt for rapid sequential wallet creation/funding patterns in blockchain monitoring, not only individual high-value transfers [26f44aa9103d4148].
- Lateral movement in crypto environments is narrow and detectable: developers rarely authenticate to wallet infrastructure. Create explicit allow-list of roles/devices permitted to access signing services and alert on exceptions, not anomalies [26f44aa9103d4148].
- For incident response speed in crypto theft, pre-build credential revocation and wallet authorization suspension playbooks. The 'developed specialized procedures in the moment' admission shows this wasn't exercised. Table-top exercises must include wallet service kill-switch scenarios [26f44aa9103d4148].
- **Infrastructure registration timing is a lead indicator**: domains registered 1-28 days before victim listings provide early warning. Monitor new domain registrations with SSO/legal themes and correlate with subsequent authentication anomalies for proactive detection [97b4a8e5dcc5ee88].
- **Phishing-resistant authentication (FIDO2, passkeys) is confirmed effective**: prioritize deployment for high-value targets and monitor which accounts lack phishing-resistant MFA. Vishing campaigns explicitly cannot bypass these methods [97b4a8e5dcc5ee88].
- **Direct victim interviews reveal attack flow specifics**: interview plans must capture what credentials/MFA were captured, not just generic social engineering details. Document which identity providers were targeted and whether phishing-resistant methods succeeded [97b4a8e5dcc5ee88].

## Sources
- 26f44aa9103d4148-hunter: https://therecord.media/binance-cryptocurrency-theft-months-long-campaign-nkorea
- 97b4a8e5dcc5ee88-hunter: https://www.infosecurity-magazine.com/news/inception-extortion-sso-vishing/