---
agent: hunter
version: 4
updated: '2026-12-15'
last_confirmed: '2026-12-15'
sources: 2
claims: 47
single_source_claims: 35
uncited_claims: 12
confidence: medium
from_proposal: 20261210-005152.json
---

# Live adversarial testing, exposure classification, and strategic threat landscape analysis

## When it applies
- Offensive security testing or red-team engagements across live enterprise environments to map attack paths and classify findings by exploitability, origin, and fix ownership [c0f7bb248783de51].
- Vulnerability management programs that need to prioritize beyond CVSS scores, focusing on unauthenticated attack surface and custom-code flaws that vendor advisories will never cover [c0f7bb248783de51].
- Security posture assessment where the goal is to measure what percentage of critical findings would be missed by advisory-based tracking alone [c0f7bb248783de51].
- Strategic threat landscape analysis aggregating detection telemetry year-over-year to identify campaign trends, actor expansion, and attack technique evolution at regional or sector level [acd58cc15e8a5dc1].

## Triage signals
- AI-driven or automated offensive testing tools generating attack chains against live systems, tagging findings by origin: custom code, misconfigured vendor product, zero-day, or advisory-covered [c0f7bb248783de51].
- Attack paths that begin unauthenticated and reach critical outcomes (domain admin, hypervisor, data exfiltration) in three steps or fewer [c0f7bb248783de51].
- Exposed service or application credentials found in repos, config files, backups, logs, or cloud settings—especially non-human accounts (svc_, app_, sa-*) [c0f7bb248783de51].
- Backup infrastructure (backup servers, agents, hypervisor managers, DC system-state backups) appearing in privilege-escalation chains [c0f7bb248783de51].
- Multi-year telemetry showing phishing detection volume increases >3× year-over-year, or precision attack impact rates >50% in cloud environments [acd58cc15e8a5dc1].
- Threat actor geographic expansion: regional actors (South Asia, Russia, China) targeting new regions (Western Europe, East Asia) with established techniques [acd58cc15e8a5dc1].

## Investigation path (ordered)
1. **Test scope and methodology**: record the number of organizations, environments, and engagements. Note whether testing is AI-driven or manual, and whether it runs against production or staging [c0f7bb248783de51].
2. **Finding classification by origin**: tag each critical and high finding as custom code, misconfigured vendor product, zero-day, or advisory-covered. Compare against vendor advisories and public sources to determine which would have been identified without live testing [c0f7bb248783de51].
3. **Authentication-state classification**: for each attack chain, record starting authentication state (unauthenticated, unprivileged domain account, local admin) and whether a credential was presented during the chain. Measure what percentage began without credentials and never required password or key presentation [c0f7bb248783de51].
4. **Unauthenticated surface audit**: identify all findings on the unauthenticated attack surface (internet-exposed admin consoles, public-facing apps with custom code flaws, exposed secrets in public repos or cloud metadata) [c0f7bb248783de51].
5. **Exposed credential hunt**: classify exposed credentials by type (app/service account vs. person), location (repo, config file, backup, log, cloud setting), and whether they were reachable without extraction (e.g., in environment variables, cloud metadata, or web-accessible backup files) [c0f7bb248783de51].
6. **Backup infrastructure as credential store and privilege path**: map backup servers, agents, hypervisor managers, and DC system-state backups into attack chains. Track where backup software flaws or backup account credentials enabled credential access or privilege escalation (e.g., reading stored credentials, accessing hypervisor management, dumping DC backups for domain admin hashes) [c0f7bb248783de51].
7. **Remediation classification**: tag each severe finding by fix type: application code change, setting/permission/policy change, credential rotation. Note whether the fix requires a third party to act (vendor patch) or can be executed by the organization [c0f7bb248783de51].
8. **Strategic threat landscape analysis (new from acd58cc15e8a5dc1)** → Aggregate detection telemetry year-over-year *(via Email security platform detection logs, cloud access logs, phishing kit infrastructure analysis)* → Compare phishing detection volumes, clicks per 100 threats, threat composition by sector (malware vs phishing vs BEC vs TOAD), and precision attack impact rates (phishing/session hijacking vs brute-force); identify multi-fold increases (e.g., 4.5× phishing detections YoY, 4.6× AI infrastructure attacks in 90 days) indicating campaign acceleration [acd58cc15e8a5dc1].
9. **Actor geographic expansion tracking (new from acd58cc15e8a5dc1)** → Map campaign infrastructure and victimology over time *(via Campaign tracking, phishing kit characteristics, target geography analysis)* → Identify threat actors expanding beyond traditional regional focus (e.g., South Asian TA395 moving into Western Europe and East Asia); track adoption of new techniques (half-click exploits, device-code phishing, LLM-assisted development) and infrastructure rotation patterns [acd58cc15e8a5dc1].
10. **Sector-specific threat profiling (new from acd58cc15e8a5dc1)** → Analyze threat composition and impact by vertical *(via Vertical-specific telemetry, industry segmentation)* → Compare malware/phishing/BEC/TOAD percentages across sectors; identify verticals experiencing disproportionate increases (e.g., hospitality +262% TOAD YoY, healthcare +257% TOAD and +84% malware, electronics 3.4× BEC rate vs average); correlate with geopolitical events or regulatory changes driving targeting [acd58cc15e8a5dc1].

## Detection ideas
- **Service account anomaly hunt (KQL, reconstructed)**: hunt for service or application accounts authenticating from hosts or IPs outside their historical baseline. Breaks if service accounts lack a naming convention (svc_, app_, sa-*). High false-positive rate for legitimate multi-host service accounts; baseline over 30+ days before alerting [c0f7bb248783de51].
```kql
SigninLogs
| where TimeGenerated > ago(30d)
| where UserType != "Guest"
| where UserPrincipalName startswith "svc" or UserPrincipalName contains "svc_" or UserPrincipalName contains "app_" or UserPrincipalName contains "sa-"
| summarize Hosts=dcount(IPAddress), IPs=make_set(IPAddress, 20), FirstSeen=min(TimeGenerated), LastSeen=max(TimeGenerated) by UserPrincipalName, AppDisplayName
| join kind=leftanti (
    SigninLogs
    | where TimeGenerated between (ago(60d) .. ago(30d))
    | where UserType != "Guest"
    | where UserPrincipalName startswith "svc" or UserPrincipalName contains "svc_" or UserPrincipalName contains "app_" or UserPrincipalName contains "sa-"
    | summarize BaselineIPs=make_set(IPAddress) by UserPrincipalName
) on UserPrincipalName
| where Hosts > 3
| order by Hosts desc
```
- **Secret scanning across repos, IaC, backups, logs (heuristic, reconstructed)**: scan source repos, CI pipeline configs, IaC templates, backup stores, and log aggregators for high-entropy strings or known key formats (AWS AKIA*, Azure storage keys, GCP service-account JSON with private_key, connection strings with Password=, PEM headers). Flag any that are web-reachable, world-readable, or in a backup/log share. Prioritise credentials whose owning account is non-human. Expect noise from test fixtures and placeholder secrets; allowlist them by path and commit author [c0f7bb248783de51].
- **Backup software privilege abuse (Sigma, reconstructed)**: detect backup agent or service account used for credential access or interactive sessions. Placeholder parent image name—replace with real backup agent binary from your environment (Veeam, Commvault, Veritas, etc.). Expect false positives from legitimate backup jobs that run vssadmin or access registry hives; baseline before alerting. Exploitation of a backup-software flaw may not spawn child processes, so pair with file-read telemetry on backup config stores and DC backup job creation events [c0f7bb248783de51].
```sigma
title: Backup Software Service Account Used for Credential Access
status: experimental
logsource:
  product: windows
  category: process_creation
detection:
  selection_parent:
    ParentImage|endswith:
      - '\\VeeamAgent.exe'
      - '\\backup_agent.exe'
      - '\\cvd.exe'
      - '\\bpcd.exe'
  selection_cmd:
    CommandLine|contains:
      - 'lsass'
      - 'reg save'
      - 'ntds.dit'
      - 'vssadmin'
      - 'HKLM\\SAM'
      - 'HKLM\\SYSTEM'
      - 'HKLM\\SECURITY'
  condition: selection_parent and selection_cmd
falsepositives:
  - Legitimate backup jobs that access registry hives or create VSS snapshots
level: high
```

## Pitfalls
- Vendor statistics reports often omit sample size and methodology. When a post claims '88% of findings were not in advisories', ask: how many findings, from how many engagements, and what was the test for advisory coverage? Mark percentages as self-reported and low-confidence unless the denominator and method are disclosed [c0f7bb248783de51].
- Advisory-based vulnerability tracking misses most severe exposure in enterprise estates: custom code flaws, misconfigured vendor products deployed in ways no advisory covers, and exposed secrets. Prioritise hunts for those classes over CVE-only queries [c0f7bb248783de51].
- Service and application account credentials are the dominant unauthenticated entry enabler when exposed in repos, CI configs, backups, logs, or cloud metadata. Hunt for those systematically, not only after an incident [c0f7bb248783de51].
- Backup infrastructure (servers, agents, hypervisor managers, DC system-state backups) is both a credential store and a privilege path. Include backup servers, their config stores, and backup service accounts in every lateral movement and credential access hunt [c0f7bb248783de51].
- Attack-path chains that begin unauthenticated and reach a critical outcome in few steps are the high-value detection target. Model short chains explicitly (internet-exposed admin console → exposed secret → lateral movement → domain admin) rather than hunting individual CVEs or TTPs in isolation [c0f7bb248783de51].
- Claims of 'no third party needed to fix' must be checked against the remediation mix. Code changes, credential rotation, and policy changes all need app owners or IAM admins, so hunts and findings should route to those teams, not only central security [c0f7bb248783de51].
- When a vendor report claims AI-driven testing, ask: which AI system, how much human oversight, and what was the decision-making loop? Without methodology, 'AI-driven' is marketing [c0f7bb248783de51].
- Multi-year telemetry comparisons require consistent measurement: when a report claims 4.5× increase, check if detection logic, data sources, and customer base remained stable year-over-year. Changes in sensor coverage or detection rules inflate/deflate trend data [acd58cc15e8a5dc1].
- Regional user behavior differs significantly: European users clicked 4.1× more often than worldwide average (8.3 vs 2.0 per 100 threats). Apply region-specific baselines when setting alert thresholds; global averages will under-detect in high-engagement regions [acd58cc15e8a5dc1].
- Precision cloud attacks (phishing, session hijacking) achieved 64% impact rate vs 33% for brute-force, but volume-based detections focus on the latter. Prioritize detection and response for targeted techniques over password spray volume [acd58cc15e8a5dc1].
- Threat actor geographic expansion is a leading indicator: when South Asian actors (TA395) begin targeting Western Europe despite historical regional focus, update hunt scopes and IOC feeds to include new campaign infrastructure. Historical actor profiling becomes outdated within 6-12 months [acd58cc15e8a5dc1].
- LLM-assisted attacker capabilities are observable through tempo, not technical artifacts: rapid campaign iteration (multiple campaigns per week), accelerated exploit discovery, and novel phishing kit development all indicate automated development assistance. Focus on campaign velocity and toolkit evolution as detection signals [acd58cc15e8a5dc1].

## Sources
- c0f7bb248783de51-hunter: https://www.infosecurity-magazine.com/news/armadin-severe-exposures-missed/
- acd58cc15e8a5dc1-hunter: https://www.proofpoint.com/uk/blog/threat-insight/europes-threat-landscape-2026-espionage-expands-ai-and-phishing-risks-grow