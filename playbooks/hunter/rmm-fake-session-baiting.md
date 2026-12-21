---
agent: hunter
version: 1
updated: '2026-12-15'
last_confirmed: '2026-12-15'
sources: 1
claims: 50
single_source_claims: 36
uncited_claims: 14
confidence: low
from_proposal: 20261212-132713.json
---

# RMM tool fake session baiting to exploit technician connections (ScreenConnect, similar)

## When it applies
- Attackers enroll fake guest sessions in self-hosted RMM tools (ScreenConnect, TeamViewer, AnyDesk, similar) disguised as legitimate endpoints to bait technicians into connecting [a14b226021fb49fa].
- Fake sessions remain always-online, reconnect at regular intervals, and display enticing screenshots or names (crypto exchanges, trading desktops, high-value servers) [a14b226021fb49fa].
- Goal is to exploit technician-side vulnerabilities (CVE-2026-84869 for ScreenConnect) when unpatched technician client connects to fake session [a14b226021fb49fa].
- No malicious activity originates from the fake sessions—only the enrollment and maintenance behavior is observed [a14b226021fb49fa].

## Triage signals
- Unfamiliar machine names in RMM console named after crypto exchanges (BINANCE, KUCOIN, KRAKEN, COINEX, PROBIT, BITMEX, BITFINEX), generic server roles (BACKUP-*, SRV-*, WORKSTATION-*), or high-value asset types [a14b226021fb49fa].
- Sessions appear always-online but never initiate outbound commands, file transfers, or screen sharing [a14b226021fb49fa].
- Session metadata shows: empty guest public key, specific client version (25.3.4.9288 for ScreenConnect), reused screenshot families across multiple sessions [a14b226021fb49fa].
- Repeated reconnection pattern with low variance (55-minute intervals for ScreenConnect case) keeping sessions online [a14b226021fb49fa].
- Mass enrollment pattern: multiple new guest sessions from same external IP within short timeframe (days), clustering across many servers [a14b226021fb49fa].
- Empty company/site fields or generic/fake organizational details in session metadata [a14b226021fb49fa].
- Technician connections to suspicious sessions lasting <30 seconds, suggesting investigation behavior [a14b226021fb49fa].
- Sessions enrolled via publicly downloadable RMM client installers that contain relay/server addresses by design [a14b226021fb49fa].

## Investigation path (ordered)
1. **MSP or organization reports unfamiliar machines in RMM console** → Examine RMM server for compromise indicators *(via Server filesystem, process telemetry, accounts, logs)* → Check for web shells, suspicious child processes, new privileged accounts, unauthorized access to server itself [a14b226021fb49fa].
2. **Server appears clean but fake sessions present** → Extract and analyze session database *(via RMM session database (e.g., ScreenConnect App_Data/Session.db), connection history logs)* → Query for sessions with suspicious metadata: empty guest keys, specific client versions, crypto-themed names, mass enrollment timing patterns [a14b226021fb49fa].
3. **Multiple suspicious sessions identified** → Analyze session enrollment and connection patterns *(via Session database, WAL files, connection logs)* → Document: enrollment timestamps, source IPs, client versions, reconnection intervals, screenshot reuse, revisit patterns across servers [a14b226021fb49fa].
4. **Session connection source IPs** → Pivot on network infrastructure *(via WHOIS, passive DNS, VirusTotal, JARM/TLS fingerprints, SSH host keys)* → Identify hosting providers, ASNs, related infrastructure, TLS/SSH fingerprints linking hosts [a14b226021fb49fa].
5. **Hypothesis: sandbox/scanner vs. deliberate campaign** → Compare session behavior to public sandbox telemetry *(via Public sandbox reports, timing analysis, session metadata patterns)* → Distinguish between sandbox noise (short-lived, diverse, no key) and deliberate campaign (long-lived, repeated revisits, reused screenshots, timing patterns) [a14b226021fb49fa].
6. **Technician interactions with fake sessions** → Review technician-side activity logs *(via RMM session event logs, technician workstation process logs)* → Identify which technicians connected to fake sessions, connection duration, actions taken (sent text, queued commands, file transfers) [a14b226021fb49fa].
7. **Known CVE disclosure and timing correlation** → Cross-reference session enrollment timing with vulnerability disclosure *(via Vendor security advisories (ConnectWise, etc.), CVE databases, session enrollment dates)* → Determine if enrollment timeline aligns with CVE disclosure that could be exploited via technician connection (CVE-2026-84869 disclosed Sept 8, sessions enrolled Nov 3–13) [a14b226021fb49fa].
8. **Technician workstation exposure assessment** → Hunt for exploitation indicators on workstations where technicians connected to fake sessions *(via EDR process logs, file system events, RMM temp folders)* → Check for ScreenConnect.WindowsClient.exe spawning cmd/powershell/wscript/msiexec with files under Documents/*/Temp/, file drops in Startup folders, suspicious child processes [a14b226021fb49fa].
9. **RMM installer accessibility audit** → Check if RMM client installers are publicly downloadable *(via Web server logs, public file shares, download links)* → Determine if attackers could retrieve installers containing relay/server addresses without authentication [a14b226021fb49fa].
10. **Scope across organization** → Query session databases across all managed RMM servers *(via Centralized query or scripted extraction)* → Identify total number of fake sessions, affected servers, MSP accounts, and technician exposure [a14b226021fb49fa].

## Detection ideas
- **SQL query for fake ScreenConnect sessions (from card a14b226021fb49fa)**: queries ScreenConnect Session.db for suspicious crypto-themed sessions. Low FP due to combination of empty guest key, specific version, and naming pattern. Adversary can evade by changing version string or names [a14b226021fb49fa].
```sql
SELECT * FROM Sessions WHERE ClientType = 1 AND GuestPublicKey IS NULL AND GuestVersion = '25.3.4.9288' AND (Name LIKE '%KUCOIN%' OR Name LIKE '%BINANCE%' OR Name LIKE '%PROBIT%' OR Name LIKE '%COINEX%' OR Name LIKE '%BITMEX%' OR Name LIKE '%KRAKEN%' OR Name LIKE '%BITFINEX%' OR Name LIKE '%DASH%' OR Name LIKE '%BACKUP%' OR Name LIKE '%WORKSTATION%' OR Name LIKE '%SRV%' OR Name LIKE '%LAPTOP%') AND (CompanyName IS NULL OR CompanyName = '');
```
- **Sigma for CVE-2026-84869 exploitation (reconstructed from card a14b226021fb49fa)**: detects ScreenConnect client spawning interpreters/installers with files under Documents/*/Temp/. Requires baselining legitimate technician workflows. Adversary can evade by using different execution method or file path [a14b226021fb49fa].
```sigma
title: ScreenConnect CVE-2026-84869 Exploitation
status: experimental
logsource:
  product: windows
  category: process_creation
detection:
  selection:
    ParentImage|endswith: '\\ScreenConnect.WindowsClient.exe'
    Image|endswith:
      - '\\cmd.exe'
      - '\\powershell.exe'
      - '\\wscript.exe'
      - '\\msiexec.exe'
    CommandLine|contains: '\\Documents\\'
  filter:
    CommandLine|contains: '\\Temp\\'
  condition: selection and filter
falsepositives:
  - Legitimate technician activity in ScreenConnect temp folder (baseline needed)
level: high
```
- **Heuristic for mass RMM session enrollment (reconstructed from card a14b226021fb49fa)**: behavioral detection for enrollment pattern. FPs possible in legitimate batch enrollment scenarios; tune threshold based on environment. Adversary can evade with distributed enrollment or slower cadence [a14b226021fb49fa].
```heuristic
Alert when 5+ new RMM guest sessions (ScreenConnect Access, TeamViewer, AnyDesk, similar) enroll from the same external IP within 1 hour, especially if:
1. Session names contain crypto-exchange keywords (BINANCE, KUCOIN, KRAKEN, COINEX, PROBIT, BITMEX, BITFINEX, etc.)
2. Sessions show empty company/site fields with ClientType 1 (or equivalent guest type)
3. Sessions use same client version across all enrollments
4. Sessions remain online but never initiate outbound commands/file transfers
```
- **Heuristic for technician curiosity connections (reconstructed from card a14b226021fb49fa)**: detects short investigation connections by technicians. Alert on connections to unverified/suspicious sessions. Train staff to never connect without verification workflow [a14b226021fb49fa].
```heuristic
Alert when:
1. Technician connects to RMM guest session
2. Session was enrolled within past 14 days
3. Session has no prior approval/verification record in ticketing system
4. Connection duration <60 seconds (suggests investigation, not support)
5. Especially if technician workstation is not on latest RMM client patch level
```

## Pitfalls
- RMM fake sessions create two-sided telemetry: always distinguish technician-side from guest-side activity in logs. Session presence alone shows reachability, not compromise—file/command/text flow direction determines exposure [a14b226021fb49fa].
- To detect fake RMM guest enrollment at scale: query session database for ClientType=guest + empty GuestPublicKey + suspicious naming patterns (crypto exchanges, generic role words); this combination is unusual in legitimate deployments and cheap to run repeatedly [a14b226021fb49fa].
- When investigating CVE exploitation via RMM: look for RMM client process (ScreenConnect.WindowsClient.exe, TeamViewer.exe, AnyDesk.exe) spawning cmd/powershell/wscript/msiexec with file paths under temp directories on technician workstation; baseline legitimate technician workflows first to reduce FPs [a14b226021fb49fa].
- Publicly downloadable RMM client installers are a persistent enrollment vector: threat actors can retrieve them weeks before campaign start. Detection should focus on anomalous enrollment patterns (volume, source IP clustering, metadata abnormalities) rather than installer access alone [a14b226021fb49fa].
- Behavioral patterns like repeated reconnections (55-minute intervals) and mass revisits (151-second cycles across 100+ servers) distinguish intentional campaigns from sandbox noise. Timing analysis helps rule out benign automation [a14b226021fb49fa].
- When actors use bait sessions (fake machines with enticing names/screenshots): they rely on technician curiosity to trigger exploitation. Train SOC and MSP staff to never connect to unverified sessions, and enforce session approval workflows [a14b226021fb49fa].
- For exposure hunting after fake session discovery: prioritize workstations where technicians connected to suspicious sessions + RMM client version below patched threshold. Inspect RMM temp folders, Startup folders, and process creation logs for child processes of RMM client [a14b226021fb49fa].
- Always-online sessions that never initiate commands are suspicious. Legitimate guest sessions typically connect for a specific support task then disconnect. Hunt for sessions online >7 days with zero technician-initiated activity [a14b226021fb49fa].
- Screenshot reuse across multiple fake sessions (7 families across 2,223 sessions in this case) is a clustering and fingerprinting opportunity. Extract screenshot hashes from session database and correlate across servers to identify campaign scope [a14b226021fb49fa].
- For attribution, timing correlation matters: CVE-2026-84869 disclosed Sept 8, sessions enrolled Nov 3–13. Two-month gap suggests preparation time. When fake sessions appear shortly after CVE disclosure, hypothesis is exploitation bait [a14b226021fb49fa].

## Sources
- a14b226021fb49fa-hunter: https://www.huntress.com/blog/fake-crypto-exchange-sessions-screenconnect
