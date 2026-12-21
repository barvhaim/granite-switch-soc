---
agent: cloud
version: 1
updated: '2026-12-15'
last_confirmed: '2026-12-15'
sources: 1
claims: 55
single_source_claims: 39
uncited_claims: 16
confidence: low
from_proposal: 20261212-084917.json
---

# Vishing-to-SaaS-takeover with data leak site (DLS) affiliation tracking

## When it applies
- Investigating account takeover incidents where users report receiving suspicious phone calls requesting password resets or MFA approvals.
- Monitoring for domain registrations with embedded target organization names (legal-<target>.com, legaldept-<target>.com patterns).
- Tracking threat actor operational relationships between initial access operators and data leak sites (extortion platforms).
- Analyzing temporal gaps in data leak site publications following law enforcement actions or infrastructure disruptions.
- Security operations in Okta, Entra, or other SaaS identity platforms responding to credential phishing with MFA interception.

## Core concepts
- **Vishing (voice phishing)**: Attackers impersonate IT support or security personnel via phone calls to socially engineer users into performing password resets, sharing credentials, or approving MFA prompts.
- **SaaS account takeover**: After harvesting credentials and MFA factors through phishing kits, attackers authenticate as legitimate users to access cloud applications and exfiltrate sensitive data.
- **Data leak site (DLS) affiliation**: Operational relationship between initial access operators (who compromise accounts) and extortion platforms (who publish stolen data and demand payment). DLS affiliation changes create observable patterns in timing and targeting.
- **O-UNC-053**: Vishing cluster tracked by Okta using consistent TTPs (domain registration patterns, phishing kit capabilities, infrastructure choices) across multiple campaigns and DLS affiliations.

## Triage signals
- **User reports of vishing calls**: Employees receive calls claiming to be from IT support, security team, or helpdesk requesting urgent password resets or MFA approvals. [02aaf5eccee43687-cloud]
- **Target-specific phishing domain registrations**: Domains matching patterns `legal-<target>.com`, `legaldept-<target>.com`, `<target>-legal.com` registered via NICENIC, Spaceship, Tucows, or NameSilo with WHOIS privacy redaction and Cloudflare nameservers, typically registered same day or within one day of vishing calls. [02aaf5eccee43687-cloud]
- **Password reset followed by authentication from new infrastructure**: Okta/Entra logs show password reset event, then MFA factor enrollment or change, then sign-in from rarely-used ASN (AS19318 Internet Utilities Na LLC, AS210558 1337 Services GmbH, AS399486 Talon Ops LLC) within compressed timeframe (minutes to hours). [02aaf5eccee43687-cloud]
- **MFA interception indicators**: User approves MFA push or shares OTP during phone call, immediately followed by authentication from unexpected location or device. [02aaf5eccee43687-cloud]
- **Cloudflare-fronted phishing infrastructure**: Phishing sites use Cloudflare nameservers (AS13335) and present Cloudflare challenges to block automated scanners. [02aaf5eccee43687-cloud]

## Investigation path

### Phase 1: Confirm vishing-to-takeover attack chain
1. **User reports suspicious phone call requesting password reset or MFA approval** → Check Okta/Entra audit logs for password reset events and MFA changes within 24 hours of reported call. Correlate with sign-in events from new IPs or ASNs. [02aaf5eccee43687-cloud]
2. **Password reset and MFA change events identified** → Extract account name, timestamp, source IP/ASN of subsequent authentication. Query for ASNs: AS19318, AS210558, AS399486 (known O-UNC-053 infrastructure). [02aaf5eccee43687-cloud]
3. **Authentication from suspicious infrastructure confirmed** → Enumerate all accessed applications, data exports, permission grants, and downstream actions during compromised session. Check for bulk data downloads, email forwarding rule creation, OAuth consent grants. [02aaf5eccee43687-cloud]

### Phase 2: Track phishing infrastructure and early warning
4. **Domain registration monitoring** → Query WHOIS feeds for newly registered domains containing your organization name via patterns: `legal-<orgname>.com`, `legaldept-<orgname>.com`, `<orgname>-legal.com`. Filter for registrars: NICENIC, Spaceship, Tucows, NameSilo with WHOIS privacy redaction and Cloudflare nameservers. [02aaf5eccee43687-cloud]
5. **Suspicious domain registered** → Immediately alert security team and users. The window from domain registration to vishing call is typically 0-1 days for O-UNC-053. [02aaf5eccee43687-cloud]
6. **Phishing site identified** → Attempt to analyze phishing kit capabilities (credential harvesting, MFA interception methods). Note: Cloudflare challenges will block automated scanners—focus on authentication log telemetry rather than kit analysis. [02aaf5eccee43687-cloud]

### Phase 3: Enumerate victims and scope impact
7. **For each confirmed account takeover** → Query SaaS application logs for data exports, bulk downloads, permission changes, email access patterns. Identify what data was accessed or exfiltrated. [02aaf5eccee43687-cloud]
8. **Check for lateral movement** → Look for OAuth consent grants to new applications, API key creation, service principal modifications, or other actions that enable persistent access beyond the initial session. [02aaf5eccee43687-cloud]
9. **Correlate with other reported incidents** → Check if multiple users from same organization reported vishing calls within same timeframe. This indicates targeted campaign rather than opportunistic attack. [02aaf5eccee43687-cloud]

### Phase 4: Track DLS affiliation and operational relationships
10. **Organization appears on data leak site** → Note the DLS name (ShinyHunters, INCEPTION, etc.), publication date, and data types claimed. [02aaf5eccee43687-cloud]
11. **Correlate with phishing infrastructure timeline** → Calculate time delta between domain registration (or vishing call date) and DLS publication. For O-UNC-053 targeting ShinyHunters DLS (March-September 2026), this was 1-28 days. [02aaf5eccee43687-cloud]
12. **Track DLS operational status** → Monitor for DLS going offline (following arrests, infrastructure seizure, etc.). After ShinyHunters DLS went offline in September 2026 following arrests, O-UNC-053 victims stopped appearing on any DLS until November 2026 when INCEPTION DLS emerged. [02aaf5eccee43687-cloud]
13. **Cross-reference new DLS listings with historical infrastructure** → When new DLS appears, check if its victims correlate with previously observed phishing infrastructure registrations. For INCEPTION DLS (November 2026), victims matched organizations for which O-UNC-053 infrastructure was registered 6-19 days prior. [02aaf5eccee43687-cloud]

### Phase 5: Attribution and tracking across campaigns
14. **Document TTP consistency** → Track domain registration patterns, registrars, nameservers, ASNs, phishing kit capabilities across incidents. O-UNC-053 maintained identical TTPs despite changing DLS affiliation from ShinyHunters to INCEPTION. [02aaf5eccee43687-cloud]
15. **Monitor for infrastructure evolution** → Track changes in operational infrastructure. O-UNC-053 added AS19318 (Internet Utilities Na LLC) in November 2026 while maintaining AS210558 and AS399486, showing diversification but not full rotation. [02aaf5eccee43687-cloud]

## Detection ideas

### Early warning via domain registration monitoring
**Target-specific phishing domain registration:**
```heuristic
Alert on domain registrations matching patterns: legal-<organization>.com, legaldept-<organization>.com, <organization>.legal, <organization>-legal.com registered through NICENIC/Spaceship/Tucows/NameSilo with WHOIS privacy redaction and Cloudflare nameservers. Detection window: 0-1 days before vishing calls begin.
```
[02aaf5eccee43687-cloud]

### Account takeover detection in Okta
**Vishing-based account takeover sequence:**
```spl
index=okta sourcetype=okta:system
| where eventType IN ("user.account.reset_password", "user.mfa.factor.update", "user.session.start")
| sort by user, _time
| streamstats window=2 current=f last(_time) as prev_time last(eventType) as prev_event by user
| eval time_diff=_time - prev_time
| where (prev_event="user.account.reset_password" AND eventType="user.mfa.factor.update" AND time_diff < 3600)
   OR (prev_event="user.mfa.factor.update" AND eventType="user.session.start" AND time_diff < 3600)
| where client.asn IN ("AS19318", "AS210558", "AS399486")
| table _time, user, eventType, client.ipAddress, client.asn, client.geographicalContext.city
```
[02aaf5eccee43687-cloud]

**Authentication from known O-UNC-053 infrastructure:**
```query
source=okta event_type IN ("user.session.start", "user.authentication.sso")
| where client.asn IN ("AS19318", "AS210558", "AS399486")
| stats count by user, client.asn, client.ipAddress, app
| where count > 0
```
[02aaf5eccee43687-cloud]

### Account takeover detection in Entra/Azure
**Vishing-based account takeover in Entra:**
```kql
SigninLogs
| where TimeGenerated > ago(24h)
| where ResultType == 0  // Successful sign-in
| where AutonomousSystemNumber in (19318, 210558, 399486)
| join kind=inner (
    AuditLogs
    | where TimeGenerated > ago(24h)
    | where OperationName in ("Change user password", "Update user", "User registered security info")
) on $left.UserPrincipalName == $right.TargetResources[0].userPrincipalName
| where SigninLogs.TimeGenerated > AuditLogs.TimeGenerated
| where datetime_diff('minute', SigninLogs.TimeGenerated, AuditLogs.TimeGenerated) < 60
| project AuditTime=AuditLogs.TimeGenerated, SigninTime=SigninLogs.TimeGenerated, 
    UserPrincipalName, IPAddress, Location, ASN=AutonomousSystemNumber, 
    AuditOperation=OperationName, AppDisplayName
```
[02aaf5eccee43687-cloud]

### Behavioral baseline for MFA interception
**Correlate user vishing call reports with subsequent authentication:**
```heuristic
Correlate user reports of vishing calls requesting password resets with subsequent Okta password reset events, MFA factor changes, and sign-ins from new IP addresses or ASNs within 24 hours. The compressed timeline (minutes to hours) distinguishes social engineering from credential stuffing.
```
[02aaf5eccee43687-cloud]

## Pitfalls
- **Phishing-resistant MFA is the primary control gap**: Even sophisticated phishing kits that intercept credentials and MFA cannot bypass FastPass, FIDO2, or WebAuthn. When these controls are not enforced, the attack succeeds regardless of detection speed. [02aaf5eccee43687-cloud]
- **Cloudflare-fronted infrastructure blocks scanner analysis**: Attempting to analyze phishing kits directly will be blocked by Cloudflare challenges. Focus detection on authentication log telemetry (password resets, MFA changes, sign-ins from suspicious ASNs) rather than phishing site reconnaissance. [02aaf5eccee43687-cloud]
- **DLS affiliation changes create observable gaps**: When a known intrusion cluster continues infrastructure registration but victims stop appearing on DLSs after law enforcement action, monitor for new DLS emergence and cross-reference historical targets to establish the new relationship. This was visible in O-UNC-053's shift from ShinyHunters to INCEPTION. [02aaf5eccee43687-cloud]
- **ASN tracking shows infrastructure diversification, not full rotation**: O-UNC-053 added AS19318 in November 2026 but maintained AS210558 and AS399486. Track the full ASN set, not just the newest additions, for detection continuity. [02aaf5eccee43687-cloud]
- **Domain registration-to-attack window is very short**: For O-UNC-053, domains are registered 0-1 days before vishing calls. Domain monitoring provides early warning, but response must be rapid (same-day alerting) to be effective. [02aaf5eccee43687-cloud]
- **Temporal correlation between DLS publication and infrastructure registration**: The 1-28 day window (ShinyHunters) or 6-19 day window (INCEPTION) between infrastructure registration and DLS publication is an attribution signal. When you see your organization on a DLS, immediately search WHOIS history for target-specific domains registered in that window. [02aaf5eccee43687-cloud]

## Remediation and controls
- **Enforce phishing-resistant MFA**: Deploy FastPass (Okta), Windows Hello for Business, or FIDO2/WebAuthn across all SaaS applications. This blocks O-UNC-053's phishing kit regardless of social engineering success. [02aaf5eccee43687-cloud]
- **User education on vishing**: Train users to never share credentials, MFA codes, or approve MFA prompts during unsolicited phone calls. Establish out-of-band verification procedures (hang up and call back via known IT helpdesk number). [02aaf5eccee43687-cloud]
- **Domain monitoring**: Subscribe to WHOIS feeds or domain registration monitoring services that alert on newly registered domains containing your organization name. Configure alerts for registrars NICENIC, Spaceship, Tucows, NameSilo with Cloudflare nameservers. [02aaf5eccee43687-cloud]
- **ASN-based conditional access policies**: In Okta or Entra, create conditional access policies that block or challenge sign-ins from rarely-used ASNs (especially AS19318, AS210558, AS399486) or require additional verification. [02aaf5eccee43687-cloud]
- **Rapid password reset validation**: When a password reset occurs outside normal patterns (time of day, source IP), trigger out-of-band confirmation with the user via known contact method before allowing subsequent authentication. [02aaf5eccee43687-cloud]
- **Incident response playbook for vishing reports**: When users report suspicious calls, immediately check for password resets, MFA changes, and authentication from new infrastructure within 24-hour window. This is the detection window before data exfiltration. [02aaf5eccee43687-cloud]

## Threat actor context: O-UNC-053
- **Active period**: March 2026 - present (ongoing as of November 2026). [02aaf5eccee43687-cloud]
- **Sectors targeted**: Technology, healthcare, biotechnology, financial services, insurance, entertainment, gaming, retail, transportation, hospitality, legal industries. [02aaf5eccee43687-cloud]
- **DLS affiliations**: ShinyHunters (March-September 2026, went offline after arrests of Pepijn van der Stap on Sept 15 and Saif al-Din Khader on Sept 29); INCEPTION (November 2026-present). [02aaf5eccee43687-cloud]
- **Infrastructure ASNs**: AS210558 (1337 Services GmbH), AS399486 (Talon Ops LLC), AS19318 (Internet Utilities Na LLC, added November 2026). [02aaf5eccee43687-cloud]
- **Domain registration patterns**: legal-<target>.com, legaldept-<target>.com via NICENIC/Spaceship/Tucows/NameSilo with WHOIS privacy and Cloudflare. [02aaf5eccee43687-cloud]
- **TTP consistency**: Maintained identical TTPs despite DLS affiliation change, enabling tracking across campaigns. [02aaf5eccee43687-cloud]

## Open questions
- What is the exact nature of the relationship between O-UNC-053 operators and the INCEPTION DLS—do they operate it themselves or partner with separate extortion actors? [02aaf5eccee43687-cloud]
- What specific data sources or logs within SaaS applications show the exfiltration activity after account takeover, and what volume patterns distinguish malicious bulk downloads?
- How do organizations detect the initial vishing call before credentials are compromised—are there telecom/VOIP logs that correlate with subsequent suspicious authentication activity?
- What specific Okta or Entra log events show the phishing kit's MFA interception attempts versus legitimate MFA flows?
- Did the domain registration drop in September-October 2026 indicate operational disruption or simply a tactical pause while searching for new DLS partners?
- Are there additional ASNs or hosting providers that O-UNC-053 began using after the arrests that haven't been identified yet?
- What percentage of targeted organizations that had O-UNC-053 infrastructure registered against them were successfully compromised versus detecting and blocking the attack?
- How does the phishing kit's MFA interception capability differ between OTP codes, push notifications, and SMS—are there observable differences in log patterns?

## Sources
- 02aaf5eccee43687-cloud: https://www.okta.com/blog/threat-intelligence/former_shinyhunters_cluster_moves_to_new_inception_site/ (primary)