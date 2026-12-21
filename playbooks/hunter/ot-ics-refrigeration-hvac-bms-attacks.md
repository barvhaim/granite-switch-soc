---
agent: hunter
version: 3
updated: '2026-12-15'
last_confirmed: '2026-12-15'
sources: 5
claims: 35
single_source_claims: 11
uncited_claims: 1
confidence: high
from_proposal: 20261206-032159.json
---

# OT/ICS refrigeration, HVAC and building management system (BMS) attacks via exposed controllers

Related: playbooks/ot-refrigeration-ics-weak-credentials.md covers the same campaign from the ANSSI angle. Candidate for merge.

## When it applies
- Attacks on building automation, BMS or commercial refrigeration controllers in retail, food, healthcare cold chain, chemical or transport settings [0958c486dd406b97, f5dfa1a5d1878e84, 58a4982824420547].
- Internet-exposed controllers: Danfoss AK-SM/AK-SC/StoreView, Copeland/Dixell XWEB [0958c486dd406b97, 58a4982824420547].
- Physical-impact manipulation: setpoints raised to 50°C, forced defrost or continuous heating, food spoilage and in some cases fires [0958c486dd406b97, 6804901d3214cc27, 58a4982824420547].
- Coordinated waves: about 700 French stores (October), then 10+ European countries including medical and blood-plasma facilities (November) [0958c486dd406b97, 6804901d3214cc27, 58a4982824420547]. A joint CISA/FBI/HHS/USDA/DOT advisory calls the activity global [f5dfa1a5d1878e84].

## Triage signals
- Setpoint change beyond a threshold within short windows: >15°C in 1 h [0958c486dd406b97], >10°C from baseline [58a4982824420547], or freezer above -10°C / cooler above 5°C [f5dfa1a5d1878e84].
- Defrost outside scheduled windows (often 2–4 AM) [0958c486dd406b97], or defrost lasting more than 60 minutes when normal is 15–45 minutes [f5dfa1a5d1878e84].
- Many units or sites changing at once. Bulk changes in a short window point to scripting or automation [0958c486dd406b97, 6804901d3214cc27].
- **Hidden damage / loss of view:** operators can't see current temperatures, or logging and alarms are disabled. Treat these as distinct events to hunt [f5dfa1a5d1878e84, 58a4982824420547].
- Off-hours authentication or config changes (22:00–06:00) without a work order. The attack waves landed overnight [0958c486dd406b97, 6804901d3214cc27].
- Controller web logs showing 401 floods, `python-requests`/`curl` user agents, or POSTs to /login from unexpected sources [58a4982824420547].
- Access from outside approved maintenance or VPN ranges [0958c486dd406b97, f5dfa1a5d1878e84].

## Investigation path (ordered)
1. **Correlate incident reports** across sites, sectors and countries (retailer statements, CERT-FR/CISA, IC3) [0958c486dd406b97, f5dfa1a5d1878e84, 6804901d3214cc27].
2. **Take the vendor list from advisories** (CERT-FR) and run an internet exposure scan (Shodan/Censys/Xpanse) by manufacturer fingerprint, banner and HTTP title on 80/443/8080, Modbus 502, BACnet 47808, DNP3 20000 and IEC-104 2404 [0958c486dd406b97, f5dfa1a5d1878e84, 6804901d3214cc27, 58a4982824420547].
3. **Track exposure over time.** Censys saw Danfoss StoreView drop from 3,004 to 708 and Dixell from 3,708 to 2,420 between Oct 9 and Nov 5. Xpanse saw France drop from 1,853 to 316. Assets still exposed after disclosure are probably unaware or unremediated. North America holds about 38% of ICS exposure, so treat it as a likely next target [6804901d3214cc27, 58a4982824420547].
4. **Pivot vendor-wide, not sector-wide.** Once a model is hit, sweep the same model in healthcare, chemical, food and transport [f5dfa1a5d1878e84].
5. **Check firmware against advisories.** Flag HTTP-only management interfaces and devices that offer default-username logins. Don't actually authenticate during the hunt [6804901d3214cc27].
6. **Auth and access logs:** controller syslog/CEF, firewall and VPN. Look for off-hours activity, new sources and maintenance accounts used without a work order [0958c486dd406b97, 58a4982824420547].
7. **Control-plane traffic:** Modbus/BACnet **write** commands (setpoint or mode changes) from unexpected sources need protocol-aware inspection. Firewall logs alone miss authenticated abuse [6804901d3214cc27, f5dfa1a5d1878e84].
8. **Third-party access:** vendor-managed equipment (e.g. Sabcobel, Kitman Coldtech) is often unmonitored by the retailer [0958c486dd406b97].
9. **Restore safety first.** The physical-harm timeline is hours, so restore safe parameters before deep attribution work. Some fixes need physical disconnection [f5dfa1a5d1878e84, 0958c486dd406b97].
10. **Attribution:** NoName057(16) and Z-Pentest claimed responsibility on Telegram. The claims are unverified leads [6804901d3214cc27].

## Detection ideas
- **Exposure query (monthly, cheap):** Shodan/Censys for the vendor products plus ports 502/47808, cross-referenced with the asset inventory [0958c486dd406b97, f5dfa1a5d1878e84, 58a4982824420547].
- **Setpoint/defrost heuristic:** baseline 30 days of setpoints and defrost schedules. Alert on >10–15°C deviations, off-schedule or >60 min defrost, continuous heating, or several changes within 60 min. Correlate with auth events in the previous 2 hours and with change tickets. Gradual changes over days evade it, so add a rate-of-change variant [0958c486dd406b97, f5dfa1a5d1878e84, 58a4982824420547].
- **Sigma, controller access without VPN** (firewall): destination ports 80/443/502/47808 to the controller range, excluding VPN gateway IPs. False positives: commissioning, emergency access, cloud monitoring services [0958c486dd406b97].
```sigma
title: Refrigeration Controller Remote Access Without VPN
status: experimental
logsource:
  category: firewall
detection:
  selection:
    destination_port: [80, 443, 502, 47808]
    destination_ip: refrigeration_controller_network_range
  filter_vpn:
    source_ip: vpn_gateway_ips
  condition: selection and not filter_vpn
falsepositives:
  - Commissioning, emergency maintenance, inventoried cloud monitoring
level: high
```
- **Sigma, external hits on OT protocols** (firewall): allowed external traffic to 502/47808/20000/2404, more than 20 per destination per hour. False positives: vendor or MSP polling [6804901d3214cc27].
- **Controller web-auth Sigma (reconstructed):** 401s from scripted user agents or bursts of POST /login (10 in 5 min) [58a4982824420547].
- **KQL, off-hours controller activity** (CommonSecurityLog for Danfoss/Copeland/Dixell, from non-approved IPs, 22:00–06:00, login/config/setpoint actions). Very noisy without an approved-IP baseline, and not all controllers log auth [0958c486dd406b97].
- **Loss-of-view alert:** monitoring gaps or disabled logging/alarms on refrigeration controllers. The source names this as a signal but no rule exists yet [f5dfa1a5d1878e84, 58a4982824420547].

## Pitfalls
- **Conflict on the access vector:** ANSSI testimony says weak passwords on exposed interfaces, not CVEs [d1a73fe7e36496a6]. CISA/FBI and others cite authentication bypass and code injection flaws as well as default credentials [f5dfa1a5d1878e84, 6804901d3214cc27, 58a4982824420547]. Hunt both credential abuse and exploitation until device forensics settle it.
- Many controllers lack auth or change logging. Confirm the telemetry exists first, and fall back to network and protocol analysis [0958c486dd406b97, f5dfa1a5d1878e84].
- Baselines of defrost schedules and maintenance windows are mandatory, otherwise time-of-day rules are too noisy [0958c486dd406b97, f5dfa1a5d1878e84].
- Retail and food logistics teams have small SOCs, short log retention and no SIEM feed. Keep rules single-source and low-volume [f5dfa1a5d1878e84].
- Losses can reach €15k–€100k per store, so OT systems where one command causes immediate damage deserve priority [0958c486dd406b97].
- An approved maintenance IP list is a baseline, not a trust list: a compromised VPN or MSP credential evades it [f5dfa1a5d1878e84, d1a73fe7e36496a6].

## Sources
- 0958c486dd406b97-hunter: https://www.techrepublic.com/article/news-europe-supermarket-freezer-cyberattacks-emea/
- d1a73fe7e36496a6-hunter: https://www.sentinelone.com/labs/defrost-and-disrupt-an-assessment-of-europe-s-refrigeration-attacks/
- f5dfa1a5d1878e84-hunter: https://securityaffairs.com/202730/hacking/cisa-and-the-fbi-warn-of-attacks-against-industrial-refrigeration-controllers.html
- 6804901d3214cc27-hunter: https://unit42.paloaltonetworks.com/europes-refrigeration-systems-attacks/
- 58a4982824420547-hunter: https://thehackernews.com/2026/11/us-agencies-warn-refrigeration.html
