---
agent: threat
version: 8
updated: '2026-12-15'
last_confirmed: '2026-12-15'
sources: 5
claims: 60
single_source_claims: 18
uncited_claims: 6
confidence: high
from_proposal: 20261129-123547.json
---

# OT disruption via refrigeration control system abuse: defrost-mode exploitation, exposed SCADA interfaces, and controller firmware weaknesses

## When it applies
- Retail, food processing, or cold-chain logistics incidents involving refrigeration or HVAC system failures. [b5bf41d9aca9a559, d1a73fe7e36496a6]
- Reports of internet-exposed ICS/SCADA with authentication bypass, credential abuse, or newly disclosed pre-auth flaws (e.g. Danfoss AK-SM800A). [d1a73fe7e36496a6, acb6545586dfb7f4, a989c64e51ebb71d]
- Multi-site or multi-country incidents in a narrow time window. [b5bf41d9aca9a559, d1a73fe7e36496a6]
- Investigations of Russian-aligned hacktivist groups (CARR, NoName057(16), Z-Pentest) or Iran-linked actors targeting retail or military logistics. [d1a73fe7e36496a6, 07a28c079767cea7]
- You need to judge how hard a controller is to compromise: public firmware plus missing mitigations means low attacker skill is enough. [acb6545586dfb7f4, a989c64e51ebb71d]

## Triage signals
- Refrigeration switching to continuous defrost outside maintenance windows, especially overnight (2–5:30 AM). [b5bf41d9aca9a559, d1a73fe7e36496a6]
- Setpoints changed to 50–80°C. [b5bf41d9aca9a559, d1a73fe7e36496a6]
- Simultaneous failures across sites of one chain or region. [b5bf41d9aca9a559, d1a73fe7e36496a6]
- Internet-exposed supervisory platforms: Danfoss AK-SM/AK-SC, Copeland, Dixell XWEB; over 1,000 Copeland/Dixell controllers reported exposed. Exposure includes systems behind integrator 4G modems. [d1a73fe7e36496a6, acb6545586dfb7f4]
- Operators citing external refrigeration maintenance providers as an access path. [d1a73fe7e36496a6]
- Repeated crashes/restarts of controller web services (on Danfoss: `sm_app`, or the Strict mode gateway `sm_fcgi_app`). These may be signs of exploitation attempts. [acb6545586dfb7f4, a989c64e51ebb71d]
- Telegram claims by CARR/NoName057(16)/Z-Pentest about OT disruption. [d1a73fe7e36496a6]

## Investigation path
1. **Correlate incident timing across sites and countries** within 24–48 h (e.g. BE/LU/NL/SE/EE on Nov 2–3, 2026; France Oct 11–13, 2026; US commissaries Aug–Sept 2026). [b5bf41d9aca9a559, d1a73fe7e36496a6]
2. **Place the wave in the multi-year pattern.** The pattern runs from 2022 attacks documented by Danfoss, to the Nov 2024 LA meat processor (CARR), the 2026 US commissaries (Iran-linked, provisional), France, and the Nov 2026 wave. [d1a73fe7e36496a6]
   - **Date conflict:** THN dates the first France/Europe defrost attacks to October 2024, while SentinelLABS and Security Affairs say October 2026. Check against primary CERT advisories. [a989c64e51ebb71d, d1a73fe7e36496a6, acb6545586dfb7f4]
3. **Identify equipment, firmware version and exposure path.** ANSSI (Oct 21) attributed the French incidents to exposed admin interfaces and weak passwords, not to the published CVEs. The Swedish centre likewise confirmed internet exposure plus obtained credentials. [d1a73fe7e36496a6, b5bf41d9aca9a559]
   - **Conflict/tension:** Midnight Blue disclosed six unpatched pre-auth RCE flaws in AK-SM800A (five in unauthenticated web handlers running as root, one crashing the Strict mode gateway). Older 2023/2025 AK-SM800A bugs reportedly had public exploits within 48 h of the French attacks. Neither card links any of these flaws to the incidents. Ask victims for controller crash logs and firmware versions before choosing a vector. [acb6545586dfb7f4, a989c64e51ebb71d]
   - Version boundary: all firmware up to 5.4.0 is affected. 5.4.0 was built Oct 29, 2026, before the vulnerability reports, and only adds a stricter password rule. BSI first said 5.4.0 was not affected, then retracted. [acb6545586dfb7f4, a989c64e51ebb71d]
4. **Reconstruct the defrost primitive:** authenticate (or bypass), switch to continuous defrost, set 50–80°C. Then pull controller logs for auth source IPs, setpoint and defrost-schedule changes, and off-window commands. [b5bf41d9aca9a559, d1a73fe7e36496a6]
   - Without secure boot, a root-level attacker can hide log activity, plant code that survives factory reset and firmware updates, or wipe flash. **Clean controller logs are not proof of no compromise.** [acb6545586dfb7f4, a989c64e51ebb71d]
5. **Firmware triage, when you need to judge exploitability yourself** (this is the workflow that found six bugs in under an hour). [acb6545586dfb7f4, a989c64e51ebb71d]
   1. Download the public firmware from the vendor portal; attackers can do the same. [acb6545586dfb7f4, a989c64e51ebb71d]
   2. Before deep analysis, check the main daemons for stack canaries, PIE, RELRO and the privilege level they run at. If they have none and run as root, exploitation is cheap. [acb6545586dfb7f4]
   3. Grep the web binary for HTTP handler registration. For each handler, check whether authentication happens before anything that changes state or runs a command. Trace unauthenticated input to unchecked `strcpy()`. Hundreds of such calls point to a systemic, codebase-wide problem. [acb6545586dfb7f4, a989c64e51ebb71d]
   4. Test the auth enforcement layer (Strict mode gateway) on its own in an emulator. Here it was the sixth bug. [acb6545586dfb7f4, a989c64e51ebb71d]
   5. Confirm the bugs in an older release as well (3.3.0 and 5.3.2 here) to size the exposure window. A PoC on old firmware plus bug presence in current firmware is enough. [a989c64e51ebb71d]
   6. Check boot and persistence: is there secure boot, and does the device survive factory reset? [acb6545586dfb7f4, a989c64e51ebb71d]
   7. Compare the newest firmware's build timestamp and changelog against the incident and disclosure dates. A build made before the incident cannot contain a fix for it. [a989c64e51ebb71d]
   8. Variant hunt: look for shared code and practices across vendors (Copeland, Dixell, Eliwell). [acb6545586dfb7f4]
6. **Pivot to third-party maintenance providers** (Intermarché/Mosqueteiros, AWO, Ahold Delhaize via Sabcobel, Kitman Coldtech). Compare change source IPs with provider ranges and look for a shared remote-access platform. [d1a73fe7e36496a6, b5bf41d9aca9a559]
7. **Check actor claims.** CARR (DOJ indictment Dec 2025), NoName057(16), Z-Pentest. Telegram claims only generate hypotheses. [d1a73fe7e36496a6]
   - NoName057(16) context: it emerged in March 2022 and has DDoSed energy, finance, transport, water and political parties. It survived Europol Operation Eastwood (100+ servers, 12 countries, July 2025), was charged by US prosecutors, pays volunteers in crypto, and is shifting to doxxing officials with crypto bounties. On Nov 16, 2026 it was sanctioned under the EU horizontal cyber regime. It announces targets on Telegram beforehand, which makes its channels a useful early-warning feed (one source). [07a28c079767cea7]
8. **Separate clusters by geography and actor.** The US commissary cases are Iran-linked (provisional); the European cases are Russia-linked. Shared tactics do not mean shared operators. [d1a73fe7e36496a6]
9. **Hunt exposed assets.** Use Shodan/Censys on ports 502, 47808, 20000 and 10001, and HTTP(S) on non-standard ports. Include integrator 4G modem ranges and provider networks, not only owner IP space. Censys counts may include honeypots. [d1a73fe7e36496a6, b5bf41d9aca9a559, acb6545586dfb7f4]
10. **Use physical evidence** (fire reports, BMS alerts, provider tickets) to fix the timeline. [b5bf41d9aca9a559, d1a73fe7e36496a6]
11. **Look for adjacent incidents and ransom demands.** No public ransom demand after 30+ days does not rule out private extortion. [b5bf41d9aca9a559, d1a73fe7e36496a6]

## Detection ideas
- Defrost abuse: defrost outside windows, setpoints >10°C (refrigeration) or >-10°C (freezers), continuous defrost >30 min, simultaneous activation across units. [b5bf41d9aca9a559, d1a73fe7e36496a6]
- Auth anomalies: logins from unexpected geographies or non-provider IPs, overnight logins, default credentials. [b5bf41d9aca9a559, d1a73fe7e36496a6]
- Pre-auth exploitation: requests to controller web handlers with no prior session, oversized parameters (>256 bytes) or Content-Length, repeated attempts from one source. Correlate with `sm_app`/`sm_fcgi_app` crashes. [acb6545586dfb7f4, a989c64e51ebb71d]
- Network: any traffic from the internet to controller management interfaces that does not come through approved VPN or provider ranges. [acb6545586dfb7f4, a989c64e51ebb71d]
- Config drift against a known-good baseline: defrost schedules, thresholds, alarm configs, new users, changed remote-access settings (as CERT-FR/BSI recommend checking). [acb6545586dfb7f4, a989c64e51ebb71d]
- Setpoint changes at more than 3 sites of one chain within 1 h. [b5bf41d9aca9a559]

## Response checks
- Remove controllers from internet exposure even if they run the latest firmware with Strict mode on. CERTs (BE, IE NCSC, DE BSI) recommend this because no patch exists. [a989c64e51ebb71d, acb6545586dfb7f4]
- Change default passwords; they stay exploitable after firmware updates. [a989c64e51ebb71d]
- Contractual provider access (4G modems, integrator VPNs) makes simply disconnecting harder; inventory it explicitly. [acb6545586dfb7f4]
- Rotate controller credentials, audit provider VPN/remote sessions, baseline defrost parameters, and require change approval. [d1a73fe7e36496a6, b5bf41d9aca9a559]
- Treat devices that may be persistently implanted (no secure boot) as needing re-imaging or hardware replacement, not just a reset. [acb6545586dfb7f4, a989c64e51ebb71d]

## Pitfalls
- Early CVE-focused coverage of the French wave was wrong per ANSSI. New zero-day disclosures do not retroactively explain the incidents. [d1a73fe7e36496a6, acb6545586dfb7f4, a989c64e51ebb71d]
- IEC 62443-4-1 certification is a claim about the development process, not about product security; this certified product lacked basic mitigations. [acb6545586dfb7f4]
- "Enable Strict mode" is not a full control if the enforcement gateway itself is exploitable. [acb6545586dfb7f4, a989c64e51ebb71d]
- The sixth bug is shown only as a crash (DoS). Turning it into RCE is judged feasible but not demonstrated, and the null-byte workaround was withheld. Grade attacker capability accordingly. [acb6545586dfb7f4]
- Unverified Telegram claims are not evidence; the CARR/Z-Pentest relationship is unclear. [d1a73fe7e36496a6]
- Do not over-read geopolitics; pro-Russia groups pick victims by availability and existing vulnerabilities. [d1a73fe7e36496a6]
- Expect copycat waves 2–6 weeks after public reporting. [b5bf41d9aca9a559]

## Open questions
- Which vector (weak credentials, 2023/2025 bugs, or the new six) did each 2026 wave use?
- Which provider, if any, was the shared access path?
- CVE IDs and patch timeline for the six AK-SM800A flaws; which endpoints lack auth?
- Is the `sm_fcgi_app` crash reliably exploitable for RCE?
- What share of deployed controllers run Strict mode (default since v4.0)?
- Does the Iran-linked assessment for the US commissaries rest on infrastructure, TTPs or SIGINT?

## Sources
- d1a73fe7e36496a6-threat: https://www.sentinelone.com/labs/defrost-and-disrupt-an-assessment-of-europe-s-refrigeration-attacks/
- b5bf41d9aca9a559-threat: https://securityaffairs.com/202260/security/another-fridge-cyberattack-hits-european-supermarkets-this-time-in-belgium-luxembourg-sweden-and-estonia.html
- acb6545586dfb7f4-threat: https://securityaffairs.com/203324/security/fridge-controller-attacks-researchers-find-six-zero-days-in-an-hour.html
- a989c64e51ebb71d-threat: https://thehackernews.com/2026/11/six-unpatched-danfoss-refrigeration.html
- 07a28c079767cea7-threat: https://cyble.com/blog/eu-sanctions-social-design-agency-noname05716/
