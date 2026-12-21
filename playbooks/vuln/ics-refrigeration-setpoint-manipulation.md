---
agent: vuln
version: 4
updated: '2026-12-15'
last_confirmed: '2026-12-15'
sources: 4
claims: 53
single_source_claims: 25
uncited_claims: 14
confidence: medium
from_proposal: 20261205-165950.json
---

# ICS/OT: Refrigeration controller setpoint and defrost manipulation

## When it applies
- Industrial refrigeration controllers in supermarkets, cold storage, food processing, pharmaceutical facilities, or blood storage that are remotely manageable
- Building management systems (BMS) or SCADA systems controlling HVAC, refrigeration, or environmental controls
- Controllers with network interfaces (Ethernet, Wi-Fi, cellular) that accept remote management connections
- Specific known-vulnerable families: Danfoss AK-SM/AK-SC, Copeland/Dixell XWEB controllers, third-party remote monitoring software components [53069937df157c21, 324db880e2c47ea3]

## Root cause pattern
Refrigeration and environmental controllers expose remote management interfaces (web panels, proprietary protocols, or cloud gateways) without adequate authentication or with default credentials. Attackers gain access to the management plane and manipulate operational parameters:
- Temperature setpoints forced to unsafe values (e.g., +50°C on freezer units) [53069937df157c21, 324db880e2c47ea3]
- Defrost cycles triggered outside scheduled windows [53069937df157c21, 324db880e2c47ea3]
- Local operator controls locked or disabled, preventing manual override [53069937df157c21]

The impact is immediate physical damage: spoiled inventory, equipment damage from thermal stress, and potential food safety or medical supply loss incidents. [53069937df157c21, 324db880e2c47ea3]

Vulnerabilities may reside in:
1. The controller firmware itself (e.g., Danfoss CVE-2025-41450 authentication bypass, CVE-2025-41451 remote command execution) [324db880e2c47ea3]
2. Third-party remote monitoring software components used by equipment vendors (e.g., Coolworld Rentals systems) [324db880e2c47ea3]
3. The controller's embedded web server: memory corruption in an unauthenticated CGI handler (next section). [254f31cd6a1c6527]

## Known Danfoss CVEs (as of 2026-11)
- CISA KEV lists CVE-2023-25914 (path traversal through the XML interface), CVE-2023-25915 and CVE-2025-41450 for the AK-SM 800A. These were "likely used" in the October 2026 attacks on European supermarkets, which are attributed to the Iranian IRGC unit Shahid Kaveh (aliases Cyber Aveng3rs, Cyber Isnaad Front). [451f3a785e324bf1]
- CVE-2026-129713 (CVSS 9.8): a stack buffer overflow in an **unauthenticated CGI handler** on the AK-SM 8xxA series. A crafted HTTP(S) POST corrupts memory, the web server restarts, and code execution with web server privileges is claimed as possible. **No patch yet**; a fix is planned for 5.5.x. Victims were reported in French chains and in 12+ countries, plus French blood banks. Whether this CVE was used in the attack waves is unknown. [254f31cd6a1c6527, 451f3a785e324bf1]

## Investigation path
1. When you see reports of simultaneous refrigeration failures across multiple sites with no common physical infrastructure, suspect remote management compromise rather than equipment failure. [53069937df157c21]
2. Identify the controller vendor and model. For multi-site incidents, pivot on shared supply chain: who installed the units, which remote-management service they use, and whether units share firmware versions or cloud management accounts. [53069937df157c21, 324db880e2c47ea3]
3. Pull controller telemetry and BMS logs for the failure window. Look for:
   - Setpoint changes from values outside normal operating ranges
   - Defrost activations outside scheduled maintenance windows
   - Remote management sessions from unexpected source IPs or at unusual times
   - Configuration changes that disable local controls or alarms [53069937df157c21, 324db880e2c47ea3]
4. Map the management plane attack surface:
   - Check whether controllers are directly internet-exposed (Shodan, Censys, or internal asset inventory)
   - Enumerate remote-management gateways, cloud portals, or VPN concentrators that provide access
   - Review authentication mechanisms: default credentials, weak passwords, lack of MFA, or shared accounts across sites [53069937df157c21]
   - Check third-party monitoring software components for known vulnerabilities [324db880e2c47ea3]
5. If the vendor has issued advisories for similar incidents, obtain CVE details and check whether your controllers are patched. For the European refrigeration campaign, the vendor stated the same vulnerability was used in prior French attacks. CVE-2025-41450 (authentication bypass) and CVE-2025-41451 (remote command execution) affect Danfoss AK-SM 8xxA controllers. [53069937df157c21, 324db880e2c47ea3]
6. Assess remediation feasibility. The vendor in the European case said some controllers need physical modification, not just software updates, which means patching alone may not close the exposure. [53069937df157c21]
7. For supply-chain attacks via third-party monitoring software, identify all equipment vendors using the compromised component and assess blast radius across your infrastructure. [324db880e2c47ea3]
8. **Firmware audit for new bugs.**
   - List the CGI handlers that run without authentication.
   - For each POST parameter, trace it to strcpy, sprintf or memcpy into a stack buffer and look for a missing length check.
   - Embedded buffers are small (often 256 to 1024 bytes), so test with modest payloads.
   - Confirm by reproducing the crash and web server restart, then assess whether you get code execution. [254f31cd6a1c6527]
9. **Check optional hardening modes.** Danfoss says "Strict mode" adds security and plans to remove the option to turn it off. Check whether the vulnerable handler is still reachable with Strict mode on, and assume many deployments have it off. [254f31cd6a1c6527]

## Variant hypotheses
- Other building automation and environmental control systems with similar remote-management architectures: HVAC controllers, clean-room environmental controllers, pharmaceutical storage, data center cooling, medical cold storage (blood banks, vaccine storage). [53069937df157c21, 324db880e2c47ea3]
- Controllers from the same vendor family or supply chain. The European campaign hit Danfoss and Copeland/Dixell models; check whether other product lines share the same management firmware or cloud backend. [53069937df157c21]
- Third-party monitoring and remote management software components used across multiple equipment vendors. When one monitoring platform is compromised, all equipment using it becomes vulnerable. [324db880e2c47ea3]
- When a vendor publicly acknowledges a flaw but does not disclose the CVE or technical details, assume the vulnerability remains exploitable and will be reverse-engineered from any available patches. [53069937df157c21]
- Other industrial controller web interfaces from legacy codebases: check for unauthenticated CGI handlers that parse POST data without length checks. [254f31cd6a1c6527]

## Detection ideas
- Alert when a refrigeration or environmental controller's setpoint changes to a value outside the configured safe operating range (e.g., freezer setpoint above 0°C, refrigerator above 10°C). [53069937df157c21, 324db880e2c47ea3]
- Alert on defrost cycles triggered outside scheduled maintenance windows, especially if multiple units activate simultaneously. [53069937df157c21, 324db880e2c47ea3]
- Flag remote management sessions to controllers from source IPs outside the expected management network or at unusual hours. [53069937df157c21]
- Monitor for configuration changes that disable local operator controls, alarms, or telemetry reporting. [53069937df157c21]
- Inventory all refrigeration and environmental controllers with internet-reachable management interfaces; treat any exposure as high-risk. [53069937df157c21, 254f31cd6a1c6527]
- Alert on temperature excursions beyond thresholds that would damage stored products (blood, vaccines, pharmaceuticals, food). [324db880e2c47ea3]
- Alert on controller web server restarts that follow an oversized POST to a CGI path, and on `../` sequences sent to the XML interface. [254f31cd6a1c6527, 451f3a785e324bf1]
- The threat specialist noted a roughly 3-week gap between the October and November waves. Use it as a rough schedule for hunting windows. [254f31cd6a1c6527]

## Pitfalls
- Do not assume that moving controllers to "secure internet connection" management (vendor's recommended fix) closes the vulnerability if the underlying flaw is in the controller firmware itself. Verify whether the patch addresses authentication, input validation, or access control. [53069937df157c21]
- Physical damage from setpoint manipulation happens quickly—by the time you detect the incident, inventory may already be lost. Prioritize preventive controls (network segmentation, authentication hardening) over reactive detection. [53069937df157c21, 324db880e2c47ea3]
- News reports of ICS/OT incidents rarely include technical details or IOCs. Set expectations for high-level behavioral detection and asset inventory rather than signature-based hunting. [53069937df157c21]
- Supply-chain compromise via third-party components means multiple vendors and equipment types may be affected by the same root vulnerability. Map dependencies on monitoring software across your infrastructure. [324db880e2c47ea3]
- Authentication bypass vulnerabilities (CVE-2025-41450) combined with remote command execution (CVE-2025-41451) provide complete control over affected controllers. Treat this as critical-severity even if impact seems limited to temperature adjustment. [324db880e2c47ea3]
- **Conflicting accounts of which CVEs the campaign used.** Earlier cards point to CVE-2025-41450/41451. The KEV coverage points to CVE-2023-25914/25915/CVE-2025-41450, and only as "likely". Whether CVE-2026-129713 was used is unknown. Keep each attribution as a hypothesis. [324db880e2c47ea3, 451f3a785e324bf1, 254f31cd6a1c6527]
- Code execution through CVE-2026-129713 is claimed by the vendor and CISA, not shown publicly. Grade it as claimed. [254f31cd6a1c6527]

## Sources
- 53069937df157c21: https://www.bleepingcomputer.com/news/security/hackers-disrupt-refrigeration-systems-at-european-supermarkets/
- 324db880e2c47ea3: https://www.bleepingcomputer.com/news/security/cyberattack-disrupts-blood-storage-refrigeration-systems-in-france/
- 254f31cd6a1c6527: https://www.infosecurity-magazine.com/news/cisa-alert-danfoss-critical-flaw/
- 451f3a785e324bf1: https://thehackernews.com/2026/11/hackers-exploit-10-vulnerabilities.html
