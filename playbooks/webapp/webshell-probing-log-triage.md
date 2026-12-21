---
agent: webapp
version: 1
updated: '2026-12-15'
last_confirmed: '2026-12-15'
sources: 1
claims: 8
single_source_claims: 7
uncited_claims: 1
confidence: low
from_proposal: 20261129-131327.json
---

# Triage of Webshell-Probing Traffic (Known-CVE Post-Exploitation Paths)

Scanners request known webshell paths across many products from one IP to find servers that are already compromised or newly exploitable. A honeypot saw probing for SAP NetWeaver webshells after CVE-2025-31324 (an unauthenticated file upload, CVSS 10.0), mixed with SharePoint, Joomla, Samsung MagicInfo and WhatsUp Gold paths [dcde3d2c46f168c1]. One source.

## Investigation path (logs/honeypot)

1. Spot the new path (e.g. `/irj/servlet_jsp/irj/root/ant.jsp`) [dcde3d2c46f168c1]
2. Pull **every** URL requested by that source IP (34 in the case) [dcde3d2c46f168c1]
3. Group the paths by product prefix (SAP `/irj/`, SharePoint `/_layouts/`, Joomla `option=com_*`) to see which platforms are targeted [dcde3d2c46f168c1]
4. Match the platform-specific paths to CVEs and vendor advisories. `/irj/servlet_jsp/irj/root/` is the CVE-2025-31324 webshell drop location [dcde3d2c46f168c1]
5. Note the reused filenames (`ant.jsp/.aspx/.php`) and typos (`upload.apsx`) as tooling fingerprints [dcde3d2c46f168c1]

## Bug-bounty use

- On an in-scope SAP NetWeaver asset, report exposure with version/advisory evidence and stop there. Do not upload files or probe for other people's webshells. Touching an existing webshell is accessing a compromised system: report it immediately.

## Detection ideas

- POSTs to `/irj/servlet_jsp/irj/root/` from external unauthenticated sources, and GETs of `*.jsp/.aspx/.php` there. Baseline the legitimate JSPs first [dcde3d2c46f168c1]
- One IP requesting several `ant.*` or webshell paths across directories within an hour [dcde3d2c46f168c1]

## Sources

- [dcde3d2c46f168c1](https://isc.sans.edu/diary/rss/33502)
