---
agent: threat
version: 1
updated: '2026-12-15'
last_confirmed: '2026-12-15'
sources: 1
claims: 33
single_source_claims: 29
uncited_claims: 4
confidence: low
from_proposal: 20261205-163503.json
---

# Vishing to AitM cloud account takeover, bulk SaaS exfiltration and pure-data extortion (Com-affiliated clusters, Doko's Panel)

## When it applies
- Employees called by "IT support" about authentication problems and sent to an org-tailored login page, followed by cloud data theft and extortion without encryption. [da2703c97fc2d132]
- Unit 42 tracked waves since August 2026 against financial services, healthcare, legal, construction, high-tech, transport, manufacturing, pharma, insurance and real estate in the US, UK and Australia, across seven Com-affiliated clusters (Bling Libra/ShinyHunters, CL-CRI-1116, 1147, 1182, 1192 (overlaps UNC6671), 1264, 1274). [da2703c97fc2d132]
- Related endpoint variant (Teams/Quick Assist → AD CS): see social-engineering-remote-access-ad-cs-abuse.md.

## Triage signals
- Sign-in through an AitM proxy, then a new MFA method registered within minutes of the sign-in. [da2703c97fc2d132]
- The same MFA device name registered on several accounts (CL-CRI-1264 reused one "Pixel 10a" device). [da2703c97fc2d132]
- Sign-ins from residential proxies and commercial VPNs, sometimes layered (VPN ASN in front of residential ranges). [da2703c97fc2d132]
- Non-interactive, high-volume Graph API pulls of mailboxes, OneDrive and SharePoint (Python scripts; CL-CRI-1274 used the Graph SDK); stolen sessions also used against Salesforce, DocuSign, Slack. [da2703c97fc2d132]
- New consent to unapproved OAuth apps; mailbox rules that hide security alerts. [da2703c97fc2d132]
- Teams messages or emails from compromised internal accounts claiming data theft and linking to a Tor negotiation site. [da2703c97fc2d132]
- A Chrome extension named "Google Chrome" loaded in Developer Mode (CL-CRI-1192). [da2703c97fc2d132]

## Investigation path
1. **Start from the IR/customer cases and pin the shared initial access pattern** (IT-staff vishing to a personalised page, on workstations and personal phones). Interview the called employees for caller ID, script and the URL they were given. [da2703c97fc2d132]
2. **Capture and fingerprint the phishing page.** Doko's Panel AitM kit relays credentials, MFA approvals and session tokens in real time. Lures use one "apex" domain per target impersonating the SSO portal, IT support page or a passkey-setup service. Hunt new registrations combining the victim's brand with sso/support/passkey terms; urlscan and certificate transparency for the brand. [da2703c97fc2d132]
3. **Pivot from MFA enrollment events.** Join successful sign-ins to "Add registered credential" within 10 minutes (tighten to 3-5 minutes to cut noise); then group registrations by device name across accounts to cluster victims and operators. [da2703c97fc2d132]
4. **Audit persistence:** OAuth grants (Mail.Read/Files.Read scopes) to unapproved apps, cloud temporary credentials, mailbox rules. [da2703c97fc2d132]
5. **Quantify exfiltration:** Graph download/MailItemsAccessed counts per account/IP/hour (>100 events or >1 GB per hour as a starting threshold), plus other SaaS session logs. [da2703c97fc2d132]
6. **Reverse any browser extension.** CL-CRI-1192's extension: global keylogging, storage/cookie theft for Microsoft and Google accounts, QR-code capture for MFA tokens, webcam streaming, C2 through Chrome DevTools Protocol (look for debugger API use and DevTools port activity, not just HTTP C2). [da2703c97fc2d132]
7. **Trace the extortion workflow** through Teams and mail logs (sender accounts, recipients, Tor URLs). [da2703c97fc2d132]
8. **Cluster across incidents** on kit, device names, extension, exfil tooling and extortion site. Shared kit alone does not merge clusters: Unit 42 keeps seven separate clusters that share Doko's Panel. [da2703c97fc2d132]
9. **Watch the service market.** The Doko's Panel operator recruits "experienced callers" with fluent English on Telegram, promising six-to-seven-figure weekly returns (via Push Security reporting): vishing-as-a-service, distinct from kit sellers. [da2703c97fc2d132]

## Detection ideas
- Sign-in → MFA method registration by the same user within minutes, from a proxy/VPN IP. [da2703c97fc2d132]
- Same MFA device display name across >1 account. [da2703c97fc2d132]
- OAuth consent to apps with mail/file read scopes outside an allowlist. [da2703c97fc2d132]
- Graph bulk access spikes per account/IP/hour. [da2703c97fc2d132]
- Teams messages containing .onion/Tor/extortion keywords. [da2703c97fc2d132]
- Chrome/Edge with --load-extension or Developer Mode, extensions named after legitimate products requesting debugger, webRequest, storage and camera permissions. [da2703c97fc2d132]

## Pitfalls
- Impossible-travel alerts miss residential-proxy logins; correlate with MFA enrollment and OAuth grants in the same session. [da2703c97fc2d132]
- Single-domain-per-target infrastructure means feed blocking catches little; brand-based monitoring works better. [da2703c97fc2d132]
- Cluster names (Bling Libra = ShinyHunters, CL-CRI-1192 = UNC6671) are vendor mappings, not proven equivalences. [da2703c97fc2d132]
- Sector mix shifts month to month (finance ~2x healthcare in August, reversed in September); don't scope by sector. [da2703c97fc2d132]
- Source is a news summary of Unit 42; get the primary report for kit HTML markers and extension samples. [da2703c97fc2d132]

## Open questions
- HTML/network markers that distinguish Doko's Panel pages; registrar/NS patterns of apex domains.
- Public samples of the CL-CRI-1192 extension; OAuth app IDs commonly granted.
- Caller-ID spoofing/VoIP providers used; do paying victims avoid publication?

## Sources
- da2703c97fc2d132-threat: https://thehackernews.com/2026/11/com-affiliated-hackers-hijack-cloud.html
