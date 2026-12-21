---
agent: hunter
version: 1
updated: '2026-12-15'
last_confirmed: '2026-12-15'
sources: 1
claims: 26
single_source_claims: 18
uncited_claims: 8
confidence: low
from_proposal: 20261205-163900.json
---

# Microsoft 365 device-code phishing kits, trojanized AI installers, and sandbox-history pivoting

## When it applies
- Phishing that abuses the OAuth device-code flow, so the victim signs in to Microsoft for the attacker. No password is stolen and MFA isn't bypassed. Seen with the SkyW4lker, GeorgeGinx and Mir0Auth kits, Oct 2026 [e5838da8e52e7046].
- Lures [e5838da8e52e7046]:
  - Contracts, invoices and event invites.
  - Adobe Shared Links redirecting to device-login pages (GeorgeGinx).
  - A PDF leading to fake DocuSign pages with a hidden device-code request (Mir0Auth).
- Related in the same report [e5838da8e52e7046]:
  - A fake Claude installer that runs the real installer while stealing browser session cookies.
  - WKLP, Python malware disguised as MoUsoCoreWorker.exe that adds Defender exclusions and firewall rules.
- Source is a vendor-sponsored roundup on secondary news (medium confidence) [e5838da8e52e7046].

## How the author expanded scope (the reusable part)
1. Started from one phishing URL in a sandbox and opened its related-analyses history. It led to 618 related runs since June (46% in the US) and a technical link to the Gabagool kit [e5838da8e52e7046].
2. Pivoted on the session's IP in TI lookup to find related URLs across sectors and regions [e5838da8e52e7046].
3. Inspected DOM changes and HTTP requests in the browser to rebuild the redirect chain. That revealed the PhaaS admin panel on the attack server [e5838da8e52e7046].

Lesson: one URL plus its sandbox history and shared-IP pivots shows the kit's whole footprint. Do this before writing detections.

## Investigation path
1. Entra sign-in logs: list device-code sign-ins (authentication protocol deviceCode) over 90 days. This needs P1+ logging [e5838da8e52e7046].
2. For each, check the time, the location versus the user's normal, and what the token reached afterwards [e5838da8e52e7046].
3. Join with email URL clicks or proxy visits to adobe.com/link, docusign-like pages or PDFs in the 2–30 minutes before [e5838da8e52e7046].
4. Revoke refresh tokens and sessions. Consider a Conditional Access policy blocking the device-code flow except for named device or app populations [e5838da8e52e7046].
5. Fake installers: on hosts that ran an AI-app installer from a non-vendor domain, look for writes or reads of browser cookie stores within 60 s [e5838da8e52e7046].

## Detection ideas
- Device-code sign-ins outside the baseline (KQL, reconstructed) [e5838da8e52e7046]:
```kql
SigninLogs
| where AuthenticationProtocol =~ "deviceCode"
| summarize n=count(), Locs=make_set(Location), Apps=make_set(AppDisplayName) by UserPrincipalName, bin(TimeGenerated, 1d)
```
  - Baseline the legitimate users first (meeting-room devices, CLI tools, IoT).
  - What breaks it: authentication during business hours from expected locations. The email/proxy join makes up for that.
- Proxy rule: a trusted file-share link (Adobe, DocuSign, Drive), then microsoft.com/devicelogin from the same source within 2 minutes [e5838da8e52e7046].
- Defender tampering: PowerShell running Add-MpPreference/Set-MpPreference with Exclusion* or DisableRealtimeMonitoring. Verify Tamper Protection is on [e5838da8e52e7046].
  - What breaks it: registry, WMI or GPO changes. Add Defender config-change events.
- A process named MoUsoCoreWorker.exe that is really python, or runs outside System32 [e5838da8e52e7046].

## Pitfalls
- Domain reputation fails because every hop is a trusted platform. Correlate in time instead [e5838da8e52e7046].
- Device-code tokens survive password resets until you revoke them [e5838da8e52e7046].

## Sources
- e5838da8e52e7046-hunter: https://thehackernews.com/2026/11/5-active-cyber-threats-that-put-us.html
