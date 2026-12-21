---
agent: hunter
version: 1
updated: '2026-12-15'
last_confirmed: '2026-12-15'
sources: 1
claims: 29
single_source_claims: 28
uncited_claims: 1
confidence: low
from_proposal: 20261205-164427.json
---

# Email phishing trend analysis, auth-override delivery, SVG/CAPTCHA-gated lures, QR and device-code phishing

## When it applies
- Reading a vendor email-threat landscape report and turning it into tenant hunts [42dccc485f1f6ef5].
- Investigating a spike in phishing across your mail tenant: find the campaign, delivery method and payload [42dccc485f1f6ef5].
- Spoofed business-service mail (DocuSign, Adobe, SurveyMonkey) reaching inboxes despite failed SPF/DKIM/DMARC [42dccc485f1f6ef5].

## How the report was built (reusable method)
1. Aggregate detections per month and look for spikes (Sep 2026: 3B, +41% vs Aug) [42dccc485f1f6ef5].
2. Classify by delivery method: QR fell 67% vs Q2, but QR codes embedded in the email body tripled to 12%; CAPTCHA-gated phishing rebounded, driven by SVG attachments (49–65% of CAPTCHA-gated) [42dccc485f1f6ef5].
3. For spoofed business-service domains, join authentication results with delivery action: 63% delivered in September because of tenant/user overrides; DocuSign was most spoofed (29%) [42dccc485f1f6ef5].
4. Payload objective: 94–96% of attachment attacks aimed at credential theft [42dccc485f1f6ef5].
5. Pivot each daily spike to its sender and walk the chain (attachment → URL/QR → landing → payload) [42dccc485f1f6ef5].

## Triage signals
- Delivered + auth fail/softfail from high-value brand domains [42dccc485f1f6ef5].
- Personalised Word attachments (salary review / compensation) with a QR code leading to a device-code page impersonating OneDrive - MFA bypass via token theft [42dccc485f1f6ef5].
- RAR attachments with double extensions (`.pdf.uu` holding `.pdf.js`; `.xml.001` holding `.xml.exe`) → JS downloader fetching a PowerShell stage from Firebase Storage → Agent Tesla [42dccc485f1f6ef5].
- SVG attachment bursts from one sender [42dccc485f1f6ef5].
- Teams vishing: attackers moved from help-desk display names (17% in July) to ordinary personal names (88% in Sep) with IT-support pretexts [42dccc485f1f6ef5].

## Investigation path
1. Monthly/daily volume by sender, attachment type and verdict; mark spikes [42dccc485f1f6ef5].
2. For each spike, pivot on sender → recipients/org count → attachment names/types → URLs (EmailEvents, EmailAttachmentInfo, EmailUrlInfo) [42dccc485f1f6ef5].
3. Detonate or extract: QR decode, archive extraction, JS/PowerShell deobfuscation [42dccc485f1f6ef5].
4. Device-code chain: check Entra sign-ins with device-code grant for recipients after delivery; the initiating IP usually differs from the user's normal IP (threat specialist's note) [42dccc485f1f6ef5].
5. Audit tenant and user allow-lists / transport rules that let auth-failing mail through - the root cause of the 63% [42dccc485f1f6ef5].

## Detection ideas
- **Auth-fail but delivered (KQL, reconstructed)**: cheapest, clear yes/no; start here. Then review override reasons [42dccc485f1f6ef5].
```kql
let brands = dynamic(["docusign.com","docusign.net","adobe.com","surveymonkey.com","barracuda.com"]);
EmailEvents
| where Timestamp > ago(30d)
| where SenderFromDomain in (brands)
| where AuthenticationDetails has_any ("fail", "softfail")
| where DeliveryAction == "Delivered"
| summarize count() by SenderFromDomain, OrgLevelPolicy, UserLevelPolicy, DeliveryLocation
```
- **Document-named scripts/executables (KQL, reconstructed)**: FP from automation; baseline legitimate .uu/.001 use. Breaks with different inner names - broader variant: any archive whose inner file has executable extension after a document extension [42dccc485f1f6ef5].
```kql
EmailAttachmentInfo
| where FileName matches regex @"(?i)\.(pdf|xml|docx?|xlsx?)\.(js|exe|ps1|vbs|uu|001)$"
| join kind=inner EmailEvents on NetworkMessageId
| project Timestamp, SenderFromAddress, RecipientEmailAddress, FileName, DeliveryAction
```
- **SVG burst per sender** (>N/hour, tune for design/marketing teams) [42dccc485f1f6ef5].
- **Device-code follow-through (KQL, reconstructed)**: device-code sign-in by a user within 2 h of receiving an external message with a doc attachment; check field names against your schema [42dccc485f1f6ef5].
```kql
let recips = EmailEvents | where Timestamp > ago(7d) and DeliveryAction == "Delivered" and AttachmentCount > 0 | project RecipientEmailAddress, MailTime=Timestamp;
AADSignInEventsBeta
| where Timestamp > ago(7d)
| where AuthenticationProtocol =~ "deviceCode"
| join kind=inner recips on $left.AccountUpn == $right.RecipientEmailAddress
| where Timestamp between (MailTime .. MailTime + 2h)
```
- **QR in attachments**: requires sandbox QR decoding; prioritise HR/finance themes [42dccc485f1f6ef5].
- **Teams first-contact external with IT pretext**: personal-name display names alone are too noisy; combine with first contact and support language [42dccc485f1f6ef5].

## Pitfalls
- Sender-address KQL from the report is campaign-specific; IOCs stay in the expiring store [42dccc485f1f6ef5].
- The real fix for override delivery is configuration, not detection [42dccc485f1f6ef5].
- QR codes push the URL to unmanaged phones, outside gateway URL analysis and endpoint controls [42dccc485f1f6ef5].
- Vendor-wide percentages are Microsoft telemetry (one source); your tenant mix may differ [42dccc485f1f6ef5].
- Related playbook: Teams helpdesk impersonation → Quick Assist (teams-quick-assist-social-engineering-dll-sideload.md).

## Sources
- 42dccc485f1f6ef5-hunter: https://www.microsoft.com/en-us/security/blog/2026/11/05/email-threat-landscape-q3-2026-trends-and-insights/
