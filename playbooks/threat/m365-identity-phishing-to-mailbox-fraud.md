---
agent: threat
version: 1
updated: '2026-12-15'
last_confirmed: '2026-12-15'
sources: 3
claims: 34
single_source_claims: 31
uncited_claims: 3
confidence: medium
from_proposal: 20261129-123547.json
---

# M365 identity phishing (outage lures, device-code token theft) and mailbox compromise to payment fraud

## When it applies
- A large service outage (M365, AWS, Google Workspace) followed by "service health" emails. [7c48bf6f44388340]
- Suspected OAuth token theft through the device authorization grant: MFA bypassed with no password capture. [ffca5cd1cf67d085]
- Fraudulent refunds or payments sent from a shared business mailbox (reservations@, billing@), especially in hospitality or customer-service settings. [a66209dc2cc42578]

## Triage signals
- Outage lures: subjects shaped like `Outage – <random token>`, display names made of a three-character org-style prefix plus "Outage Notification"/"Service Health", 24-hour "your mail will be deleted" urgency, hidden fake conversation threads padding the body to evade filters, and recipient-specific tracking URLs. [7c48bf6f44388340]
- Device-code phishing: sign-ins with `AuthenticationProtocol == deviceCode`, then Office-app tokens used against Azure Resource Manager. A new Entra device with a default machine name appears within hours. [ffca5cd1cf67d085]
- Lures themed as construction RFPs, DocuSign or voicemail; or a Teams meeting invite after days or weeks of WhatsApp/Signal rapport-building by someone impersonating a prominent person (Storm-2372). [ffca5cd1cf67d085]
- Refund requests matching the house template but going to new payout accounts, shortly after an unsolicited "booking inquiry". [a66209dc2cc42578]

## Investigation path
### A. Event-themed credential phishing
1. As soon as a major outage starts, hunt mail telemetry for the following 24–48 h. Microsoft found the Nov 13, 2024 22-hour-outage campaign this way. [7c48bf6f44388340]
2. Cluster on four fields: subject pattern (allow hyphen, en-dash and em-dash, i.e. `\s*[-–—]\s*`), display-name regex, sender domains (look for lookalike "tailored" domains), and the landing domain. Join `EmailEvents` to `EmailUrlInfo` and `UrlClickEvents` on `NetworkMessageId` to get the clickers. [7c48bf6f44388340]
3. Unwind the link-tracking hop to the landing page. Landing pages rotate more slowly than senders, so block and pivot on landing pages and tracking parameter patterns. [7c48bf6f44388340]
4. Rule out payloads (no executables, archives, QR codes or attachments) to confirm the goal is credential theft. Then check proxy and browser evidence for clickers. [7c48bf6f44388340]
5. Finding no capture is a gap, not a clean result: recheck sign-in logs 7–14 days later for delayed use. [7c48bf6f44388340]

### B. Device-code phishing
1. Correlate across customers or tenants in telemetry. Huntress used this to see one EvilTokens PhaaS campaign hitting 344 organisations (US, CA, AU, NZ, DE) from March 2, 2026. [ffca5cd1cf67d085]
2. Trace the redirect chain hop by hop (`curl -L`, logging headers and hosting at each step): compromised site, then security-vendor URL rewriter, then Cloudflare Workers, then the harvester. [ffca5cd1cf67d085]
3. Fingerprint the harvester's hosting. EvilTokens used Railway.com because its clean IP reputation slips past Microsoft risk scoring. Pivot on the PaaS ASN (Railway, Heroku, Vercel) to cluster. [ffca5cd1cf67d085]
4. Attribute to a kit (EvilTokens; similar capability in Kali365) by TTP correlation, which is code/behaviour-grade evidence, not proof of operator. Look for panel advertisements or leaks. [ffca5cd1cf67d085]
5. Post-compromise checks:
   - AuditLogs operations `Device created`, `Add device`, `Add registered owner to device` within less than 6 h of the device-code sign-in;
   - correlate `SessionId` and `UniqueTokenIdentifier` across sign-ins to follow the token.
   [ffca5cd1cf67d085]
6. Check whether Conditional Access is actually enforced to block device-code flow (allowing for the Device Registration Service exception). About 25% of organisations with CA licences don't configure it. [ffca5cd1cf67d085]

### C. Mailbox compromise to refund fraud
1. Start from the initial-access email. Here it was a socially engineered booking inquiry, which works because staff must engage with strangers. [a66209dc2cc42578]
2. Look for a quiet observation period: the attacker read genuine refund threads to learn format, approvers and timing before acting. Pull mailbox audit logs and shared-inbox IP/device access for that window. [a66209dc2cc42578]
3. From each fraudulent refund, pivot on (a) when that address first made contact, (b) inbox access logs around it, and (c) the payout account details, to cluster incidents and mule accounts. [a66209dc2cc42578]
4. Map who owns which control: email security, payment approval and IR may be split across owner, operator and brand. Confirm which logs exist before assuming you have them. [a66209dc2cc42578]

## Detection ideas
- Mail: subject regex, display-name regex, non-Microsoft sender, external link, and urgency language. [7c48bf6f44388340]
- Sign-in: deviceCode protocol combined with Office app to ARM resource. Volume and geographic-spread baselines of device-code attempts per tenant. [ffca5cd1cf67d085]
- Device-code authorisation flows sourced from PaaS ranges, followed by fast multi-service token use. [ffca5cd1cf67d085]
- Shared mailbox: new sender with no booking history, followed within 72 h by a refund request, especially to a payment destination that differs from the original. [a66209dc2cc42578]

## Pitfalls
- "Don't click links" training fails where engaging strangers is the job. Use out-of-band callback or second-role approval for refunds instead. [a66209dc2cc42578]
- Microsoft saw no credential capture in the outage campaign. That does not mean harmless; collection may happen on a backend Microsoft cannot see. [7c48bf6f44388340]
- PhaaS spreads device-code phishing to low-skill actors, so the technique alone does not point to Storm-2372. [ffca5cd1cf67d085]

## Open questions
- EvilTokens/Kali365 pricing and backend overlap; what monetisation followed the token theft? [ffca5cd1cf67d085]
- Which kit generated the outage-lure tracking URLs; registration pattern of the sender domains? [7c48bf6f44388340]
- Refund-fraud dwell time and payout rails (mules, prepaid cards, crypto). [a66209dc2cc42578]

## Sources
- 7c48bf6f44388340-threat: https://www.infosecurity-magazine.com/news/microsoft-phishing-service-outage/
- ffca5cd1cf67d085-threat: https://www.huntress.com/blog/tradecraft-tuesday-device-code-phishing-explained
- a66209dc2cc42578-threat: https://www.schneier.com/blog/archives/2026/11/usable-security-at-luxury-hotels.html
