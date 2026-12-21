---
agent: threat
version: 1
updated: '2026-12-15'
last_confirmed: '2026-12-15'
sources: 1
claims: 50
single_source_claims: 31
uncited_claims: 19
confidence: low
from_proposal: 20261119-055109.json
---

# QR code phishing, CAPTCHA-gated attacks, and device code authentication bypass

## When it applies
- Phishing campaigns delivering QR codes in email attachments (Word documents, PDFs) or embedded directly in email body HTML.
- Device code phishing targeting Microsoft 365, Azure, or other OAuth-enabled services where attackers pre-request authentication codes and redirect victims to legitimate sign-in pages.
- CAPTCHA-gated phishing using SVG, HTML, or PDF attachments that present challenges before revealing credential harvesting pages.
- Email spoofing campaigns that pass SPF/DKIM/DMARC but bypass detection via tenant/user-level security overrides.
- Investigation of phishing trends showing format shifts (PDF → SVG, attached QR → embedded QR).

## Triage signals
- Email attachments (Word documents, PDFs) containing embedded QR codes, especially with themes like salary reviews, HR notices, document sharing, or authentication requests. [42dccc485f1f6ef5]
- QR codes that decode to URLs containing authentication-related keywords: login, signin, devicelogin, oauth, authenticate, verify. [42dccc485f1f6ef5]
- Emails that fail SPF/DKIM/DMARC authentication but are delivered due to tenant/user-level security overrides or allow-list rules. [42dccc485f1f6ef5]
- SVG attachments in phishing emails, especially when volume surges (sixfold increase observed August 2026). [42dccc485f1f6ef5]
- Attachments containing CAPTCHA elements (challenges, verification prompts) that gate access to credential harvesting pages. [42dccc485f1f6ef5]
- Landing pages that display a device authentication code and redirect to microsoft.com/devicelogin (or equivalent OAuth device code endpoints) within a short time window. [42dccc485f1f6ef5]
- Spoofed sender domains impersonating business services: DocuSign, Adobe, SurveyMonkey, Barracuda, or organization-specific branding. [42dccc485f1f6ef5]

## Investigation path
1. **When investigating suspected phishing emails, check authentication status AND delivery overrides together.** Query email security logs for messages that failed SPF/DKIM/DMARC AND were delivered. In Q3 2026, 63% of spoofed business service messages bypassed detection via tenant/user-level overrides despite failing authentication. Filter by known business service sender domains (DocuSign, Adobe, SurveyMonkey, Barracuda) to identify high-confidence spoofing attempts. [42dccc485f1f6ef5]

2. **Extract and decode QR codes from email attachments and body HTML.** Use OCR tools or QR decoding libraries to extract QR code content from images embedded in Word documents, PDFs, or email body HTML. Check for shifts in delivery format: in Q3 2026, PDF-embedded QR codes dropped from 78% to 61% while email-embedded QR codes tripled. Track the destination URLs and categorize by purpose (authentication, document sharing, payment). [42dccc485f1f6ef5]

3. **Analyze QR code destination URLs for device code phishing patterns.** When QR codes decode to URLs containing 'devicelogin', 'oauth', or authentication keywords, visit the landing page (safely) and observe the flow. Device code phishing pages pre-request authentication codes from the legitimate service (e.g., microsoft.com/devicelogin), embed the code in the page with a countdown timer, then redirect the victim to the legitimate authentication endpoint. The victim's successful sign-in transfers the session token to the attacker without exposing the password or re-triggering MFA. [42dccc485f1f6ef5]

4. **Reconstruct the attacker infrastructure for QR code phishing campaigns.** Pull email headers to identify sender infrastructure (SMTP servers, cloud email services like Amazon SES). For the August 2026 legal sector campaign, emails originated from smtp@wekash.net via Amazon SES and hosted the device code phishing page on splace.co.za. Pivot on sender domains, hosting infrastructure, and SSL certificates to cluster related campaigns. [42dccc485f1f6ef5]

5. **Hunt for CAPTCHA-gated phishing by attachment type and volume trends.** Query email security logs for attachments containing CAPTCHA elements. Track volume by file type (HTML, PDF, SVG) over time to detect format shifts. In Q3 2026, CAPTCHA-gated phishing doubled to 3.1M messages by September, with SVG attachments surging sixfold in August to 65% of CAPTCHA attacks. Actors view SVG as effective for bypassing detection, so monitor for surges in this format. [42dccc485f1f6ef5]

6. **Analyze attachment payloads to distinguish credential phishing from malware delivery.** Sandbox detonate attachments or analyze landing pages to determine final action. In Q3 2026, 94-96% of payloads led to credential phishing rather than malware installation. When you encounter HTML, PDF, or SVG attachments, prioritize hunting for credential harvesting pages over malware samples unless behavioral analysis indicates code execution. [42dccc485f1f6ef5]

7. **For device code phishing incidents, identify compromised accounts and revoke sessions.** Query authentication logs for successful device code authentications from suspicious source IPs or geographic locations that don't match the victim's normal patterns. Device code phishing bypasses password exposure and MFA re-prompts, so treat any successful authentication via this method during a known campaign window as high-confidence compromise. Revoke sessions, reset passwords, and enforce re-authentication. [42dccc485f1f6ef5]

8. **Audit security override policies and allow-lists that enable authentication bypass delivery.** When messages that fail SPF/DKIM/DMARC are delivered at scale (63% of spoofed messages in one campaign), the override policies are a defensive gap. Review tenant-level and user-level override rules, especially for business service sender domains that are frequently spoofed. Remove or tighten rules that allow delivery despite authentication failures unless there is a documented business justification. [42dccc485f1f6ef5]

9. **Track phishing-as-a-service platform disruptions by monitoring message volume over 4-6 months.** When law enforcement or vendors disrupt PhaaS platforms, measure sustained impact by tracking message volume attributed to that platform's infrastructure. For Tycoon2FA, messages dropped 99.8% from 8.9M in February 2026 to 21K in July, demonstrating sustained (but not complete) disruption. Use platform fingerprinting (infrastructure patterns, templates, TTPs) to attribute messages and assess whether remnants or successors emerge. [42dccc485f1f6ef5]

10. **Correlate multi-channel phishing attempts (email + Teams/collaboration platforms).** When investigating phishing campaigns, check for parallel activity on Microsoft Teams, Slack, or other collaboration platforms. In Q3 2026, 141K malicious Teams call attempts used IT support or personal display names to establish trust before requesting remote access. Correlate email campaign timing with Teams interaction attempts to identify multi-channel actor activity. [42dccc485f1f6ef5]

## Detection ideas
- Alert on emails that fail SPF/DKIM/DMARC authentication AND match known business service sender domains (DocuSign, Adobe, SurveyMonkey, Barracuda) AND have tenant/user-level overrides applied that result in delivery. [42dccc485f1f6ef5]
- Flag Word documents or PDFs containing embedded QR codes that decode to URLs with authentication-related keywords (login, signin, devicelogin, oauth, authenticate). [42dccc485f1f6ef5]
- Detect device code phishing by monitoring for web pages that display a device authentication code and redirect to microsoft.com/devicelogin (or equivalent OAuth device code endpoints) within a short time window, especially when hosted on non-Microsoft infrastructure. [42dccc485f1f6ef5]
- Alert on SVG attachments in emails, especially when volume surges month-over-month. Track attachment type distribution (PDF, HTML, SVG) to detect format shifts before they peak. [42dccc485f1f6ef5]
- Flag attachments containing CAPTCHA elements (challenges, verification prompts) that gate access to credential harvesting pages. Correlate with attachment type to identify dominant formats (SVG vs HTML vs PDF). [42dccc485f1f6ef5]
- Monitor authentication logs for successful device code authentications (OAuth device flow) from geographic locations or source IPs that don't match the victim's normal patterns, especially during known phishing campaign windows. [42dccc485f1f6ef5]
- Track email delivery despite authentication failure as a success metric: query for messages that failed SPF/DKIM/DMARC but were delivered, then pivot on override rules to find policy gaps. [42dccc485f1f6ef5]

## Response checks
- Immediately revoke sessions and reset passwords for accounts compromised via device code phishing. The authentication flow bypasses password exposure and MFA, so treat any successful device code authentication during a campaign window as compromise.
- Audit and tighten tenant-level and user-level security override policies that allow delivery of emails failing SPF/DKIM/DMARC. Remove overrides for business service sender domains unless there is documented business justification.
- When QR code phishing campaigns are detected, notify users via security awareness training about the specific lure themes (salary reviews, HR notices) and instruct them to verify requests via out-of-band channels before scanning QR codes.
- Block or quarantine emails containing embedded QR codes when the destination URL contains authentication keywords (login, devicelogin, oauth), unless there is a legitimate business use case.
- For CAPTCHA-gated phishing, enhance email gateway detection to flag attachments with CAPTCHA elements, especially SVG files. Update sandbox detonation rules to interact with CAPTCHA challenges and analyze the post-challenge landing page.
- When device code phishing landing pages are identified, immediately submit takedown requests to hosting providers and SSL certificate authorities. Device code phishing pages are short-lived; fast takedown reduces victim exposure.
- Review authentication logs for device code flow usage patterns in your environment. If device code authentication is not required for your organization's use cases, consider blocking or alerting on all device code authentication attempts as anomalous.

## Pitfalls
- QR codes embedded in email body HTML (not attachments) are harder to detect and tripled in volume during Q3 2026, but remained a minor delivery method (12% of QR code phishing). Don't focus exclusively on attachment-based QR codes; parse email body HTML separately. [42dccc485f1f6ef5]
- Device code phishing redirects to legitimate authentication endpoints (microsoft.com/devicelogin), so URL reputation or domain blocking alone won't stop the attack. Focus on detecting the pre-request step (attacker page displaying the code) and the authentication timing pattern. [42dccc485f1f6ef5]
- SVG attachments surged sixfold in August 2026 and accounted for 65% of CAPTCHA-gated attacks, but standard email gateways may not parse SVG files for embedded URLs or scripts. Ensure your detection stack can analyze SVG content. [42dccc485f1f6ef5]
- Override policies that allow delivery despite SPF/DKIM/DMARC failures are often created for legitimate business reasons (third-party email services, legacy partners). When auditing overrides, document the business justification and assess risk vs. operational impact before removal. [42dccc485f1f6ef5]
- Phishing-as-a-service disruptions (like Tycoon2FA's 99.8% volume drop) show sustained impact but not complete elimination. Remnants or successor platforms may emerge under different infrastructure; track by TTPs and templates, not only by infrastructure fingerprints. [42dccc485f1f6ef5]
- The 94-96% credential phishing vs. malware payload ratio is specific to Q3 2026 Microsoft telemetry. In your environment, the ratio may differ based on targeting and actor mix. Sandbox detonate attachments to confirm local payload distribution. [42dccc485f1f6ef5]
- Multi-channel phishing (email + Teams/Slack) requires correlation across security tools. Email gateway logs alone won't show Teams interaction attempts; integrate collaboration platform telemetry into your hunting workflow. [42dccc485f1f6ef5]

## Open questions
- What specific tenant/user-level override policies were most commonly exploited to deliver spoofed business service emails in Q3 2026?
- How long did the device code phishing tokens remain valid after being generated in the August 2026 legal sector campaign, and were there patterns in attacker collection times?
- What technical or behavioral differences exist between SVG-based CAPTCHA-gated phishing and earlier HTML/PDF-based variants that explain the sixfold surge?
- What authentication methods or account types were most frequently compromised via device code phishing in the August 2026 campaign?
- What percentage of Tycoon2FA's infrastructure remains operational or has been reconstituted under different identities after the March 2026 disruption?
- Are there patterns in device code phishing campaigns that allow prediction of next-wave targets based on previous lure themes or sender infrastructure?
- What is the average time between QR code phishing page deployment and takedown, and how does this compare to traditional phishing page lifespans?

## Sources
- 42dccc485f1f6ef5-threat: https://www.microsoft.com/en-us/security/blog/2026/11/05/email-threat-landscape-q3-2026-trends-and-insights/