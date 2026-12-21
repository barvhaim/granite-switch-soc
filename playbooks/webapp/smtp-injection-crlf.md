---
agent: webapp
version: 1
updated: '2026-12-15'
last_confirmed: '2026-12-15'
sources: 1
claims: 60
single_source_claims: 25
uncited_claims: 35
confidence: low
from_proposal: 20261114-085230.json
---

# SMTP Injection via CRLF in Email Configuration Features

Email routing, compliance, and configuration features in enterprise platforms (Google Workspace, Microsoft 365, Exchange) may allow CRLF injection in fields that map to SMTP headers, enabling header injection and From spoofing. When injected headers originate from the legitimate mail server infrastructure, they bypass DNS-based sender authentication (SPF, DKIM, DMARC), making spoofed emails indistinguishable from legitimate ones.

## When this applies

- Email routing and compliance configuration in SaaS platforms (Gsuite/Workspace, Office 365, Exchange Online)
- Custom header addition features in email gateways
- Subject line prepend/append features in email policies
- Email footer and disclaimer injection systems
- Any email configuration field that becomes part of SMTP headers or message body
- Enterprise email systems with admin-configurable transformation rules

## Triage signals

- Admin console features for email routing, content compliance, or header manipulation
- Configuration fields for custom headers, subject prefixes, footers, or disclaimers
- Email policy settings accepting freeform text
- Subject line modification features (prepend, append, replace)
- APIs or UI forms that control email processing before delivery
- Features that apply transformations to all organizational email

## Investigation path

1. **Identify email configuration features** → Enumerate admin console settings for email routing, headers, subject modification *(via SaaS admin panel navigation, e.g., admin.google.com -> Apps -> Gmail -> Settings -> Routing)* [6b66c1f32979cd34-webapp]
2. **Map text input fields to SMTP components** → Determine which configuration fields become part of SMTP headers vs body *(via documentation review and test email inspection)* → Subject prepend/append, custom headers, footer text, disclaimer text [6b66c1f32979cd34-webapp]
3. **Test custom header field sanitization** → Attempt CRLF injection in custom header name and value fields *(via admin console or API)* → Check for forced prefixes (X-), newline blocking, or validation errors [6b66c1f32979cd34-webapp]
4. **Test subject modification field for CRLF** → Submit newline characters in subject prepend/append configuration *(via HTTP proxy to intercept and modify admin API requests)* → Test URL-encoded variations: `%0d%0a`, `\r\n`, literal newlines [6b66c1f32979cd34-webapp]
5. **Send test email through modified routing** → Trigger email delivery with the modified configuration active *(via sending email to account covered by the routing rule)* → Inspect raw email source (Show Original in Gmail, View Source in Outlook) [6b66c1f32979cd34-webapp]
6. **Analyze SMTP header structure in test email** → Check if injected CRLF breaks header boundaries *(via raw email inspection)* → Look for payload content appearing in subsequent headers or body section [6b66c1f32979cd34-webapp]
7. **Craft From header injection payload** → Create CRLF payload that injects arbitrary From header:
   ```
   Legitimate Subject Text\r\n
   From: admin@google.com\r\n
   Subject: Spoofed Email
   ```
8. **Verify spoofed From in rendered email** → Send email and check recipient's mail client *(via Gmail UI, Outlook UI)* → Confirm the spoofed From address displays as the apparent sender [6b66c1f32979cd34-webapp]
9. **Test DNS validation bypass** → Check email headers for SPF/DKIM/DMARC pass status *(via raw email inspection)* → Emails from legitimate infrastructure should pass all checks despite spoofed From [6b66c1f32979cd34-webapp]

## Common vulnerable patterns

- **Inconsistent validation**: Custom header fields sanitize CRLF but subject/footer fields don't [6b66c1f32979cd34-webapp]
- **Client-side-only checks**: Admin console UI blocks newlines but API accepts them [6b66c1f32979cd34-webapp]
- **Incomplete encoding**: URL-encoded CRLF bypasses literal newline filters
- **Pre-authentication processing**: Email transformation occurs before SMTP conversation, allowing header manipulation

## Proof of impact

- **From spoofing**: Demonstrate email from arbitrary sender address (CEO, admin, security team) [6b66c1f32979cd34-webapp]
- **DNS validation pass**: Show SPF/DKIM/DMARC pass in email headers proving indistinguishability from legitimate email [6b66c1f32979cd34-webapp]
- **Organizational scope**: Prove configuration applies to all organizational email, not just test accounts
- **Phishing potential**: Show how spoofed internal emails could be used for credential harvesting or social engineering
- **BCC injection**: Demonstrate silent copying of organizational emails to attacker address
- **Header manipulation**: Inject Reply-To, CC, or other headers to redirect communication

## Detection ideas

**For defenders:**

```heuristic
Monitor admin email routing configuration changes for patterns containing CRLF sequences (\r\n, %0d%0a, URL-encoded variations) in subject prepend/append, custom header values, footer text, or disclaimer fields. Alert on multi-line values in configuration fields that should be single-line.
```

```heuristic
Detect outbound emails with duplicate or conflicting From headers, or emails where the envelope sender (Return-Path) doesn't match the header From address in unexpected ways. Flag emails with multiple From headers as potential SMTP injection.
```

```heuristic
Alert on admin console API calls to email routing/compliance endpoints containing URL-encoded newline characters (%0d, %0a, %0d%0a) in text fields that become SMTP headers.
```

**For testing:**

1. Use HTTP proxy to intercept admin console API calls
2. Modify subject/header/footer parameters to include CRLF sequences
3. Send test email and inspect raw source for header injection
4. Check From header rendering in recipient's mail client
5. Verify DNS authentication status (SPF/DKIM/DMARC) in headers

## Pitfalls

- Testing on production email systems may disrupt organizational mail flow; coordinate with program
- Some email clients normalize or hide duplicate headers; check raw email source, not just UI rendering
- DNS authentication bypass (SPF/DKIM/DMARC pass) is critical to impact; document authentication status in report
- Not all CRLF injection leads to From spoofing; prove actual header manipulation beyond just newline insertion
- Programs may require demonstration against actual user accounts, not just sending to yourself
- Email systems may have multiple processing layers; injection may work in one configuration path but not others

## Related techniques

- HTTP Response Splitting (similar CRLF injection in HTTP headers)
- CSV injection in email export features
- Template injection in email footers/headers
- SMTP command injection (different from header injection)
- Email bombing/DoS via routing loops

## Takeaways

- When testing email configuration features, enumerate all text fields that map to SMTP components (subject, headers, footers, disclaimers) and test each separately for CRLF injection even if some are protected [6b66c1f32979cd34-webapp]
- If one input sanitizes newlines but another similar input doesn't, the sanitization is likely inconsistent across the codebase—map all similar fields [6b66c1f32979cd34-webapp]
- Use HTTP interception to bypass client-side validation when testing admin consoles, as server-side validation may be weaker or missing [6b66c1f32979cd34-webapp]
- For SMTP injection proof-of-concept, demonstrate header injection first (visible in raw email), then show practical impact with From spoofing that renders correctly in the mail client interface [6b66c1f32979cd34-webapp]
- Email routing and compliance features in enterprise SaaS (O365, Gsuite, Exchange) are high-value targets because they process all organizational email and run with elevated privileges [6b66c1f32979cd34-webapp]
- The security impact of SMTP injection from legitimate servers (Google, Microsoft) is much higher than from random servers because it bypasses DNS-based authentication (SPF/DKIM/DMARC) [6b66c1f32979cd34-webapp]
- When custom headers are properly restricted (X- prefix, sanitized), look for other header-like fields (Subject, Reply-To, CC, BCC) that might have different validation [6b66c1f32979cd34-webapp]

## Real-world cases

- Google Workspace (Gsuite) Email Routing (Google VRP): Custom subject prepend feature in admin console routing settings allowed CRLF injection via `\r\n` characters, enabling arbitrary SMTP header injection including spoofed From addresses. Custom header feature properly blocked CRLF with X- prefix enforcement, but subject field lacked validation. Spoofed emails from arbitrary @google.com addresses passed SPF/DKIM/DMARC because they originated from Google's legitimate mail servers. Impact: organization-wide From spoofing indistinguishable from legitimate email. [6b66c1f32979cd34-webapp]

## Open questions

- Were other Gsuite email configuration fields vulnerable to similar CRLF injection (footer text, header values, compliance rules)? [6b66c1f32979cd34-webapp]
- Could the injection be used to manipulate other SMTP commands beyond headers (e.g., RCPT TO for BCC injection)? [6b66c1f32979cd34-webapp]
- What was the actual server-side code path that failed to sanitize the subject field while properly protecting the custom header field? [6b66c1f32979cd34-webapp]
- How many Gsuite organizations had custom routing rules configured that could have been exploited? [6b66c1f32979cd34-webapp]
- Are similar patterns present in Microsoft 365 Exchange Online routing and compliance features? [6b66c1f32979cd34-webapp]

## Sources

- [6b66c1f32979cd34-webapp](https://www.ehpus.com/post/smtp-injection-in-gsuite)