---
agent: threat
version: 1
updated: '2026-12-15'
last_confirmed: '2026-12-15'
sources: 1
claims: 41
single_source_claims: 29
uncited_claims: 12
confidence: low
from_proposal: 20261121-003927.json
---

# GSuite/Workspace SMTP header injection via admin console routing settings: spoofing emails from legitimate domains

## When it applies
- Cloud email platform security assessments (GSuite/Workspace, O365, Exchange Online).
- Email spoofing investigations where emails originate from legitimate infrastructure but contain forged headers.
- Vulnerability research on admin console features that map to legacy protocol implementations (SMTP, IMAP, POP3).
- Incidents where phishing emails bypass SPF/DKIM/DMARC by originating from the victim domain's own mail servers.

## Triage signals
- Emails with duplicate or malformed Subject/From/To headers where header fields are split across multiple lines. [6b66c1f32979cd34]
- Email headers showing injected content after intended field values (e.g., "Subject: Original\r\nFrom: attacker@domain.com\r\n"). [6b66c1f32979cd34]
- GSuite/Workspace admin audit logs showing routing rule configuration changes containing non-printable characters (\r, \n, %0d, %0a). [6b66c1f32979cd34]
- Emails appearing to originate from high-privilege addresses (@google.com, admin@company.com) that passed domain validation but have suspicious header structure. [6b66c1f32979cd34]
- HTTP proxy logs showing admin console API requests with newline characters injected into routing settings fields. [6b66c1f32979cd34]

## Investigation path
1. **When testing cloud admin consoles for injection vulnerabilities, always use HTTP proxy interception even if UI appears to validate input.** Configure Burp Suite, OWASP ZAP, or similar proxy and intercept requests from GSuite admin console (admin.google.com) during routing configuration changes. Client-side validation may not match server-side processing. [6b66c1f32979cd34]
2. **Target admin console features that map to SMTP headers.** In GSuite: Navigate to Apps → G Suite → Settings for Gmail → Advanced settings → Routing. Focus testing on: (a) Custom header name/value fields, (b) Custom subject prepend, (c) Envelope modifications (From, Reply-To, envelope sender). These settings directly inject into SMTP DATA or envelope. [6b66c1f32979cd34]
3. **Test for newline injection in "custom subject" prepend settings.** SMTP subject is implemented as a header in the DATA section, not a native protocol feature. Inject \r\n sequences via proxy interception into the subject prepend field. Payload example: `Test Subject\r\nFrom: spoofed@victim.com\r\n`. If server accepts without error, check rendered email headers for successful injection. [6b66c1f32979cd34]
4. **When one injection vector is hardened, immediately test adjacent features.** If custom header fields enforce X- prefix and block newlines, test custom subject, envelope sender, or other text-to-SMTP mapping fields that may share backend code but have different validation. [6b66c1f32979cd34]
5. **Verify SMTP injection by examining rendered email headers.** Send test email through configured routing rule to a controlled account. Examine raw headers in Gmail "Show original" or via IMAP fetch. Successful injection shows: (a) Split header across multiple lines, (b) Injected headers appearing in email metadata, (c) Payload content pushed into email body or headers. [6b66c1f32979cd34]
6. **Demonstrate practical impact with From header spoofing.** Craft payload: `Legitimate Subject\r\nFrom: admin@google.com\r\nX-Spoofed: true\r\n`. Check if Gmail and other mail clients render the injected From address as the sender. Test whether injected From survives DMARC/SPF validation (it should, since emails originate from legitimate Google SMTP infrastructure). [6b66c1f32979cd34]
7. **Check for other SMTP command injection opportunities.** Beyond From spoofing, test for: (a) BCC header injection for exfiltration, (b) X-headers that could confuse mail filters, (c) MIME boundary manipulation, (d) Reply-To injection for social engineering. [6b66c1f32979cd34]
8. **Review GSuite audit logs for historical exploitation.** Query Workspace audit logs for admin.googleapis.com API calls related to Gmail settings modifications, specifically routing configuration changes. Filter for: (a) Routing rules created/modified outside change windows, (b) Rule configurations containing URL-encoded or escaped newline characters, (c) Rules deleted shortly after creation (cleanup after exploitation). [6b66c1f32979cd34]
9. **For O365/Exchange Online, test equivalent routing features.** Check transport rules, connectors, and mail flow settings for similar SMTP header injection vectors. The vulnerability pattern (admin console text input → SMTP header construction) applies across cloud email platforms. [6b66c1f32979cd34]

## Detection ideas
- **Admin audit log monitoring (GSuite/Workspace):** Alert on routing rule configuration changes containing non-printable characters (\r, \n, %0d, %0a, URL-encoded equivalents) in subject prepend, custom header, or envelope modification fields. Query admin.googleapis.com API calls for Gmail settings modifications. [6b66c1f32979cd34]
- **Email header anomaly detection (SMTP gateway/email security product):** Inspect outbound email headers for duplicate or malformed Subject/From/To headers where fields are split across multiple lines. Flag emails with SMTP header count anomalies (e.g., two From headers, multiple Subject headers). [6b66c1f32979cd34]
- **Injected header detection:** Parse raw email headers for lines matching pattern `\r\nHeader-Name: value\r\n` appearing mid-field rather than at proper header boundaries. Look for headers that don't terminate with CRLF before next header. [6b66c1f32979cd34]
- **From/subject mismatch detection:** Flag emails where From header differs from envelope sender or where multiple From headers exist with different values. [6b66c1f32979cd34]

## Response checks
- Immediately audit all GSuite/Workspace routing rules for suspicious configurations. Export routing settings via admin console or API and grep for newline characters, unusual patterns, or rules created by unexpected administrators. [6b66c1f32979cd34]
- Rotate credentials for all GSuite super admins and anyone with Gmail settings management permissions. If SMTP injection was exploited, assume admin credentials may have been used to configure malicious routing rules. [6b66c1f32979cd34]
- Review sent mail logs for emails with anomalous header structures. Query for: (a) Multiple From headers, (b) Headers split across lines, (c) Emails from high-privilege addresses sent via routing rules. [6b66c1f32979cd34]
- Implement input validation on any custom email processing logic. If you have on-premises mail relays or custom SMTP integrations, audit for similar newline injection vulnerabilities in configuration interfaces. [6b66c1f32979cd34]
- Enforce least-privilege access to email routing configuration. Limit routing rule creation/modification to dedicated email administrators; log all changes with approval workflow. [6b66c1f32979cd34]
- Deploy email security products that inspect raw SMTP headers for injection patterns, not just rendered From/Subject fields. Look for solutions that parse SMTP DATA section for CRLF anomalies. [6b66c1f32979cd34]

## Pitfalls
- **Client-side validation in admin consoles is often insufficient.** GSuite UI likely prevented direct newline entry in the subject field, but proxy interception bypassed this. Always test server-side validation separately from UI restrictions. [6b66c1f32979cd34]
- **SMTP injection from legitimate infrastructure defeats DNS-based sender validation.** SPF, DKIM, and DMARC all pass because emails genuinely originate from the domain owner's servers (Google's SMTP for GSuite). This makes spoofed emails highly credible and bypasses most anti-phishing controls. [6b66c1f32979cd34]
- **Adjacent features may share vulnerable code.** The researcher tested custom headers first (which had X- prefix enforcement and newline blocking), then pivoted to custom subject which lacked the same protections. When one field is hardened, audit all related fields. [6b66c1f32979cd34]
- **Naming abstractions hide injection surfaces.** "Custom subject prepend" sounds like a display-only setting, but technically it's SMTP DATA header injection. Look for semantic gaps between feature naming and underlying protocol implementation. [6b66c1f32979cd34]
- **VRP disclosure timelines vary.** This bug went from initial report to acceptance in 12 days, and full POC to reward in 27 days—reasonable for complex infrastructure bugs. Use this as a benchmark, but expect longer timelines for lower-severity issues. [6b66c1f32979cd34]

## Open questions
- Were other GSuite routing settings (custom headers, envelope modifications) similarly vulnerable to newline injection through proxy manipulation?
- What was the server-side SMTP header construction code that failed to sanitize newlines—custom Google implementation or third-party library?
- Could this technique inject BCC headers for exfiltration or other SMTP commands beyond From spoofing?
- What percentage of GSuite/Workspace organizations had custom routing rules configured that could have been exploited before the patch?
- Were there logs or monitoring that would detect this exploitation in progress before Google patched it?
- Did Google find evidence of prior exploitation in their telemetry when reviewing the bug report?
- Do O365 transport rules, Exchange Online connectors, or other cloud email platforms have similar SMTP header injection vulnerabilities?
- What specific API endpoint handles routing configuration (admin.googleapis.com path) for audit log hunting?

## Sources
- 6b66c1f32979cd34-threat: https://www.ehpus.com/post/smtp-injection-in-gsuite
