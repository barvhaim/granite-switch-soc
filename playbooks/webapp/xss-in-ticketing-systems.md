---
agent: webapp
version: 1
updated: '2026-11-04'
last_confirmed: '2026-11-04'
sources: 1
claims: 56
single_source_claims: 13
uncited_claims: 43
confidence: low
from_proposal: 20261104-140138.json
---

# Stored XSS in Ticketing and Support Systems

Ticketing and support platforms are high-value XSS targets because they render user-controlled input to privileged users (support staff, incident handlers, administrators) who can perform sensitive actions. Vulnerabilities commonly arise from missing HTML escaping in ticket history, subject lines, and auto-linking features.

## When this applies

- Ticketing systems (JIRA, Request Tracker, Zendesk, custom platforms)
- Support and helpdesk applications
- Bug tracking and issue management systems
- Incident response platforms (RTIR, TheHive, MISP)
- Customer service chat and email systems
- Any platform where low-privileged users submit content viewed by admins

## Triage signals

- Public-facing queues allowing unauthenticated ticket creation or replies
- Email-to-ticket features accepting HTML email
- Automatic URL linking in ticket content
- Ticket subjects, descriptions, comments rendered in web interface
- Search results, dashboards, or forms displaying user-submitted data
- HTML sanitization or scrubbing features (custom implementations may be weak)

## Investigation path

### Test automatic URL link creation

1. Submit ticket content with crafted URL containing HTML breakout characters [6088043d816a0888]
2. Test URL patterns:
   ```
   https://example.com/" onload="alert(document.domain)
   https://example.com/'><script>alert(1)</script>
   ```
3. Check if URL is placed in href attribute without HTML escaping [6088043d816a0888]
4. View ticket history/details to see if link creation allows attribute injection

### Test ticket subject rendering

1. Create tickets with HTML tags in subject line [6088043d816a0888]
2. Test payloads:
   ```
   <script>alert(document.domain)</script>
   <img src=x onerror=alert(1)>
   <iframe src=javascript:alert(1)>
   ```
3. Check where subjects are rendered: ticket forms, split dialogs, incident creation, search results
4. RTIR rendered subjects without HTML escaping in split/incident forms [6088043d816a0888]

### Test HTML scrubber/sanitizer bypasses

1. Identify HTML sanitization library if visible in client-side code or error messages [6088043d816a0888]
2. Test dangerous link schemes:
   ```html
   <a href="javascript:alert(document.domain)">click</a>
   <a href="data:text/html,<script>alert(1)</script>">click</a>
   ```
3. Test scrubber edge cases: placeholders, overly broad allowlists, protocol validation
4. RTIR HTML scrubber allowed javascript: links containing internal placeholder string [6088043d816a0888]

### Test unauthenticated submission vectors

1. Check default queue permissions for CreateTicket and ReplyToTicket to 'Everyone' role [6088043d816a0888]
2. Test email-to-ticket: send HTML email with XSS payload to support address
3. Test public web forms for ticket creation
4. Unauthenticated vectors escalate severity: no account needed, targets privileged users [6088043d816a0888]

### Test extension/plugin security impact

1. If testing a plugin or extension, check if it weakens security for entire application [6088043d816a0888]
2. Install the extension on test instance and verify sanitization behavior changes
3. RTIR installation weakened HTML scrubber for entire RT instance [6088043d816a0888]
4. Report as affecting all users of base application, not just extension users

## Common vulnerable contexts

- **Auto-linked URLs**: href attributes without HTML escaping (CVE-2026-105454) [6088043d816a0888]
- **Ticket subjects**: Rendered in forms without escaping (CVE-2026-105455) [6088043d816a0888]
- **HTML scrubbers**: Weak validation of javascript: and data: protocols (CVE-2026-105456) [6088043d816a0888]
- **Email content**: HTML email body parsed and rendered
- **Custom fields**: User-defined fields displayed in ticket views

## Proof of impact

- **Session hijacking**: Extract session cookies via `document.cookie` and exfiltrate
- **Admin actions**: Perform privileged actions via victim's session (delete tickets, modify users, change settings)
- **Sensitive data**: Access private tickets, customer information, or internal communications
- **Self-propagating**: Create new tickets with XSS payload to spread to other staff
- **Scope of exposure**: Show that payload executes for all users viewing ticket (not just submitter)

## Detection ideas

- Monitor ticket content for URLs with unexpected characters that break attribute boundaries (quotes, angle brackets)
- Flag ticket subjects containing HTML tags or JavaScript event handlers
- Alert on links in ticket HTML using javascript: or data: protocol schemes
- Detect unusual API calls from ticket viewing pages (mass data access, configuration changes)
- Log changes to HTML sanitizer configuration or allowlists

## Pitfalls

- Self-XSS (payload only executes for submitter) is usually out of scope; prove it renders for other users
- Programs may require demonstration against privileged user account, not peer user
- Email-to-ticket testing may require coordination to avoid disrupting real support queue
- Stored XSS may not execute immediately if awaiting moderation; check spam/pending queues
- Some ticketing systems strip HTML by default; verify settings allow rich content

## Related techniques

- CSRF in ticket actions (combined with XSS for exploitation)
- Attachment-based XSS (HTML file uploads)
- SVG file uploads with embedded scripts
- Markdown rendering bypasses

## Sources

- 6088043d816a0888: https://cert.pl/en/posts/2026/10/CVE-2026-105454/