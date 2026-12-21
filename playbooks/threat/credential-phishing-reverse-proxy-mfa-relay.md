---
agent: threat
version: 1
updated: '2026-12-15'
last_confirmed: '2026-12-15'
sources: 1
claims: 90
single_source_claims: 30
uncited_claims: 60
confidence: low
from_proposal: 20261114-121454.json
---

# Credential phishing via reverse-proxy frameworks with live MFA relay (Nyasher, Evilginx, Modlishka)

## When it applies
- Credential phishing campaigns that bypass MFA by relaying challenges in real time rather than stealing static passwords.
- Investigations of hijacked cloud sessions (Google Workspace, Microsoft 365, AWS SSO) where password was not changed but session tokens were captured.
- Reports of phishing infrastructure using reverse proxies (Nyasher, Evilginx, Modlishka, Muraena) that sit between victim and legitimate authentication service.
- Campaigns delivered via non-traditional vectors: calendar invites, SMS/iMessage links, collaboration platform messages, rather than email.

## Triage signals
- **Multi-layer redirect chains through legitimate trusted services** before final credential page: Google /url redirector, share.google, Drive links, Intuit transaction URLs, URL shorteners with good reputation. [646c23c08481b93b]
- **Cloudflare Turnstile, hCaptcha, or reCAPTCHA challenge gates** appearing before credential page, serving legitimate challenge widgets to add trust and filter automated scanners. [646c23c08481b93b]
- **Credential pages constructed dynamically in browser via JavaScript** after challenge clearance, leaving no static HTML for crawlers, proxies, or URL scanners to detect. [646c23c08481b93b]
- **Disposable infrastructure timing patterns**: lure domains registered days before use, receiving endpoints staged 1-20 days ahead of campaign wave, wildcard certificates issued within hours of domain registration. [646c23c08481b93b]
- **Delivery via Google Calendar invites, BCC from compromised accounts, or collaboration platforms** rather than traditional email. Calendar delivery bypasses email gateway inspection. [646c23c08481b93b]
- **Session activity anomalies within 10 minutes of credential page interaction**: session.created events with unusual geography, rapid OAuth grants, Drive/email access from new devices. [646c23c08481b93b]

## Triage signals (technical artifacts)
- **TLS certificate subject or issuer fields** containing framework names or operator handles (Nyasher, Evilginx, custom strings). [646c23c08481b93b]
- **HTTP response headers** leaking proxy framework artifacts: X-Evilginx, X-Proxy-ID, custom Server headers. [646c23c08481b93b]
- **HTML source or JavaScript** with variable names, function names, or comments referencing proxy frameworks. [646c23c08481b93b]
- **URL parameters or cookies** used for session tracking that do not match legitimate service patterns (e.g., phishlet-specific session IDs). [646c23c08481b93b]

## Investigation path
1. **Reconstruct the full delivery chain from initial lure to credential page.** Document each hop:
   - Initial delivery vector: email (direct or BCC), calendar invite, SMS, collaboration platform message
   - If calendar invite: check sender account, BCC recipient count, pretext theme (voicemail, RFP/RFI, court summons, missed payment, package delivery)
   - First redirect hop: Google /url redirector, share.google, Drive file link, Intuit transaction, URL shortener
   - Challenge gate: Cloudflare Turnstile, hCaptcha, reCAPTCHA
   - Final destination: reverse proxy endpoint
   
   For Operation CloudFire: Google Calendar invites from 8,570 compromised accounts → Google /url redirector → Cloudflare Turnstile → Nyasher reverse proxy. [646c23c08481b93b]
2. **Analyze the credential page construction and identify reverse-proxy framework.** Look for:
   - Dynamic JavaScript page construction after challenge gate (no static HTML for scanners)
   - SSL certificate details: subject/issuer fields, validity period, CA used
   - HTTP response headers for framework leakage
   - HTML/JS source for framework variable names, function signatures, hardcoded keys
   - Known framework patterns: Nyasher (publicly documented since February 2026 after hardcoded key disclosure), Evilginx (YAML phishlets), Modlishka (JSON config)
   
   For Nyasher: framework publicly documented with hardcoded key disclosure; relays SMS codes, authenticator codes, Google Tap-Yes number matching, phone-based recovery in real time. [646c23c08481b93b]
3. **Map the sender account compromise scope.** When delivery used compromised accounts:
   - Enumerate total sender accounts and root domains (Operation CloudFire: 8,570 accounts across 6,354 domains)
   - Check if sender domains had prior correspondence with recipients (relationship-based trust)
   - Analyze sender account access patterns: login geography, session history, OAuth grants, forwarding rules
   - Correlate sender compromise timing with earlier phishing waves or infostealer campaigns
   [646c23c08481b93b]
4. **Hunt for hijacked sessions in target environment audit logs.** Query for:
   - session.created events with source IP ≠ user's typical geolocations OR corporate VPN ranges
   - session.created within 10 minutes of calendar.invite.accepted event OR phishing link click
   - OAuth grants during hijacked session lifetime
   - Email access, Drive/OneDrive access, mailbox rule creation, email forwarding, password changes during hijacked session
   
   Time-to-action matters: operators can pivot to BEC fraud, OAuth app deployment, or data exfiltration within one hour of session capture. [646c23c08481b93b]
5. **Identify and enumerate disposable infrastructure.** Track:
   - Domain registration timing: registered days before use (Operation CloudFire: domains registered 1-20 days before wave)
   - Certificate issuance timing: wildcard certificates issued within hours of domain registration (one cert issued 46 minutes before domain registration in Operation CloudFire)
   - Hosting providers and registrars: check for patterns (same registrar, same hosting AS, similar WHOIS privacy services)
   - Passive DNS and certificate transparency logs: enumerate sibling domains and historical infrastructure
   
   For Operation CloudFire: 2,112 unique malicious URLs and 897 unique domains observed over one month. [646c23c08481b93b]
6. **Analyze multi-brand targeting capabilities.** Check framework code or infrastructure for:
   - Configuration files or code branches for additional authentication services (Microsoft 365, AWS SSO, Okta, GitHub)
   - Unfinished or inactive code paths indicating planned expansion
   - Template engines or phishlet/module systems that enable rapid brand switching
   
   For Nyasher: unfinished Microsoft 365 branch present with stylesheet path, second harness, and title string decoding to Microsoft sign-in prompt. Infrastructure ready but not activated. [646c23c08481b93b]
7. **Build detection and blocking strategies for multi-layer evasion.** Address:
   - **Reputation evasion**: first hop uses trusted domains (Google, Cloudflare) with good reputation
   - **Scanner evasion**: dynamic JavaScript construction after challenge gate leaves no static content
   - **Relationship evasion**: delivery from compromised accounts with clean history and prior correspondence
   
   Effective detection requires multi-signal scoring: technical indicators (redirect chain structure) + delivery context (calendar vs email) + sender relationship analysis + pretext/intent analysis + final URL resolution behavior. Single-signal approaches (reputation, static URL scanning, sender domain) will fail. [646c23c08481b93b]
8. **Coordinate infrastructure takedown with hosting/CDN providers.** For large-scale campaigns:
   - Report disposable domains and receiving endpoints to hosting providers for takedown or interstitial warnings
   - Track takedown metrics: domains burned per week, time from report to action
   - For Operation CloudFire: Cloudflare validated reports and applied phishing interstitials, burning 897 domains and ultimately dispersing the campaign by late September
   [646c23c08481b93b]
9. **Assess post-compromise monetization.** Hunt for:
   - BEC fraud: email sent from hijacked accounts requesting wire transfers, gift cards, credential resets
   - OAuth application deployment: check for new OAuth apps granted permissions during hijacked sessions
   - Data exfiltration: Drive/OneDrive bulk downloads, mailbox exports, contact list scraping
   - Lateral movement prep: password resets for high-value accounts, privilege escalation attempts
   - Credential/session resale: check underground markets for sale of access to the target organization
   [646c23c08481b93b]

## Detection ideas
- **Calendar-based delivery detection:** Alert when calendar invites contain external links (not meeting join URLs) and sender is not in corporate address book or has no prior calendar history with recipient. [646c23c08481b93b]
- **Redirect chain detection:** Flag HTTP requests where the initial URL domain has high reputation but the final resolved destination (after redirects and JavaScript execution) does not match the same organization or top-level domain. [646c23c08481b93b]
- **Dynamic page construction detection:** Identify credential pages that load via JavaScript fetch/XHR after user interaction or challenge gate clearance, rather than serving static HTML on initial GET request. [646c23c08481b93b]
- **Disposable infrastructure timing:** Alert on TLS certificates issued within 24 hours of domain registration, especially wildcard certificates, when the domain is referenced in phishing reports or threat feeds. [646c23c08481b93b]
- **Session anomaly detection:** Flag session.created events with geography mismatch (user's device in US, session created from Eastern Europe) within 10 minutes of calendar invite acceptance or link click from email/message. [646c23c08481b93b]
- **OAuth grant velocity:** Alert when a single user grants OAuth permissions to 3+ applications within 1 hour, especially if applications were created recently or have generic names. [646c23c08481b93b]
- **Multi-signal phishing scoring:** Combine (1) redirect chain through trusted domains, (2) challenge gate presence, (3) sender relationship deviation (first calendar invite in months), (4) pretext theme (voicemail, payment, legal, package), (5) final URL resolution to non-vendor domain. Single-signal approaches will miss this tradecraft. [646c23c08481b93b]

## Response checks
- **Session revocation and OAuth containment within one hour** to limit blast radius. Hijacked sessions grant OAuth delegation capabilities that extend beyond inbox access. [646c23c08481b93b]
- **Do not rely on password reset alone.** Reverse-proxy phishing captures live session tokens, not just passwords. Response must include:
  - Revoke all active sessions for affected user
  - Audit and revoke OAuth applications granted during hijacked session
  - Check for mailbox rules, forwarding, delegates added during hijacked session
  - Review sent mail, Drive/OneDrive activity, contact exports during hijacked session lifetime
  [646c23c08481b93b]
- **Audit sender accounts when delivery used compromised accounts.** If phishing was sent from 100+ compromised corporate accounts, each sender account requires full compromise investigation (session revocation, OAuth audit, mailbox rule review, forwarding rules). [646c23c08481b93b]
- **Enforce FIDO2/WebAuthn hardware security keys.** The only effective control against reverse-proxy credential phishing is FIDO2/WebAuthn, which cryptographically binds authentication to origin domain and cannot be relayed. SMS, TOTP, push notifications, phone recovery are all relayed in real time by reverse proxies. [646c23c08481b93b]
- **Review calendar security settings.** Block external calendar invites from creating inbox items, or require approval before calendar invites from external senders appear on user calendars. [646c23c08481b93b]
- **Update email gateway and security awareness training.** Calendar invites bypass email gateway transit inspection. Security awareness training must cover calendar-based phishing, not just email attachments and links. [646c23c08481b93b]

## Pitfalls
- **Hijacked live session ≠ stolen password.** Do not treat this as a password compromise; password reset without session revocation and OAuth audit leaves attacker with continued access. [646c23c08481b93b]
- **Reputation feeds and sender scoring will fail** when delivery uses thousands of compromised accounts with clean history and legitimate prior relationships. Detection must incorporate intent analysis (pretext themes), link resolution behavior (where it actually lands), and deviation from sender's normal patterns. [646c23c08481b93b]
- **Static URL scanners and proxies see nothing** when credential page is constructed dynamically via JavaScript after challenge gate. Sandboxed browser execution or user-interaction simulation is required to reach the final page. [646c23c08481b93b]
- **Multi-layer redirects through legitimate services pass reputation checks by design.** Pivot on final destination resolution behavior and JavaScript execution, not the first hop domain. Google /url redirector, share.google, Drive links all have excellent reputation. [646c23c08481b93b]
- **Calendar delivery is a distinct threat surface** that bypasses email gateways designed for transit inspection. Scoring sender relationship history and delivery method independently is critical. [646c23c08481b93b]
- **All MFA types are relayed:** SMS codes, TOTP/authenticator codes, push notifications (Google Tap-Yes, Microsoft Authenticator number matching), phone-based recovery. Only FIDO2/WebAuthn hardware tokens that cryptographically bind to origin domain are effective. [646c23c08481b93b]
- **Infrastructure takedown via abuse reporting** can disrupt campaigns faster than detection alone, especially when major providers (Cloudflare, CloudFlare, Fastly) apply interstitials that warn all visitors. Track takedown metrics as a campaign disruption KPI alongside detection rate. [646c23c08481b93b]
- **Framework name in artifacts** (TLS cert, HTTP headers, JavaScript) is not always present. Advanced operators customize open-source frameworks to remove telltale signatures. Behavioral detection (redirect chains, dynamic construction, disposable infrastructure timing) is more reliable. [646c23c08481b93b]

## Open questions
- What is the full technical mechanism by which Nyasher relays Google Tap-Yes number matching in real time—does it require custom mobile app component or pure web relay?
- What specific registrars and hosting providers are most commonly used for disposable infrastructure in reverse-proxy phishing campaigns?
- What is the typical session lifetime for hijacked sessions before detection or user reports—minutes, hours, days?
- How do operators maintain access to thousands of compromised sender accounts without triggering provider anomalous activity alerts during setup phase?
- What is the prevalence of FIDO2/WebAuthn adoption in enterprise environments, and how does this correlate with reverse-proxy phishing campaign targeting decisions?
- Are there network-layer fingerprints (TLS handshake, HTTP/2 frame patterns, timing) that can identify reverse-proxy frameworks without relying on content inspection?

## Sources
- 646c23c08481b93b-threat: https://www.bleepingcomputer.com/news/security/google-calendar-phishing-campaign-hijacks-sessions-bypasses-mfa/
