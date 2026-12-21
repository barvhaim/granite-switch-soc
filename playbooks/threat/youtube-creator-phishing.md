---
agent: threat
version: 1
updated: '2026-12-15'
last_confirmed: '2026-12-15'
sources: 1
claims: 62
single_source_claims: 29
uncited_claims: 33
confidence: low
from_proposal: 20261128-191953.json
---

# YouTube creator phishing via compromised platform infrastructure and OAuth credential theft

## When it applies
- Phishing campaigns targeting YouTube content creators, influencers, or other high-value account holders.
- Investigations where legitimate platform infrastructure (mail servers, shared services) appears to send phishing emails that pass DKIM/SPF checks.
- Brand impersonation campaigns using fake copyright claims, channel strikes, or content violations as social engineering lures.
- OAuth credential harvesting attacks against Google accounts and associated YouTube channels.

## Triage signals
- Emails claiming copyright violations, channel strikes, or content policy issues from legitimate-looking domains (white-label course platforms, email marketing services, SaaS tools) that pass DKIM/SPF authentication. [c5545272cd431555]
- Copyright claim emails lacking specificity: no video links, no channel names, no specific copyrighted content mentioned. [c5545272cd431555]
- Links using official YouTube domains (youtube.com/redirect) but containing embedded redirect parameters to third-party sites. [c5545272cd431555]
- Weekend or off-hours emails about business/legal issues requiring urgent action within 24 hours. [c5545272cd431555]
- Phishing sites prompting for 'channel verification' or 'channel name lookup' before showing fabricated violations, then redirecting to fake OAuth login pages. [c5545272cd431555]

## Investigation path
1. **When a creator reports a suspicious copyright or strike email, immediately check mail headers for sender authentication status.** Look for DKIM-Signature, SPF, and DMARC results. If the email passes all checks, pivot to investigating whether the sending platform itself is compromised (mail server breach, stolen SMTP credentials, SPF/DKIM misconfiguration) rather than treating it as simple email spoofing. For LearnWorlds compromise, emails originated from LearnWorlds' official mail server infrastructure with valid authentication, increasing victim trust. [c5545272cd431555]

2. **Extract and trace the full URL redirect chain from email link to final destination.** For YouTube redirect abuse:
   - Initial link appears as official youtube.com domain in email client
   - URL contains youtube.com/redirect?q= or similar redirect parameter
   - Parameter value points to third-party domain (not YouTube, Google, or expected copyright-holder)
   - Final destination is cloned YouTube/Google branded phishing site
   
   Test by visiting the link in a sandboxed environment and recording each HTTP redirect (Location headers) or JavaScript-based redirects. YouTube's legitimate redirect service is being abused to add legitimacy; the initial URL shows official YouTube domain but the destination is attacker-controlled. [c5545272cd431555]

3. **If safe detonation is not possible, pivot on infrastructure.** Query urlscan.io, VirusTotal, or similar services for historical scans of the email URLs. Check WHOIS, certificate transparency logs (crt.sh), and passive DNS for the final destination domains. Look for registration date (recently registered domains are high-risk), registrar (certain registrars have poor abuse response), and certificate characteristics (self-signed, Let's Encrypt with suspicious CN/SAN). [c5545272cd431555]

4. **Analyze the phishing site flow and credential capture mechanism.** For this campaign:
   - Landing page clones YouTube/Google branding and theme
   - Page presents fake copyright claim lookup by channel name
   - Shows fabricated copyright violations after user enters channel name
   - Prompts for 'channel verification'
   - Verification button redirects to fake Google OAuth sign-in page
   - OAuth page captures credentials and grants attackers control over victim's Google account and YouTube channel
   
   Document each step and screenshot/HTML source when possible. The multi-step flow (channel lookup → fake violations → verification prompt → OAuth) increases victim trust by appearing procedural and legitimate. [c5545272cd431555]

5. **For compromised white-label SaaS platforms (course platforms, email marketing tools), scope the full impact.** One breach can affect many customers who may not realize they use the underlying service. Query your environment for:
   - Other emails from the same sending domain in recent days/weeks (check for other phishing campaigns)
   - Accounts or services that use the compromised platform (enumerate customer base)
   - Similar white-label platforms with comparable security posture (Teachable, Thinkific, other course platforms) that may be targeted next
   [c5545272cd431555]

6. **Hunt for post-compromise activity if credentials were submitted.** Check Google Workspace audit logs for:
   - OAuth consent flows initiated from unexpected referrer domains (copyright/claim/violation keywords in referrer URL)
   - Sign-ins from unusual geolocations or IP ranges following the phishing email timestamp
   - YouTube channel ownership transfers, new channel managers added, monetization changes
   - Sudden changes to channel content (video deletions, uploads, description changes)
   - Use of harvested credentials for lateral access to other Google services (Drive, Gmail, Cloud Console)
   [c5545272cd431555]

7. **Correlate timing anomalies with behavioral indicators.** Weekend emails for business issues, lack of specificity (no video/channel names), and urgency ('click within 24 hours') are strong behavioral signals even when technical indicators pass. Combine these with the redirect chain and OAuth flow analysis for high-confidence phishing identification. [c5545272cd431555]

## Detection ideas
- **Email gateway detection:** Flag emails from course platforms (LearnWorlds, Teachable, Thinkific, etc.) or shared SaaS services containing copyright/claim/violation language with external links, especially on weekends. Look for: (1) absence of specific video/channel names, (2) urgency language ('within 24 hours', 'immediate action'), (3) links to youtube.com/redirect or similar redirect services, (4) sender domain mismatch with claimed issue (course platform discussing YouTube violations). [c5545272cd431555]

- **Network-based detection:** Monitor OAuth flows initiated from domains not matching accounts.google.com or oauth.google.com. Alert on referrer chains: legitimate domain → youtube.com/redirect → third-party domain → fake OAuth page. If your proxy or CASB captures referrer URLs in OAuth consent flows, filter for referrers containing copyright/claim/violation keywords. [c5545272cd431555]

- **Endpoint detection:** Join email events with URL click telemetry and Google Workspace OAuth consent logs in a narrow time window (e.g., 60 minutes) to catch the full chain from phishing click to credential capture. Flag sequences: email received → link clicked (youtube.com/redirect) → OAuth consent from unexpected domain. [c5545272cd431555]

- **Infrastructure hunting:** Baseline legitimate YouTube redirect URL patterns (channel_description, video_description, known partner domains) so you can flag anomalous redirect parameters. Query web proxy logs for youtube.com/redirect?q= where the destination domain is not in your known-good list. [c5545272cd431555]

- **Shared service abuse detection:** For SendGrid, Mailgun, or similar shared email delivery services, monitor for new subdomains or sender accounts associated with your organization's legitimate domains. Alert on emails from these services containing urgency language + external links when the sender is not in your approved sender list. [c5545272cd431555]

## Response checks
- Immediately investigate the scope of platform compromise when legitimate infrastructure sends phishing. For LearnWorlds or similar SaaS compromises, coordinate with the vendor to understand the breach scope, affected customers, and whether other phishing campaigns are active.

- Reset passwords and revoke OAuth tokens for all users who clicked phishing links or submitted credentials. Check Google Workspace audit logs for follow-on account activity (channel changes, sign-ins from new locations, OAuth grants to suspicious apps).

- For YouTube channel hijacking, immediately secure the channel: remove unauthorized managers, review recent uploads/changes, check monetization settings, and assess whether the channel was used for scams or crypto giveaway fraud.

- Block the final destination domains (phishing sites) at your email gateway, web proxy, and DNS level. Do not block youtube.com/redirect itself; instead filter on the destination parameter values or use dynamic analysis to follow the redirect chain.

- Educate creators and high-value account holders on red flags: (1) copyright emails without specific video links, (2) weekend/off-hours legal emails requiring immediate action, (3) links that redirect through multiple domains before showing content, (4) OAuth pages not hosted on accounts.google.com.

- Audit your organization's use of white-label SaaS platforms (course tools, email marketing, CRM) and assess their security posture. Platforms with weak MFA enforcement, poor credential management, or broad SMTP permissions are high-risk compromise targets.

- If the platform compromise is confirmed, rotate all credentials and API keys for services that share the compromised platform. Check for lateral movement to other SaaS tools using the same credentials.

## Pitfalls
- Emails that pass DKIM/SPF/DMARC checks are not automatically legitimate. When the sending infrastructure itself is compromised (mail server breach, stolen credentials), all authentication checks will pass. Focus on content analysis, timing anomalies, and behavioral signals rather than relying solely on email authentication. [c5545272cd431555]

- YouTube redirect service (youtube.com/redirect) can be legitimately used for outbound links in video descriptions, channel pages, and YouTube Studio. Do not block the service entirely; instead filter on destination domains or build a known-good list of redirect destinations. [c5545272cd431555]

- Fake OAuth pages may appear identical to legitimate Google sign-in pages. Train users to verify the URL bar shows accounts.google.com or oauth.google.com before entering credentials. Phishing sites cannot obtain valid TLS certificates for google.com domains (unless browser itself is compromised), so the URL bar is the decisive signal. [c5545272cd431555]

- White-label SaaS platforms (course platforms, email marketing tools) are attractive compromise targets because one breach affects many customers. Do not assume your organization is the only target; coordinate with the vendor and other customers to understand the full campaign scope. [c5545272cd431555]

- Timing anomalies (weekend emails) and lack of specificity (no video links) are strong signals but not proof. Combine with other indicators (redirect chains, OAuth analysis) before escalating to incident response. Legitimate copyright claims can also arrive on weekends via automated systems. [c5545272cd431555]

- Copyright claim themes are effective social engineering for YouTube creators because they trigger fear of channel strikes/suspension. This lure works across creator sizes and niches; do not assume only large channels are targeted. Small creators may be more vulnerable due to less security awareness. [c5545272cd431555]

- After credential theft, immediate channel hijacking is not guaranteed. Attackers may wait days or weeks before using harvested credentials to avoid detection. Monitor for delayed account activity (sudden channel changes, logins from new locations) for 7-14 days after the phishing incident. [c5545272cd431555]

## Open questions
- How was LearnWorlds compromised—mail server breach, stolen SMTP credentials, SPF/DKIM misconfiguration, or insider threat? [c5545272cd431555]
- What is the scope of the LearnWorlds compromise—are other email campaigns being sent beyond YouTube phishing? [c5545272cd431555]
- What are the full domain names and infrastructure details for the fake YouTube copyright claim portal and OAuth pages? [c5545272cd431555]
- What happens after credential theft—immediate channel hijacking, monetization through scams, account resale, or delayed use for attribution evasion? [c5545272cd431555]
- Is there a specific profile of YouTube channels being targeted (subscriber count, content type, monetization status, niche)? [c5545272cd431555]
- Are other white-label platforms (Teachable, Thinkific, Kajabi) being targeted or compromised in similar fashion? [c5545272cd431555]
- What is the full redirect URL chain from youtube.com/redirect to the final phishing site, including any intermediate redirectors or cloaking mechanisms? [c5545272cd431555]
- Does the phishing kit include cloaking or user-agent filtering to evade automated analysis tools? [c5545272cd431555]
- What is the registration and hosting pattern for the destination domains—shared infrastructure, bulletproof hosting, recently registered domains? [c5545272cd431555]

## Sources
- c5545272cd431555-threat: https://infosec.exchange/@malwaretech.rss#7daac61081ee