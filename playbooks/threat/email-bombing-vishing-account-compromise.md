---
agent: threat
version: 1
updated: '2026-12-15'
last_confirmed: '2026-12-15'
sources: 1
claims: 66
single_source_claims: 23
uncited_claims: 43
confidence: low
from_proposal: 20261130-181845.json
---

# Email bombing with follow-up vishing for account compromise

## When it applies
- Users reporting sudden floods of subscription emails (1,000-10,000 messages) from unrelated senders in short timeframes.
- Microsoft Teams or other collaboration platform calls from unexpected internal sources claiming to be IT helpdesk, especially after email volume spikes.
- Investigations of account compromise where legitimate account alerts or payment notifications were buried in email floods.
- Detection engineering for AI-driven or automated subscription signup abuse across multiple websites.

## Triage signals
- Peak of 10k messages per active campaign, around 1k emails per day, delivered through legitimate email services (Mailchimp/Mandrill, Amazon SES, SendGrid). [f3d2f81b627c902c]
- Emails from many unrelated senders with subscription/newsletter wording and mailing-list headers, appearing entirely normal without malicious links. [f3d2f81b627c902c]
- Automated signup behavior patterns indicating AI agents crawling webpages for newsletter subscription boxes and automatically submitting target email addresses. [f3d2f81b627c902c]
- Microsoft Teams calls from actors claiming to be internal IT helpdesk offering to "stop the flood" within hours or days of mail bombing onset. [f3d2f81b627c902c]
- Phishing attempts embedded within mail bombing waves, making detection harder among legitimate emails. [f3d2f81b627c902c]

## Investigation path
1. **When a user reports email volume spike, establish baseline and measure deviation.** Pull email volume per recipient for the past 30 days and compare against the incident window. Flag bursts involving 100+ subscription emails within short timeframes from diverse, unrelated senders. [f3d2f81b627c902c]

2. **Examine email headers and sender patterns to distinguish mail bombing from traditional spam.** Look for:
   - Subscription/newsletter wording in subject lines and bodies
   - Mailing-list headers (List-Unsubscribe, List-ID, List-Post)
   - Emails from legitimate email delivery platforms (Mailchimp, Mandrill, Amazon SES, SendGrid)
   - Many unrelated sender domains with no common infrastructure
   This pattern indicates automated subscription abuse rather than botnet spam. [f3d2f81b627c902c]

3. **Analyze signup behavior patterns for AI agent signatures.** Look for:
   - Timing patterns: regular intervals or bursts suggesting automated crawling
   - Webpage crawl sequences: signups from related websites in quick succession
   - Form submission metadata: same user-agent strings, missing honeypot responses, or incomplete CAPTCHA fields
   These indicators suggest AI agents instructed to crawl webpages for newsletter subscription forms and automatically submit target email addresses. [f3d2f81b627c902c]

4. **Monitor for follow-up vishing attempts via Microsoft Teams within 24-48 hours of mail bombing onset.** Check:
   - Teams call records for mail bombing victims
   - Caller identities claiming to be internal IT helpdesk
   - Calls offering to "stop the flood" or "fix the issue"
   - Correlation between mail bombing victims and subsequent Teams calls from unexpected sources
   This is the likely account compromise phase; the mail bombing is a setup to make victims receptive to fake IT support. [f3d2f81b627c902c]

5. **Analyze social engineering tactics used during Teams calls.** Interview victims about:
   - Instructions provided by callers (credential reset, MFA changes, software installation, remote access approval)
   - Whether callers requested credentials, MFA codes, or approval of remote sessions
   - Timing between email flood and Teams contact
   - Any follow-up emails or links sent during or after the call
   Document these tactics to improve security awareness training and detection rules. [f3d2f81b627c902c]

6. **Hunt for embedded phishing attempts within the mail bombing waves.** Search the flooded mailbox for:
   - Account alert or password reset emails from legitimate-looking services buried among subscription emails
   - Payment notifications or invoice emails requesting action
   - Credential harvesting pages with URLs slightly different from legitimate services
   The mail bombing obscures these high-value phishing attempts; victims may click without scrutiny due to email fatigue. [f3d2f81b627c902c]

7. **Correlate Teams-based vishing with subsequent suspicious sign-ins.** Within 2 hours of Teams calls to mail bombing victims, check for:
   - Sign-in attempts from unusual source IPs or countries
   - MFA challenge approvals outside normal working patterns
   - Account modifications (email forwarding rules, MFA changes, password resets)
   - Privilege escalation attempts
   This confirms the account compromise phase succeeded. [f3d2f81b627c902c]

8. **Coordinate with email delivery providers for temporary subscription blocking.** When you identify a mail bombing campaign:
   - Extract victim email addresses and submission timestamps
   - Contact affected email delivery platforms (Mailchimp, Mandrill, SES, SendGrid) with evidence
   - Request temporary blocking of new subscription confirmations for affected addresses
   - Implement recipient-side filtering rules for subscription keywords while investigation continues
   This reduces ongoing flood volume and allows victims to see legitimate communications. [f3d2f81b627c902c]

## Detection ideas
- **Email volume anomaly alert:** Monitor email volume per recipient against normal baseline. Alert on significant deviation (e.g., 100+ subscription emails within short timeframe from diverse senders) where emails contain subscription/newsletter wording and mailing-list headers. [f3d2f81b627c902c]
- **Teams-based vishing correlation:** Alert on Microsoft Teams calls from unexpected internal sources claiming to be IT helpdesk, especially when correlated with users experiencing email flooding incidents within prior 48 hours. [f3d2f81b627c902c]
- **Post-vishing account compromise indicators:** Alert on suspicious sign-ins, MFA changes, or account modifications within 2 hours of Teams calls to mail bombing victims. Correlate Teams CallRecords with SigninLogs and AuditLogs. [f3d2f81b627c902c]
- **AI agent signup pattern detection:** Monitor for subscription form submissions with regular timing intervals, same user-agent strings across multiple websites, or missing honeypot/CAPTCHA responses. [f3d2f81b627c902c]

## Response checks
- Immediately verify all IT communications through separate trusted channels when users report email floods followed by unsolicited IT support contacts. Do not follow instructions from unexpected Teams calls without independent verification.
- Rotate credentials for mail bombing victims, especially if they received Teams calls claiming to be IT support, even if they report not following instructions (social engineering may have succeeded partially).
- Implement temporary email filtering rules for subscription keywords (subscribe, newsletter, confirm, unsubscribe) while maintaining allowlist for known-good senders during active campaigns.
- Coordinate with legitimate email delivery platforms to block new subscription confirmations for affected addresses temporarily.
- Review and enforce policies requiring all internal IT support to use official ticketing systems rather than unsolicited Teams calls.
- Monitor for privilege escalation or lateral movement from accounts that experienced mail bombing + vishing attempts, even if initial compromise was not confirmed.

## Pitfalls
- **Individual subscription emails appear benign in isolation.** Traditional spam filters based on sender reputation, malicious links, or attachment scanning will not catch mail bombing because each email is legitimate. Detection requires volume-based anomaly detection per recipient, not per-message analysis. [f3d2f81b627c902c]
- **Legitimate email services bypass spam filters due to allowlist exceptions.** Mailchimp, Mandrill, Amazon SES, and SendGrid are trusted senders in most environments. Do not rely on sender reputation alone; monitor recipient volume patterns. [f3d2f81b627c902c]
- **The mail bombing is not the attack—it's the setup.** The goal is to obscure legitimate account alerts and make victims receptive to fake IT support. Focus investigation on follow-up vishing attempts and account compromise indicators, not just email volume. [f3d2f81b627c902c]
- **AI agent infrastructure may be difficult to fingerprint.** Subscription signups come from distributed sources (legitimate websites) and may use residential proxies or varied user-agents. Focus on victim-side volume detection rather than attempting to block submission sources. [f3d2f81b627c902c]
- **Victims may not report vishing attempts if they recognized and ignored them.** Proactively hunt for Teams calls to mail bombing victims rather than waiting for victim reports. Many users will dismiss suspicious calls without reporting, missing the opportunity to detect broader campaign patterns. [f3d2f81b627c902c]

## Open questions
- What specific instructions do the threat actors provide during Teams calls to compromise accounts? [f3d2f81b627c902c]
- Are there specific phishing templates or lures used in the emails embedded within the mail bombing waves? [f3d2f81b627c902c]
- What is the success rate of these combined mail bombing + vishing attacks? [f3d2f81b627c902c]
- Are there specific industries or organization sizes being targeted? [f3d2f81b627c902c]
- What credential harvesting or malware delivery methods are used after initial contact? [f3d2f81b627c902c]
- Can the AI agent infrastructure be fingerprinted or tracked? [f3d2f81b627c902c]
- What monetization path do successful compromises lead to (BEC, data exfiltration, ransomware deployment)? [f3d2f81b627c902c]
- Are there geographic patterns in targeting? [f3d2f81b627c902c]

## Sources
- f3d2f81b627c902c-threat: https://www.infosecurity-magazine.com/news/mail-bombing-attacks-it-helpdesk/