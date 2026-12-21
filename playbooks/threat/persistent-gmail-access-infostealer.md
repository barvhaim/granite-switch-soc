---
agent: threat
version: 1
updated: '2026-12-15'
last_confirmed: '2026-12-15'
sources: 1
claims: 79
single_source_claims: 26
uncited_claims: 53
confidence: low
from_proposal: 20261121-180026.json
---

# Persistent Gmail access via infostealer (Remus Stealer claims)

## When it applies
- Malware-as-a-Service (MaaS) offerings advertising email access persistence after password resets and session revocations.
- Investigations of unauthorized Gmail access where password changes and session termination did not revoke attacker access.
- Threat intelligence analysis of infostealer capabilities claiming to bypass standard Google account security controls.
- Credential-theft incidents where victims report continued unauthorized access despite following account recovery procedures.

## Triage signals
- MaaS advertisements or dark-web listings claiming Gmail access persistence after password reset, with pricing tiers suggesting operational targeting (e.g., Enterprise tier $1,000/month). [69e06015adc69bf1]
- Developer or operator statements describing 'zero-day' Gmail access methods without providing technical details. [69e06015adc69bf1]
- Customer reports or screenshots showing mailbox access, message timestamps, and mailbox-sharing controls from infostealer dashboards. [69e06015adc69bf1]
- Marketing material describing email-code interception without cookie collection, or browser memory interaction for persistence. [69e06015adc69bf1]
- Victims reporting unauthorized Gmail access continuing after: password change, 'Sign out all sessions', and removal of third-party app access. [69e06015adc69bf1]

## Investigation path
1. **When evaluating infostealer persistence claims, contact the malware developer and customers directly.** Operators often discuss capabilities in sales threads, version announcements, and customer feedback. Screenshots, feature lists, and pricing tiers reveal targeting intent and operational maturity. Ask specific technical questions about mechanisms (e.g., 'how does it survive password reset?') to distinguish marketing claims from verified capability. [69e06015adc69bf1]

2. **Request evidence from customers or victims.** Look for:
   - Screenshots of infostealer dashboard showing mailbox access interface
   - Message timestamps proving access to emails received AFTER password reset
   - Mailbox-sharing control features indicating multi-operator collaboration
   - Logs or telemetry showing access patterns (search queries, email reads, folder navigation)
   [69e06015adc69bf1]

3. **Review marketing material and version announcements.** For Remus Stealer:
   - Basic tier ($250/month): baseline infostealer capabilities
   - Pro tier ($500/month): unknown additional features
   - Enterprise tier ($1,000/month): advertises email-code interception without cookie collection, persistence through password changes, shareable mailbox links
   Pricing tiers suggest targeting: $1,000/month indicates high-value targets or coordinated operations rather than mass credential theft. [69e06015adc69bf1]

4. **Compare claimed mechanism to historical exploits.** The 2023 PRISMA vulnerability demonstrated persistent Google cookie regeneration via token and account ID manipulation that survived password resets, later adopted by Lumma stealer. Check whether the new tool:
   - Reuses the PRISMA technique (token + account ID manipulation)
   - Exploits a different Google authentication flow (OAuth refresh tokens, app-specific passwords, service account tokens)
   - Relies on a genuine zero-day vulnerability in Google authentication
   [69e06015adc69bf1]

5. **Attempt controlled reproduction.** Set up a test Gmail account, infect a test environment with the infostealer, verify initial access via dashboard, then:
   - Change password
   - Revoke all sessions via Google Account Security page
   - Remove all third-party app access
   - Send a NEW test email after remediation
   Check whether attacker dashboard shows the NEW email. Access to new emails received post-remediation is the decisive test of persistence. [69e06015adc69bf1]

6. **Analyze infostealer samples for persistence mechanisms.** If samples are available, reverse engineer for:
   - Browser memory interaction code
   - Token or credential extraction from Chrome/Firefox processes
   - OAuth refresh token handling
   - Service account key or app-specific password creation during active Gmail sessions
   - Network traffic showing token regeneration or validation requests to Google APIs
   [69e06015adc69bf1]

7. **Check victim Google account audit logs.** Query:
   - Recently used devices (IP addresses, user agents, device types)
   - Third-party apps with account access (OAuth grants, app-specific passwords)
   - Account activity timeline (sign-ins, password changes, recovery attempts)
   - Security events (blocked sign-in attempts, unusual activity notifications)
   If persistence is real, audit logs may show continued access from attacker infrastructure even after password reset. [69e06015adc69bf1]

8. **Investigate delivery chain.** The infection must occur first before persistence mechanisms activate. Pivot to:
   - Phishing campaigns distributing the infostealer
   - Malvertising or SEO poisoning leading to malicious downloads
   - Cracked software bundles containing the stealer
   - Drive-by downloads from compromised websites
   Deploy detections at delivery stage as primary defense. [69e06015adc69bf1]

## Detection ideas
- **For Gmail users:** Monitor Google account audit logs for continued access from unexpected IPs, devices, or user agents after password reset and session revocation. Access within hours of remediation from same attacker infrastructure is high-confidence compromise indicator. [69e06015adc69bf1]

- **For endpoint security:** Alert on processes accessing Chrome/Firefox memory or data directories, especially when combined with network connections to known infostealer C2 infrastructure. Look for reads from Chrome user data directories while browser is running. [69e06015adc69bf1]

- **For network security:** Flag outbound connections to Remus Stealer or similar MaaS panel infrastructure. Monitor for regular beacon patterns (check-ins, command polling) from endpoints with recent browser activity. [69e06015adc69bf1]

- **For organizations using Gmail/Google Workspace:** Enable admin audit logging for OAuth token grants, app-specific password creation, and service account key creation. Alert on these events from non-standard applications or during suspicious timeframes. [69e06015adc69bf1]

## Response checks
- When investigating persistent Gmail access claims, demand controlled testing showing access to NEW emails received after comprehensive remediation (password change + session revocation + third-party app removal). Access to pre-infection emails alone is insufficient evidence of persistence.

- If persistence is confirmed, standard password reset is insufficient. Victims must:
  - Change password
  - Revoke all sessions via Google Account Security page
  - Remove ALL third-party apps with account access
  - Revoke all app-specific passwords
  - Review and remove any suspicious service account keys or OAuth grants
  - Enable 2FA if not already active
  - Check for forwarding rules or filters that could exfiltrate new emails

- Treat mailbox access that survives password reset as full account takeover. The attacker can intercept password-reset codes for ALL services using the email for recovery. Scope impact by:
  - Mapping the victim email to all services using it for account recovery
  - Treating each linked service as compromised until proven otherwise
  - Rotating credentials for financial accounts, work accounts, cloud services linked to the email

- For MaaS offerings with $1,000/month Enterprise tiers and mailbox-sharing features, assume coordinated operations against high-value targets. Adjust hunting priorities and victim notification accordingly—this is not mass credential theft.

- Deploy endpoint detections at infostealer delivery stage (phishing, malvertising, cracked software) as primary defense rather than solely on persistence mechanism. Prevention at initial infection is more effective than post-compromise remediation.

## Pitfalls
- Developer statements describing features as 'zero-day' without technical details and no independent reproduction should be treated as unconfirmed claims. Include in threat modeling but do not commit resources until evidence grade reaches code/config overlap or reproducible infrastructure. [69e06015adc69bf1]

- Customer screenshots showing mailbox access are suggestive but not proof of post-remediation persistence. Access could be to emails present at infection time, or could rely on tokens that were valid at infection and not yet expired. Require evidence of access to NEW emails received after password reset. [69e06015adc69bf1]

- The 2023 PRISMA cookie-regeneration exploit establishes a precedent for post-password-reset Google access, but similarity alone does not confirm Remus uses the same technique. Remus's mechanism remains undisclosed and unverified. [69e06015adc69bf1]

- 'Browser memory interaction' claim is vague and could refer to: extracting OAuth tokens, reading process memory for session cookies, intercepting API calls, or other techniques. Do not assume a specific mechanism without code analysis. [69e06015adc69bf1]

- MaaS pricing tiers and marketing language reveal targeting intent but not technical capability. A $1,000/month Enterprise tier suggests high-value targeting, but does not prove the advertised persistence mechanism works as claimed. [69e06015adc69bf1]

- Authorization token persistence is distinct from cookie theft. If an infostealer claims 'no cookie collection' but maintains access, investigate OAuth refresh tokens, service account tokens, or app-specific passwords created during active session—these may survive password resets if not explicitly revoked. [69e06015adc69bf1]

- Google's session and token invalidation behavior may vary across authentication flows (web, mobile, OAuth, service accounts). A technique that works for one flow may not work for others. Require testing across multiple access methods. [69e06015adc69bf1]

## Open questions
- What is the actual technical mechanism Remus uses to maintain Gmail access after password reset and session revocation? [69e06015adc69bf1]
- Does Remus exploit a genuine Gmail vulnerability or reuse existing authorization tokens that Google fails to invalidate? [69e06015adc69bf1]
- Can Remus access newly received emails after comprehensive recovery (password change + session revocation + third-party app removal), or only emails present at infection time? [69e06015adc69bf1]
- Is the 'browser memory interaction' claim related to extracting OAuth tokens, refresh tokens, or another credential type? [69e06015adc69bf1]
- Has any independent researcher conducted controlled testing to reproduce the persistence claims? [69e06015adc69bf1]
- What is the infection vector and initial compromise chain for Remus Stealer? [69e06015adc69bf1]
- Are there identifiable Remus samples in public malware repositories for reverse engineering? [69e06015adc69bf1]
- How does the 'shareable mailbox link' feature work—does it involve a remote panel or direct credential sharing? [69e06015adc69bf1]
- If Remus uses a technique similar to PRISMA 2023, has Google patched that flow and is Remus exploiting a variant or the same underlying issue? [69e06015adc69bf1]

## Sources
- 69e06015adc69bf1-threat: https://securityaffairs.com/202853/malware/hackers-advertise-a-1000-gmail-tool-that-allegedly-survives-password-resets.html
