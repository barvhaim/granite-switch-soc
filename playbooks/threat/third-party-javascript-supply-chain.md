---
agent: threat
version: 1
updated: '2026-12-15'
last_confirmed: '2026-12-15'
sources: 1
claims: 71
single_source_claims: 25
uncited_claims: 46
confidence: low
from_proposal: 20261128-174741.json
---

# Third-party JavaScript supply-chain compromise: tag management, experimentation platforms, and multi-purpose payloads

## When it applies
- Multiple websites across different verticals simultaneously serving malicious JavaScript from a common third-party provider.
- Tag management or experimentation platforms (Optimizely, Google Tag Manager, Adobe Target) with unauthorized JavaScript modifications.
- Magecart-style card skimming combined with additional payloads (cryptocurrency swapping, mobile exploit kits, session hijacking).
- CSP violations or Report URI alerts flagging unexpected JavaScript modifications in production environments.
- Historical website scans showing malicious code presence dating back weeks or months before detection.

## Triage signals
- Anomalous JavaScript observed across multiple unrelated websites sharing a common third-party vendor. [9b6a252f7fb387d0]
- Project JavaScript or custom code injection fields in tag management platforms modified without corresponding internal deployment. [9b6a252f7fb387d0]
- Multi-purpose payloads combining card skimming + cryptocurrency address swapping + mobile exploit kit delivery in single JavaScript file. [9b6a252f7fb387d0]
- CSP violations for unauthorized domains loading from tag management platform scripts. [9b6a252f7fb387d0]
- Historical presence of malicious code on geographically clustered sites (e.g., Turkish websites in September) before broader campaign. [9b6a252f7fb387d0]
- Finance/banking, technology, news, airline, or retail websites affected simultaneously—high-value targets for payment data. [9b6a252f7fb387d0]
- iOS user-agent traffic being redirected to exploit kit infrastructure (Coruna, DarkSword) while desktop traffic receives card skimmer. [9b6a252f7fb387d0]

## Investigation path
1. **When Report URI, CSP monitoring, or website scanning identifies unexpected JavaScript, immediately check if the modification came from a third-party vendor platform rather than internal deployment.** For tag management or experimentation platforms, review Project JavaScript fields, custom code sections, and recently modified experiments/tags. Changes made without corresponding internal tickets suggest vendor-side compromise. [9b6a252f7fb387d0]
2. **Reverse-engineer the malicious JavaScript payload to identify all capabilities.** Look for:
   - Card skimming: form field monitoring, payment data capture, submission event interception
   - Cryptocurrency swapping: wallet address pattern matching, clipboard hijacking, real-time address replacement
   - Cookie/session theft: document.cookie access, localStorage enumeration, session token exfiltration
   - Screenshot capture: canvas rendering, HTML2Canvas library usage
   - Mobile exploit kit delivery: user-agent detection, iOS-specific redirects, iframe injections
   [9b6a252f7fb387d0]
3. **Identify all affected websites by enumerating customers of the compromised platform.** For Optimizely Web Experimentation: query all websites loading scripts from cdn.optimizely.com and check for presence of malicious code signatures in loaded JavaScript. For other platforms, use BuiltWith, Wappalyzer, or similar technology profiling to identify customer base, then scan for malicious code presence. [9b6a252f7fb387d0]
4. **Establish timeline via historical website scans.** Use Wayback Machine, urlscan.io historical data, or vendor-provided website monitoring services to determine when malicious code first appeared. Look for geographic or vertical-specific testing phases (Turkish sites in September before global rollout) that indicate attacker's staging approach. [9b6a252f7fb387d0]
5. **For cryptocurrency theft, track blockchain transactions to quantify financial impact and identify attacker infrastructure.** Extract wallet addresses from malicious code, query blockchain explorers for transaction history, calculate total stolen funds, and pivot to other victim addresses sending funds to same attacker wallets. In Optimizely case, at least $7,000 verified stolen. [9b6a252f7fb387d0]
6. **For card skimming, scope exposed cards by identifying which pages loaded the infected script AND had custom payment forms during compromise window.** Hosted payment iframes (Stripe, PayPal, Braintree) are protected from DOM-level skimmers; only self-built card forms on pages that loaded the malicious script are at risk. Cross-reference affected page URLs with payment form implementation method. [9b6a252f7fb387d0]
7. **For mobile exploit kit delivery, extract infrastructure IOCs and identify targeted mobile platforms.** Look for:
   - User-agent filtering logic in JavaScript (WebKit version checks, iOS version targeting)
   - Redirect chains or iframe injections specifically for mobile traffic
   - Exploit kit landing page domains (Coruna, DarkSword infrastructure)
   - CVE targeting patterns in delivered exploits
   [9b6a252f7fb387d0]
8. **Determine compromise vector for the third-party platform.** Investigate:
   - Was it compromised vendor credentials (account takeover, credential stuffing, phishing)?
   - Platform vulnerability allowing unauthorized code injection without authentication?
   - Insider threat or malicious vendor employee?
   - API abuse or authorization bypass?
   For Optimizely case, specific vulnerability not disclosed—vendor published technical advisory separately. [9b6a252f7fb387d0]
9. **Extract exfiltration endpoints and C2 infrastructure.** Identify all domains/IPs where stolen data is sent:
   - Card data exfiltration endpoints
   - Cookie/session token collection servers
   - Screenshot upload destinations
   - Exploit kit delivery infrastructure
   Pivot on these for additional victims and campaign tracking. [9b6a252f7fb387d0]
10. **Correlate with known Magecart groups or campaigns.** Check for code similarities, infrastructure overlap, or TTP matches with tracked Magecart operations. Card skimming combined with cryptocurrency swapping and mobile exploit kits suggests sophisticated financially motivated actor; cluster by infrastructure and code patterns, not just individual IOCs. [9b6a252f7fb387d0]

## Detection ideas
- **Monitor for unexpected JavaScript modifications in third-party tags.** Alert on newly added external script sources or obfuscated code in Project JavaScript fields of tag management platforms. Require code review for all custom JavaScript additions. [9b6a252f7fb387d0]
- **CSP violations for unauthorized domains loading from tag management platforms should trigger immediate investigation.** Configure CSP headers to allowlist expected third-party script sources; violations indicate potential supply-chain compromise. [9b6a252f7fb387d0]
- **Alert on JavaScript that manipulates payment form fields or cryptocurrency wallet addresses.** Detect DOM mutation observers targeting financial input fields, clipboard hijacking, or pattern matching for 16-digit card numbers, CVV patterns, or cryptocurrency wallet address formats (base58/bech32). [9b6a252f7fb387d0]
- **Monitor for iOS user-agent traffic being redirected to unusual domains or receiving different content than desktop traffic.** Alert on redirect chains or iframe injections specifically targeting WebKit/iOS devices, especially when combined with known exploit kit infrastructure patterns. [9b6a252f7fb387d0]
- **Track vendor platform code change velocity.** Establish baseline for normal modification frequency in tag management/experimentation platforms; deviations (sudden burst of changes, modifications outside business hours, changes without corresponding tickets) warrant investigation. [9b6a252f7fb387d0]

## Response checks
- **Immediately remove malicious code from affected websites and tag management platform.** Revoke any compromised vendor credentials and audit all recent changes for additional persistence mechanisms.
- **For cryptocurrency theft: notify affected users, provide stolen wallet addresses for blockchain tracking, consider law enforcement engagement for asset recovery assistance.**
- **For card skimming: scope exposed cards by identifying pages with custom payment forms that loaded infected script during compromise window.** Notify payment processors, issue card reissuance for affected customers, engage PCI forensic investigators if required.
- **For mobile exploit kit delivery: notify affected mobile users, provide indicators for device compromise detection, consider partnering with mobile security vendors for compromise assessment tools.**
- **Rotate all credentials and API keys accessible from compromised vendor platform.** Assume attacker had access to all data/systems accessible via compromised account.
- **Implement Subresource Integrity (SRI) for critical third-party scripts where vendor supports it.** This provides cryptographic verification that scripts haven't been tampered with.
- **Review authorization controls for who can modify custom JavaScript in tag management platforms.** Implement principle of least privilege, require multi-person approval for production JavaScript changes, enable audit logging.
- **Consider implementing Content Security Policy (CSP) in report-only mode if not already enforced.** This provides visibility into unauthorized script sources without breaking functionality.
- **Establish vendor security questionnaire for third-party JavaScript providers.** Require disclosure of access controls, change management processes, vulnerability management, and incident response capabilities.

## Pitfalls
- **Hash count or website count alone doesn't reflect actual impact.** In Optimizely case, 178 affected domains but actual number of compromised payment cards or mobile devices unknown. Quantify impact by specific harm: cards stolen, cryptocurrency lost, devices compromised. [9b6a252f7fb387d0]
- **Multi-purpose payloads require multi-discipline investigation.** Card skimming response differs from cryptocurrency theft response differs from mobile exploit investigation. Engage appropriate specialists for each payload type rather than treating as monolithic incident. [9b6a252f7fb387d0]
- **Hosted payment iframes (Stripe, PayPal) protect against DOM-level skimmers.** Don't assume all pages on affected sites had exposed card data—only pages with custom payment forms that loaded the malicious script are at risk. Accurate scoping prevents over-notification. [9b6a252f7fb387d0]
- **Geographic or vertical-specific testing phases may indicate staged rollout.** Turkish sites compromised in September before Monday global campaign suggests attacker tested on lower-visibility targets first. Early detection of geographically isolated incidents may prevent broader impact. [9b6a252f7fb387d0]
- **Third-party JavaScript supply-chain incidents often have long dwell times.** Months-long presence is common before detection; assume full compromise window and scope all activity during that period, not just recent activity. [9b6a252f7fb387d0]
- **CSP violations are only useful if CSP is properly configured and monitored.** Misconfigured CSP (overly permissive allowlists, missing directives) or unmonitored reports provide false sense of security. Regularly audit CSP effectiveness. [9b6a252f7fb387d0]
- **Tool reuse across campaigns is common for Magecart groups.** The same card skimming code may appear in multiple supply-chain compromises; infrastructure and code similarity alone don't prove same campaign—cluster by time window and affected vendor as well. [9b6a252f7fb387d0]

## Open questions
- What was the specific vulnerability in Optimizely that allowed injection into Project JavaScript field?
- Were Optimizely credentials compromised, or was it platform vulnerability exploitable without authentication?
- What is full list of 178 affected domains? Only partial list published.
- What were specific wallet addresses used for cryptocurrency theft?
- What domains/infrastructure hosted Coruna and DarkSword exploit kit payloads?
- How many payment cards were actually skimmed during active period?
- How many iOS devices were successfully compromised with Coruna/DarkSword?
- What exfiltration endpoints did malicious JavaScript use for stolen cookies and screenshots?
- Is there link between September Turkish website campaign and Monday global campaign—same actor or different?
- Were there code similarities between this payload and known Magecart groups?
- What was dwell time between initial compromise and detection?

## Sources
- 9b6a252f7fb387d0-threat: https://therecord.media/optimizely-malicious-code-customer-sites