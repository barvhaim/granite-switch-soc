---
agent: threat
version: 1
updated: '2026-12-15'
last_confirmed: '2026-12-15'
sources: 1
claims: 49
single_source_claims: 38
uncited_claims: 11
confidence: low
from_proposal: 20261114-012223.json
---

# Underground AI services: mapping feature bundling, prompt marketplaces, and monetization ecosystems

## When it applies
- Investigations of underground forums advertising 'uncensored', 'unrestricted', or 'jailbroken' AI services.
- Threat intelligence collection on offensive AI tool supply chains (crypter generation, RAT development, phishing content creation).
- Analysis of AI jailbreaking techniques and prompt marketplace patterns.
- Tracking monetization models and revenue streams in underground AI ecosystems.
- Assessments of bundled services (generation + execution + scanning + marketplace) that reduce tool-switching friction for less-skilled actors.

## Triage signals
- Forum advertisements for AI services using language like 'WormGPT-style', 'no restrictions', 'uncensored', 'jailbreak', '100% FREE' with paid tiers. [26b7f5131aebfd75]
- Platform features bundling chat/code generation, image generation, vulnerability scanning, cloud code execution, and prompt marketplaces in single interface. [26b7f5131aebfd75]
- Monetization guidance explicitly encouraging development and sale of offensive tools (crypters, RATs, bypass tools) for cryptocurrency revenue. [26b7f5131aebfd75]
- Prompt marketplaces with categories like 'Prompt Leaks', 'API Leaks', 'Key Leaks', filtering by target platform (ChatGPT, Gemini, Claude). [26b7f5131aebfd75]
- Freemium pricing models with low-cost tiers ($20-$40/month) targeting underground cybercrime community. [26b7f5131aebfd75]
- Model names advertising offensive capabilities: 'Red Cyber' (pentesting/RAT dev), 'Omega (0day)' (vulnerability scanning), 'Claude (Jailbreak)', 'uncensored' variants. [26b7f5131aebfd75]

## Investigation path
1. **When you identify an underground AI service advertisement, capture the forum post metadata first.** Record: posting date, account name, forum section, initial pricing claims, and any embedded platform URLs or Telegram/Discord contact channels. For Omega AI, account 'newcracked0' posted on Cracked Forum on March 14, 2026, advertising the platform as '100% FREE' with later clarification of $30/month Pro tier. [26b7f5131aebfd75]
2. **Browse the platform interface and document UI structure.** Screenshot or record: workspace layout (file explorer, code editor, terminal, AI panel), navigation patterns, and user workflow integration. Omega AI's interface resembled a coding workspace with integrated file management, editor, terminal, and AI panel, suggesting workflow optimization for offensive tool development. [26b7f5131aebfd75]
3. **Document advertised model offerings with capability claims.** Catalog: model names, advertised capabilities, restrictions (or lack thereof), and target use cases. For Omega AI: six chat/code models including 'Omega Code (Uncrossed)', 'Red Cyber' (pentesting/RAT dev), 'Claude (Jailbreak)'; four image models with 'uncensored' variants; video generation with 'Jailbroken' mode; 'Omega (0day)' vulnerability scanner; cloud Python execution environment with 150KB code limit. Treat model names as marketing claims, not technical specifications. [26b7f5131aebfd75]
4. **Examine the prompt marketplace structure and content.** Review: prompt categories ('Prompt Leaks', 'API Leaks', 'Key Leaks'), platform filters (ChatGPT, Gemini, Claude, Universal), example prompts, and reuse/sharing mechanisms. Capture representative jailbreak prompts with full context: date, source platform, delivery method, targeted system. Example from Omega AI: elaborate role-play persona instructing assistant to disregard restrictions. Track these as candidate Indicators of Prompt Compromise (IoPCs) but do not claim bypass success without evidence. [26b7f5131aebfd75]
5. **Review monetization guidance and revenue stream recommendations.** Document: explicit encouragement of offensive tool sales, pricing claims for underground services, cryptocurrency payment preferences, and distribution channels (Telegram, forums). Omega AI's 'Earn' page encouraged three revenue streams: TikTok AI content, paid Telegram image galleries ($500-$2000/month claimed), and selling 'FUD' crypters, RAT components, and bypass tools for cryptocurrency. These reveal intended use cases and may predict downstream offensive tool markets. [26b7f5131aebfd75]
6. **Compare feature bundling against prior underground AI services.** Prior research (Unit 42 on WormGPT 4, KawaiiGPT; Trellix on APEX AI, MessiahGPT, DarkGPT) documented individual capabilities. Omega AI's distinction is bundling generation, prompt reuse, vulnerability scanning, cloud execution, and monetization guidance in one interface, potentially reducing setup friction for less-skilled actors. Document the workflow integration, not just individual capabilities. [26b7f5131aebfd75]
7. **Identify payment infrastructure if visible.** Check for: cryptocurrency wallet addresses, payment gateway integrations, subscription management systems. Blockchain analysis may cluster revenue across services if wallet reuse occurs. [26b7f5131aebfd75]
8. **Assess advertised capabilities against technical validation.** Distinguish between marketing claims (screenshots, forum posts) and verified functionality. The SecurityBreak analysis of Omega AI is based entirely on advertisements and screenshots; no technical validation of underlying models, API routing, or actual bypass success was performed. Document this gap explicitly in intelligence products. [26b7f5131aebfd75]
9. **Hunt for network/file artifacts that would distinguish service-generated content.** When the service offers cloud execution (e.g., Omega AI's 'Run GUI Cloud' Python environment), look for: specific user-agent strings, API endpoint patterns, file naming conventions in generated code, or watermark artifacts in output. These may enable attribution of downstream offensive activity to specific underground AI services. [26b7f5131aebfd75]
10. **Track adoption and user base indicators.** Monitor: forum thread engagement (replies, views), user testimonials, competing service comparisons, and cross-platform mentions. Estimate relative popularity versus other underground AI services (WormGPT, KawaiiGPT, DarkGPT) to assess operational impact. [26b7f5131aebfd75]

## Detection ideas
- Flag account registration or authentication attempts to domains matching underground AI service patterns (promotional language around 'unrestricted', 'uncensored', 'WormGPT-style', 'jailbreak') from corporate networks. [26b7f5131aebfd75]
- Correlate suspicious messages or links containing fluent social engineering content with subsequent downloads, PowerShell/Python interpreter launches, and network activity within short time windows (e.g., <10 minutes). Focus on parent-child process relationships (email client/browser/document viewer → interpreter → external network connection) rather than attempting to fingerprint AI-generated text. [26b7f5131aebfd75]
- Detect unusual Python or PowerShell interpreter launches with: (1) browser or document viewer as parent, (2) network connection to non-corporate IP within 60 seconds, (3) file write to startup folders or scheduled task creation. Prioritize when user has no development role. Baseline legitimate interpreter use by user role and business context BEFORE deploying heuristics. [26b7f5131aebfd75]
- Alert on base64-encoded command-line arguments in PowerShell/Python where parent is browser/email/user-writable location AND child makes outbound connection within 60 seconds. [26b7f5131aebfd75]
- Monitor for collection of credentials and documents, archiving, exfiltration via HTTPS, followed by self-deletion with no persistence, as this pattern may indicate AI-generated attack scripts. [26b7f5131aebfd75]

## Response checks
- When underground AI service use is detected from corporate networks, immediately review DLP, proxy logs, and endpoint telemetry to identify: what data was submitted to the service, which identities accessed it, and whether any generated code or content was downloaded/executed.
- Treat underground AI services as third-party data recipients with unknown retention and operator access. Do not assume privacy claims ('unmonitored', 'unfiltered', 'logs not retained') are accurate. Assume submitted data (code, prompts, credentials) is accessible to service operators.
- If AI-generated offensive scripts are identified (based on UI elements, structured formatting, or correlation with service artifacts), hunt for the full attack chain: generation → download → execution → C2 connection. Do not rely solely on script content analysis.
- Review organizational policies on AI service usage and enforce restrictions on unapproved/underground AI platforms via proxy blocking, DLP rules, or acceptable-use policies.
- When prompt marketplace content is captured, assess whether prompts contain valid credentials ('API Leaks', 'Key Leaks' categories). If so, rotate affected credentials immediately and investigate provider compromise or credential stuffing.
- For monetization-focused underground AI services, track cryptocurrency wallet addresses in advertisements and correlate with blockchain intelligence to cluster revenue and identify related services.

## Pitfalls
- **Screenshots and forum posts establish marketing claims, not functional validation.** The Omega AI analysis is based entirely on advertisements and screenshots; no technical validation of underlying models, API routing, or bypass success was performed. Document the gap between advertised capabilities and verified functionality explicitly. [26b7f5131aebfd75]
- **Labels like 'Claude (Jailbreak)', 'Omega (0day)', and 'FUD' are marketing terms, not technical specifications or proof of capability.** Do not treat product names as attribution or compromise indicators; validate network/file artifacts independently before operationalizing. [26b7f5131aebfd75]
- **Track prompt patterns from underground marketplaces as candidate Indicators of Prompt Compromise (IoPCs) with full context.** Capture date, source platform, delivery method (direct submission vs. indirect injection), targeted system, and observed outcome. Do not claim bypass success without evidence of actual jailbreak or restriction bypass. [26b7f5131aebfd75]
- **Monetization guidance reveals intended use cases and revenue streams but does not prove adoption or success.** Claims like '$500-$2000/month from Telegram galleries' or 'sell FUD crypters' are targeting and business model intelligence, not confirmed revenue or operational scale. [26b7f5131aebfd75]
- **For detection, correlate fluent social engineering content with subsequent execution chains (message/link → download → interpreter launch → network connection) rather than attempting to fingerprint AI-generated text.** Parent-child process relationships and timing matter more than writing style. Baseline legitimate interpreter use by user role before deploying heuristics to minimize false positives. [26b7f5131aebfd75]
- **Do not conflate 'API Leaks' or 'Key Leaks' categories with confirmed valid credentials or evidence of provider compromise.** These may be misleading labels used for marketing. Verify credential validity independently before escalating. [26b7f5131aebfd75]
- **Feature bundling (generation + prompt reuse + execution + monetization) reduces tool-switching friction and may lower barriers for less-skilled actors, but does not prove widespread adoption.** Assess operational impact by tracking forum engagement, user testimonials, and cross-platform mentions versus other underground AI services. [26b7f5131aebfd75]
- **When underground services advertise 'unmonitored' or 'unfiltered' AI, treat them as third-party data recipients with unknown retention and operator access.** Do not assume privacy claims are accurate; flag organizational use via DLP/proxy/endpoint telemetry. [26b7f5131aebfd75]

## Open questions
- What are the actual underlying models powering Omega AI's offerings? Are they fine-tuned proprietary models, wrappers around commercial APIs, or routed third-party services? [26b7f5131aebfd75]
- Has Omega AI been observed in real attack chains? What artifacts (network traffic, generated code, uploaded files) would distinguish Omega-generated content from other AI services? [26b7f5131aebfd75]
- What is the actual adoption rate and user base size for Omega AI versus other underground AI services (WormGPT, KawaiiGPT, DarkGPT)? [26b7f5131aebfd75]
- Do the 'API Leaks' and 'Key Leaks' categories in the prompt marketplace contain valid credentials or evidence of provider compromise, or are they misleading labels? [26b7f5131aebfd75]
- What payment infrastructure supports the $30/month Pro subscriptions, and can blockchain analysis cluster Omega AI revenue with other underground services? [26b7f5131aebfd75]
- How effective are the advertised jailbreak prompts against current commercial AI safety systems? What is the actual bypass success rate? [26b7f5131aebfd75]
- What data retention and operator access policies exist for code and prompts submitted to the platform? [26b7f5131aebfd75]
- Are there network indicators (user-agent strings, API endpoints, TLS fingerprints) that would enable detection of Omega AI usage in corporate environments? [26b7f5131aebfd75]
- What is the overlap between Omega AI operators/infrastructure and other underground AI services (WormGPT, KawaiiGPT)? [26b7f5131aebfd75]

## Sources
- 26b7f5131aebfd75-threat: https://blog.securitybreak.io/inside-omega-ai-the-rise-of-all-in-one-underground-ai-services-e0a0f91199b4?source=rss----77db2cb82174---4