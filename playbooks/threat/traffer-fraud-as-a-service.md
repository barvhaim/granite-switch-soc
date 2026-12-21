---
agent: threat
version: 1
updated: '2026-11-05'
last_confirmed: '2026-11-05'
sources: 1
claims: 59
single_source_claims: 30
uncited_claims: 29
confidence: low
from_proposal: 20261104-181922.json
---

# Traffer (fraud-as-a-service) operations: prediction markets, casinos, and cryptocurrency scams

## When it applies
- Investigations of fraud-as-a-service ecosystems, affiliate programs, or 'traffer teams' (Russian-language fraud operators providing turnkey scam platforms).
- Reports of prediction-market scams, fake cryptocurrency exchanges, or casino platforms that mimic legitimate services (Polymarket, Kalshi, Binance, etc.).
- Social media influencer fraud involving AI-generated personas promoting fraudulent platforms.
- Investigations of domain clusters with shared JavaScript fingerprints, WebSocket patterns, or Cloudflare-hidden infrastructure.
- Underground-market monitoring targeting Russian-language cybercrime forums or Telegram fraud channels.

## Triage signals
- Forum advertisements seeking affiliates for traffer programs offering 'admin panels', 'fake prediction market platforms', 'cryptocurrency exchange simulations', or 'casino platforms' with revenue-sharing models. [90eecdb34c88b82c]
- Telegram channels with 500–3,000 members offering manuals for creating AI-generated synthetic influencer personas, multilingual victim support via LLM integration, or operational guidance for fraud affiliates. [90eecdb34c88b82c]
- Domains hidden behind Cloudflare resolving to shared IPs hosting multiple casino/exchange/prediction-market domains. [90eecdb34c88b82c]
- Client-side JavaScript code containing victim manipulation logic: users labeled 'mamont' (mammoth, slang for victim), configurable win-chance settings (0=always lose, 100=always win), withdrawal-blocking modals, KYC data collection fields, and AI integration guidance. [90eecdb34c88b82c]
- WebSocket connections from scam domains to admin panel subdomains (e.g., `polymarket.atlascore-panel.net`). Pivot on WebSocket fingerprint to identify sibling domains. [90eecdb34c88b82c]
- Self-reported transaction data in Telegram 'Deposits' channels claiming millions of dollars in victim deposits. [90eecdb34c88b82c]
- Admin panel domains with source code containing configurable 'withdrawal funnel' with chained refusal pretexts (KYC, AML, VIP fees, Account Protection Score, taxes), Boost module for win-rate manipulation, pools of 20,000+ deposit wallets per blockchain with exportable private keys. [90eecdb34c88b82c]

## Investigation path
1. **Identify and join the traffer team's Telegram channels.** Search Russian-language cybercrime forums (low-tier and top-tier) for advertisements seeking affiliates for prediction market, casino, or exchange traffer programs. Record Telegram bot handles (e.g., `@AtlasCoreTeam_bot`, `@magneticteam_bot`), public channels, and private group links. Join channels to access operational manuals, admin panels, and infrastructure details. [90eecdb34c88b82c]
2. **Reverse-engineer client-side JavaScript to expose victim manipulation logic.** Download and analyze JavaScript files from scam domains (e.g., `/build/assets/app-Ch74MqWt.js`). Look for:
   - Victim labeling (variable names like 'mamont')
   - Win-chance configuration functions (0=always lose, 100=always win)
   - Withdrawal-blocking modal components (`WithdrawErrorModal`, `MamontWithdrawErrorBlock`)
   - KYC data collection fields (passport, ID, driver's license with both sides, selfie)
   - AI integration guidance (recommended models: GPT-4o/Claude Sonnet 4 for victim support, cheaper models like GPT-4o Mini/Gemini 2.0 Flash/DeepSeek Chat for translation)
   [90eecdb34c88b82c]
3. **Pivot on shared domains and DNS infrastructure.** Analyze admin panel domains (e.g., `atlascore-panel.net`, `polyfucker.space`, `magnetic-panel.space`) and shared scam domains (e.g., `prdct.cc`, `event-x.cc`, `predicate.cc`). Use DomainTools, Recorded Future, or passive DNS to identify IP addresses behind Cloudflare. Record shared hosting IPs (e.g., 192.162.199.243, 81.90.17.100, 31.76.10.48). [90eecdb34c88b82c]
4. **Pivot on WebSocket fingerprints to identify sibling domains.** Examine WebSocket connections from scam domains to admin panel subdomains. Pivot on the WebSocket endpoint pattern (e.g., `wss://polymarket.atlascore-panel.net`) using open-source network analysis tooling or Recorded Future to identify approximately 15+ additional domains exhibiting the same behavior. [90eecdb34c88b82c]
5. **Pivot on favicon hashes.** Extract favicon files from scam domains and compute their hashes (e.g., using Recorded Future favicon pivot). Example: AtlasCore's logo hash identified 12 additional domains likely operated by PolyFucked affiliates. [90eecdb34c88b82c]
6. **Analyze admin panel source code and HTML comments.** Download admin panel JavaScript files (e.g., `partner.js`, `partner-rigging.js`) and examine HTML comments. Look for:
   - Configurable 'withdrawal funnel' with chained refusal pretexts (KYC, AML, VIP fees, Account Protection Score, taxes)
   - Boost module for win-rate manipulation
   - Wallet generation: pools of 20,000 deposit wallets per blockchain (EVM, SOL, BTC, TON, Tron) with exportable private keys upon deposit receipt
   - Extensive English comments with embedded Russian operator complaints (suggests AI-assisted iterative development process)
   - References to internal spec files (e.g., `TEAM_V2_DESIGN.md`)
   [90eecdb34c88b82c]
7. **Track operator handles and historical activity.** Correlate forum user handles (e.g., 'after_day' for PolyFucked, 'MagneticCEO' for Magnetic Team) with historical forum activity. Look for prior operations (e.g., 'after_day' linked to After Change OTC exchange/mixing service and After Drainer cryptocurrency drainer traffer from 2025). [90eecdb34c88b82c]
8. **Monitor Telegram 'Deposits' channels for transaction volume claims.** Join or monitor Telegram channels where affiliates self-report transaction data. Note: these are unverified claims by threat actors, not confirmed volumes. AtlasCore claimed approximately $10.97 million in deposits between May 2 and September 18, 2026, predominantly from prediction market scams and mostly in Bitcoin. [90eecdb34c88b82c]
9. **Identify AI-generated influencer personas.** Access operational manuals provided in Telegram channels. Look for guidance on using NanoGPT and image-generation models to blend two different individuals' photos into persistent synthetic personas, then generating realistic videos of these personas reacting to prediction-market events with fake domains visible. Track recommended tools: CapCut for video editing, ExpressVPN/Surfshark for VPN, 5sim.net/SMS-Activate for SIM card services, luxproxy.cc/proxy-store.cc/proxy-seller.com for mobile proxies. [90eecdb34c88b82c]
10. **Map legitimate payment integrations.** Identify legitimate fiat-to-crypto payment providers integrated into scam platforms (Transak, Ramp, Link by Stripe, Mercuryo, MoonPay, Banxa, Revolut) to understand how victims are onboarded and how funds enter the ecosystem. These integrations add credibility and facilitate victim deposits. [90eecdb34c88b82c]
11. **Build a service map.** Track which traffer teams specialize in which fraud verticals (prediction markets, casinos, exchanges), and whether any sellers offer both fake-platform generation and removal services (e.g., fake review generation and removal in adjacent ecosystems). Cross-reference with known scam-kit markets and fraud-as-a-service ecosystems. [90eecdb34c88b82c]

## Detection ideas (platform side for social media, payment gateways, hosting providers)
- Flag Instagram/TikTok accounts posting Reels with trending event hashtags showing fake prediction-market wins, especially accounts created recently with high posting frequency, metadata-stripped media, mobile proxy source IPs, and non-standard device fingerprints. [90eecdb34c88b82c]
- Detect domains exhibiting WebSocket connections to admin panel subdomains with naming patterns like `polymarket.<admin-domain>` or `casino.<admin-domain>`. [90eecdb34c88b82c]
- Hunt for domains resolving to shared IPs hosting multiple casino/exchange/prediction-market domains, especially those hidden behind Cloudflare. [90eecdb34c88b82c]
- Monitor for JavaScript files containing 'mamont', 'WithdrawErrorModal', 'MamontWithdrawErrorBlock', or win-chance configuration functions. [90eecdb34c88b82c]
- Flag payment integrations (Transak, Ramp, MoonPay, etc.) being called from domains with short registration ages (<6 months), Cloudflare hiding, or domains not listed in the payment provider's official merchant directory. [90eecdb34c88b82c]

## Detection ideas (victim side for user protection)
- Warn users when they visit domains matching favicon hashes known to be used by traffer teams. [90eecdb34c88b82c]
- Alert users when they attempt to deposit funds into cryptocurrency wallets advertised on social media by accounts exhibiting synthetic influencer patterns (metadata-stripped media, high posting frequency, recent account creation). [90eecdb34c88b82c]
- Flag accounts attempting to connect to prediction-market or casino platforms from mobile proxy IPs (luxproxy.cc, proxy-store.cc, proxy-seller.com ASNs). [90eecdb34c88b82c]

## Response checks
- Report traffer admin panel domains and shared hosting IPs to hosting providers and domain registrars for takedown.
- Report Telegram channels, bots, and user handles to Telegram Trust & Safety.
- Report AI-generated influencer accounts to Instagram/TikTok for platform policy violations (synthetic media, fraud).
- Report scam domains integrated with legitimate payment providers (Transak, Ramp, MoonPay, etc.) to those providers for merchant account suspension.
- Track operator forum handles and historical activity across marketplaces to anticipate pivots when one infrastructure is taken down.

## Pitfalls
- Self-reported transaction volumes in Telegram 'Deposits' channels are unverified claims by threat actors. Do not treat them as confirmed fraud volumes without corroborating evidence (blockchain analysis, victim reports, law enforcement data). [90eecdb34c88b82c]
- AI-generated influencer personas are sophisticated and can pass platform detection if metadata is stripped and proxies are used. Do not rely solely on AI-labeling by social media platforms; look for behavioral signals (high posting frequency, trending hashtags, recent account creation). [90eecdb34c88b82c]
- Traffer teams rebrand and pivot quickly after takedowns. Track by infrastructure patterns (shared IPs, WebSocket fingerprints, favicon hashes, JavaScript code patterns) and operator handles across forums, not only by team names. [90eecdb34c88b82c]
- Legitimate payment provider integration does not indicate a legitimate platform. Traffer teams specifically integrate real payment services to add credibility and facilitate onboarding. [90eecdb34c88b82c]
- HTML comments referencing LLMs or AI development (e.g., 'TEAM_V2_DESIGN.md', extensive English comments with Russian feedback) suggest AI-assisted development but are not proof. Treat as an operational tradecraft signal. [90eecdb34c88b82c]
- Domain takedowns will not disrupt the entire ecosystem. Traffer teams provide turnkey infrastructure; affiliates can switch to new domains in hours. Focus on operator infrastructure (admin panels, shared hosting, wallet addresses) as longer-lived pivots. [90eecdb34c88b82c]

## Open questions
- What is the full extent of AtlasCore, PolyFucked, and Magnetic Team affiliate networks—how many affiliates operate under each team?
- Are there additional traffer teams operating in the prediction market vertical beyond the three documented?
- What is the relationship (if any) between AtlasCore, PolyFucked, and Magnetic Team—shared ownership, collaboration, or competition?
- What proportion of the claimed $10.97 million in AtlasCore deposits is verifiable via blockchain analysis?
- What is the typical lifespan of a traffer scam domain before victim complaints or platform reports trigger takedown?
- How do traffer teams vet and onboard affiliates—what are the trust and reputation mechanisms?
- What enforcement actions have Telegram, Instagram, TikTok, and payment providers taken against traffer teams, and how effective have they been?

## Sources
- 90eecdb34c88b82c-threat: https://www.recordedfuture.com/research/prediction-markets-traffer-teams