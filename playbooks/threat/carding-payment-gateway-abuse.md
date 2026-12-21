---
agent: threat
version: 2
updated: '2026-11-05'
last_confirmed: '2026-11-05'
sources: 1
claims: 52
single_source_claims: 25
uncited_claims: 27
confidence: low
from_proposal: 20261104-181922.json
---

# Carding, payment gateway abuse, and cryptocurrency money laundering

## When it applies
- Payment card fraud investigations involving stolen card data processing through merchant accounts.
- Money laundering cases using payment gateways, gift cards, luxury goods, or cryptocurrency.
- Investigations of Chinese-language cybercrime actors operating on Telegram-based guarantee marketplaces (Dabai, Xinbi).
- Cases involving anonymous Telegram account purchases via Fragment Market / TON blockchain.
- Fraud involving UAE-based payment gateways (CCAvenue, Geidea, N-Genius).
- Cash-out schemes using high-value, transportable goods (jewelry, gift cards).

## Triage signals
- Merchant accounts on UAE payment gateways (CCAvenue, Geidea, N-Genius) receiving high volumes of small, randomized-value transactions (100–20,000 AED with decimal amounts) from card BINs spanning 30+ countries within short time windows. [9d442804cf2929a1]
- Merchant names that closely resemble but do not exactly match legitimate registered businesses (e.g., 'MOON ENTERPRISE TRADING LLC' vs. 'MOON TRADING LLC'). [9d442804cf2929a1]
- Single TON blockchain wallet addresses purchasing >50 Telegram usernames or >5 anonymous phone numbers within 6 months, especially if flagged as SCAM by TON blockchain community. [9d442804cf2929a1]
- Card transactions to luxury goods retailers (jewelry, high-value gift cards) where cardholder country ≠ shipping/delivery country, multiple unique cards used in <1 hour, transaction amounts just below fraud thresholds (e.g., £1,000 for Selfridges, ~$7,400 for ICBC overseas limit), and card issuer is Chinese bank with known no-PIN overseas policies. [9d442804cf2929a1]
- Public Telegram channels or forum posts advertising carding services, payment gateway access, BIN blacklists, or cash-out methods. [9d442804cf2929a1]
- Vendor deposit claims of >200,000 USDT on Telegram-based guarantee marketplaces. [9d442804cf2929a1]

## Investigation path
1. **Pivot from Telegram channels to Fragment Market via TON blockchain.** When you identify a carding operation's Telegram channel, look up the channel's @username and associated phone numbers on Fragment Market (https://fragment.com). Query the TON blockchain explorer for wallet addresses that purchased those usernames or phone numbers. Transaction histories reveal OPSEC investments (bulk username/phone purchases), wallet addresses (often flagged SCAM by TON community), and scale of operations. [9d442804cf2929a1]
2. **Cross-check merchant names against legitimate business registries.** For UAE merchant accounts, search Dubai business registries (Dubai Chamber of Commerce, Department of Economic Development) for exact name matches. Close-but-not-exact matches (e.g., 'MOON ENTERPRISE TRADING' vs. 'MOON TRADING LLC', 'SUNWEL ENTERPRISE TRADING' vs. 'SUNWELL TRADING CO. LLC') indicate merchant account impersonation for laundering. Record registration dates and ownership details for legitimate entities. [9d442804cf2929a1]
3. **Analyze BIN blacklists as operational friction maps.** When threat actors publish BIN blacklists, cross-reference them against Payment Fraud Intelligence databases or card-checker datasets (e.g., 552 card-checker records Nov 2023–Jul 2026). Look for 3DS authentication failure rates: if a high proportion of observations failed 3DS (e.g., 141 of 195 for Tajin Group's 46 BINs), the blacklist is driven by authentication failures rather than issuer fraud flags. This tells you which issuers have strong 3DS enforcement. [9d442804cf2929a1]
4. **Reconstruct transaction randomization OPSEC.** Examine payment gateway transaction logs for patterns where amounts include decimal places (e.g., 1591.93 AED, 17539.19 AED) and stay within a narrow range (100–20,000 AED). This is explicit OPSEC guidance to avoid triggering step-up authentication thresholds. Count how many transactions per merchant account exhibit this pattern, and flag merchants receiving many such transactions rather than round amounts. [9d442804cf2929a1]
5. **Hunt for cash-out schemes via luxury goods.** Query transaction logs for card purchases at luxury retailers (Selfridges UK, Chow Tai Fook Hong Kong, high-end jewelry stores) where:
   - Cardholder country ≠ retailer country
   - Multiple unique cards used within 1 hour
   - Transaction amounts just below known thresholds (£1,000 for Selfridges eGift cards, ~$7,400 for ICBC overseas transfers)
   - Card issuer is a Chinese bank (ICBC, CCB, Postal Savings Bank, BOC, Bank of Lanzhou)
   [9d442804cf2929a1]
6. **Identify Chinese bank transfer limit abuse.** For cases involving Chinese cardholders, review threat actor operational guidance or forum posts for specific bank transfer limits and AI system bypass techniques:
   - ICBC and Bank of Lanzhou: no-PIN overseas transfer policies
   - BOC AI system: <200k RMB transfers without SMS below certain thresholds
   - CCB: supports AI card-swapping
   These are not vulnerabilities to be publicly disclosed but control gaps that actors actively exploit. Engage banking security teams directly if you discover active abuse. [9d442804cf2929a1]
7. **Track the social engineering cash-out chain.** Look for schemes involving airline apps (China Eastern Airlines), facial scan/real-name verification, payment card binding with weak passwords (e.g., 147258), and SMS code exfiltration. If you see app downloads followed by immediate card binding and balance transfers, correlate with victim reports or mobile device forensics. [9d442804cf2929a1]
8. **Map guarantee marketplace operations.** For Chinese-language carding actors, track their presence on Telegram-based guarantee marketplaces (Dabai, Xinbi). Record vendor handles, deposit amounts (collateral), service offerings, and marketplace pivot timing (e.g., Dabai→Xinbi in May 2026). These marketplaces have etiquette norms: single-marketplace exclusivity, deposit-based trust signaling (>200k USDT = tier-1 vendor), public channel member counts as reputation metric. [9d442804cf2929a1]
9. **Correlate with adjacent operations or aliases.** Check for links to related threat actors or services mentioned in the same forum threads or Telegram channels. Example: Tajin Group linked to 'Dream of Red Chamber Global Access' (球通道) with similar TTPs. Cross-reference wallet addresses, merchant accounts, or infrastructure. [9d442804cf2929a1]

## Detection ideas
- **Payment gateway side:** Flag merchant accounts on UAE payment gateways (CCAvenue, Geidea, N-Genius) receiving high volumes of small, randomized-value transactions (100–20,000 AED with decimals) from card BINs spanning 30+ countries within short time windows, especially if merchant name closely resembles but does not match legitimate registered businesses. [9d442804cf2929a1]
- **Blockchain OSINT:** Monitor Fragment Market (TON blockchain) for single wallet addresses purchasing >50 Telegram usernames or >5 anonymous phone numbers within 6-month period AND flagged as SCAM by TON blockchain community; correlate purchased usernames with Telegram OSINT to identify criminal marketplace vendor channels. [9d442804cf2929a1]
- **Card issuer / acquirer side:** Alert on card transactions to luxury goods retailers (jewelry, high-value gift cards) when: (1) cardholder country ≠ shipping/delivery country, (2) multiple unique cards used in <1 hour, (3) transaction amounts just below fraud thresholds (e.g., £1,000 for Selfridges, ~$7,400 for ICBC overseas limit), (4) card issuer is Chinese bank with known no-PIN overseas policies. [9d442804cf2929a1]
- **Mobile app stores / telemetry:** Detect suspicious airline app downloads (China Eastern Airlines) followed by immediate account registration, facial scan completion, and payment card binding, especially if payment password is set to weak values like '147258'. [9d442804cf2929a1]
- **BIN-level patterns:** When analyzing transaction data, flag BINs with consistently high 3DS authentication failure rates (>70% of attempts) as indicators of strong issuer controls; threat actors will blacklist these BINs, so their absence in fraud transactions is a signal. [9d442804cf2929a1]

## Response checks
- Report merchant account impersonation to payment gateway acquirers (CCAvenue, Geidea, N-Genius) and request immediate suspension.
- Report SCAM-flagged TON wallets and associated Telegram usernames to Telegram Trust & Safety.
- For luxury goods cash-out schemes, notify retailers (Selfridges, Chow Tai Fook) of the fraud pattern and request enhanced verification for cross-border purchases.
- For Chinese bank transfer limit abuse, engage banking security teams directly (do not publicly disclose control gaps). Request enhanced monitoring for ICBC, Bank of Lanzhou, BOC, CCB accounts with overseas transfer activity patterns matching the abuse profile.
- Coordinate with card networks (Visa, Mastercard, UnionPay, JCB) to share BIN blacklists and 3DS bypass patterns.
- Track guarantee marketplace migrations (e.g., Dabai→Xinbi) and notify hosting providers, domain registrars, and Telegram of new vendor channels.

## Pitfalls
- BIN blacklists published by threat actors are operational friction maps, not comprehensive fraud intelligence. They tell you which issuers have strong 3DS enforcement, but do not assume unlisted BINs are safe. [9d442804cf2929a1]
- Transaction randomization with decimals is OPSEC guidance to avoid step-up authentication. When hunting for laundering patterns, flag merchants receiving many such transactions, but be aware that legitimate merchants with international customers may also see decimal amounts. Correlate with other signals (merchant name impersonation, geographic diversity of BINs). [9d442804cf2929a1]
- Self-reported deposit volumes on guarantee marketplaces are unverified claims by threat actors. Do not treat them as confirmed fraud volumes without corroborating evidence (transaction logs, victim reports, blockchain analysis). [9d442804cf2929a1]
- Guarantee marketplace etiquette norms (single-marketplace exclusivity, deposit-based trust signaling) are not universal. Actors may operate on multiple marketplaces under different handles; track by infrastructure patterns and TTPs, not only by vendor handle. [9d442804cf2929a1]
- Chinese bank transfer limit abuse techniques (no-PIN overseas transfers, AI system bypasses) are actively exploited control gaps. Engage banking security teams directly; do not publish these details in public reports. [9d442804cf2929a1]
- Merchant names that closely resemble legitimate businesses are a strong indicator of impersonation, but require verification against business registries. Do not assume impersonation without checking. [9d442804cf2929a1]
- The card does not provide full details on how the China Eastern Airlines app is used (trojanized fake app vs. abuse of legitimate app). Treat any airline app + facial scan + card binding + password 147258 pattern as high severity and investigate the app source. [9d442804cf2929a1]

## Open questions
- What is the true identity or operational security posture of the China Eastern Airlines app mentioned in the jewelry purchase scheme—is it a trojanized fake app or abuse of the legitimate app?
- How many other third-party vendors on Xinbi and Dabai guarantee marketplaces have deposited >100k USDT and operate at similar scale?
- Are there additional merchant accounts on CCAvenue, Geidea, N-Genius beyond MOON ENTERPRISE TRADING LLC and SUNWEL ENTERPRISE TRADING LLC?
- What is the relationship between Tajin Group and 'Dream of Red Chamber Global Access' - How do Chinese banks' AI systems (BOC AI, CCB AI) actually work for fund transfers <200k RMB, and can they be hardened against abuse?
- What is the typical lifespan of a UAE merchant account used for this type of fraud before closure by acquirers or card networks?
- Can the 100+ Telegram usernames purchased by Tajin's TON wallets be enumerated and monitored for future pivots or rebranding?

## Sources
- 9d442804cf2929a1-threat: https://www.recordedfuture.com/research/tajin-group-gurantee-marketplace