---
agent: hunter
version: 1
updated: '2026-11-05'
last_confirmed: '2026-11-05'
sources: 1
claims: 34
single_source_claims: 30
uncited_claims: 4
confidence: low
from_proposal: 20261105-101235.json
---

# Payment fraud operations via gateway abuse and guarantee marketplaces (carding, money laundering, anonymous Telegram infrastructure)

## When it applies
- Threat actors operating through Chinese guarantee marketplaces (Dabai, Xinbi) offering phishing, carding, or money laundering as a service.
- Payment gateway abuse (CCAvenue, Geidea, Network International) using impersonated merchant accounts in UAE or similar jurisdictions.
- Use of Fragment Market and TON blockchain to purchase anonymous Telegram usernames and virtual phone numbers for operational security.
- Card testing, carding, or money laundering operations targeting specific BIN ranges with 3DS authentication patterns.
- Example: Tajin Group operating on Telegram-based guarantee marketplaces with 208,848 USDT deposit, targeting Chinese citizens and banks [9d442804cf2929a1].

## Triage signals
- Payment transactions with randomized decimal amounts (e.g., 1591.93 AED instead of round numbers) to specific merchant accounts [9d442804cf2929a1].
- Merchant names impersonating legitimate businesses: MOON ENTERPRISE TRADING LLC, SUNWEL ENTERPRISE TRADING LLC on CCAvenue UAE [9d442804cf2929a1].
- Payment links on suspicious domains (payae[.]cc) routing to known payment gateways [9d442804cf2929a1].
- BIN testing patterns: sequential small-value authorization attempts (<$50) followed by larger transactions, with high 3DS authentication failure rates [9d442804cf2929a1].
- TON wallet addresses flagged as 'SCAM' on TON blockchain explorers, with high-volume purchases of Telegram usernames (10+) or anonymous phone numbers from Fragment Market [9d442804cf2929a1].
- Telegram channels with operational guidance in Chinese referencing specific bank transfer limits, payment gateways, or BIN prefixes [9d442804cf2929a1].
- Cash-out via high-value portable goods: jewelry purchases (Chow Tai Fook), eGift cards (Selfridges) at exactly 45% payout rates [9d442804cf2929a1].
- Two-transaction-per-card limit patterns on the same merchant within 24 hours [9d442804cf2929a1].

## Investigation path
1. If you have merchant name, payment gateway domain, or payment link: query payment gateway logs for transactions to that merchant, filter by currency (AED for UAE gateways), and extract card BINs, cardholder countries, and transaction amounts [9d442804cf2929a1].
2. For suspect Telegram channels: monitor for keywords in Chinese (云扣 cloud payment, 迪拉姆 dirham, 卡头 ca保 guarantee) and payment gateway mentions (CCAvenue, Geidea, N-Genius). Record channel membership counts as baseline for anomaly detection [9d442804cf2929a1].
3. TON blockchain pivots: query TON explorer for wallets with 'SCAM' flags and high transaction volumes to Fragment Market smart contracts. Trace username and phone number purchases (10+ usernames or multiple phone numbers indicate infrastructure buildup). Correlate wallet addresses to known Chinese-language cybercrime Telegram channels [9d442804cf2929a1].
4. BIN testing analysis: cross-reference observed BIN prefixes against published banned BIN lists from actor chatter. Focus on non-banned BINs from the same countries (UK, South Africa, Philippines, Vietnam, Colombia) with 3DS-enabled cards showing sequential auth attempts [9d442804cf2929a1].
5. Cash-out pattern detection: query payment gateway transactions to luxury retailers (jewelry, high-value gift cards) where cardholder geolocation mismatches merchant location and amounts are disproportionate to typical purchases. Filter for 45% discount patterns on secondary gift card markets [9d442804cf2929a1].
6. Chinese bank-specific operations: hunt for unusual cross-border transfers from Chinese bank accounts (ICBC, BOC, CCB, ABC, PSBC) with specific thresholds (<200k RMB for BOC, overseas ICBC transfers without PIN). Correlate with skimming or phishing campaigns targeting Chinese citizens [9d442804cf2929a1].
7. Guarantee marketplace vendor profiling: track vendor deposit amounts (100k+ USDT indicates large-scale operation), platform pivots (e.g., Dabai to Xinbi), and service offerings (sync panels for cloud storage, remote control services, conference call platforms for trojan delivery) [9d442804cf2929a1].
8. Email and phone exfiltration: for gift card schemes, track email addresses receiving bulk eGift cards (Selfridges, similar retailers) and correlate with payment card testing windows [9d442804cf2929a1].

## Detection ideas
- Payment gateway anomaly (reconstructed): merchant name contains 'MOON ENTERPRISE TRADING LLC' OR 'SUNWEL ENTERPRISE TRADING LLC' OR payment URL contains 'payae.cc', currency AED, transaction amount with decimal >0 AND amount <20000 AED, cardholder location mismatched to UAE merchant, same card used exactly twice within 24 hours. Baseline legitimate UAE businesses with consistent transaction patterns. FP risk from real customers of impersonated businesses [9d442804cf2929a1].
- KQL hunt for randomized decimal transactions: `index=payment_gateway (merchant_name IN ("MOON ENTERPRISE TRADING LLC", "SUNWEL ENTERPRISE TRADING LLC") OR payment_url LIKE "%payae.cc%") | stats count by card_bin, card_country, transaction_amount, merchant_name | where count > 1 AND transaction_amount < 20000 AND currency="AED" | eval decimal_present=if(like(transaction_amount, "%.%"), 1, 0) | where decimal_present=1` [9d442804cf2929a1].
- Fragment Market infrastructure buildup (heuristic): TON blockchain transactions to Fragment Market contracts, purchase of Telegram usernames or virtual phone numbers, wallet addresses flagged 'SCAM' on TON explorer, multiple username purchases (>10) from single wallet within short timeframe, connection to known Chinese-language cybercrime Telegram channels. Baseline: legitimate users typically purchase 1-3 usernames. FP risk moderate from power users or resellers [9d442804cf2929a1].
- BIN testing detection (heuristic): identify payment attempts using BINs from actor-published banned lists, pattern of sequential small-value authorization attempts (<$50) followed by larger transaction, multiple 3DS authentication failures from same merchant, card BINs primarily Visa Classic consumer debit from UK (Lloyds, HSBC, NatWest), South Africa (FNB, Standard Bank), Philippines (BDO, UnionPay). Baseline: legitimate merchant testing has low 3DS failure rates. FP risk low if combined with other indicators [9d442804cf2929a1].
- Telegram OSINT (query, one source): `index=telegram_osint | search (channel_name IN ("@tjjt", "@xb8848", "@tjjt_gx", "@tjjt66", "@tjjt_liaotianqun", "@tjjt_wailiao", "@dbtm898") OR username IN ("@tjjt", "@xb8848", "@tjjt_gx", "@tjjt66")) | eval keywords=mvappend("CCAvenue", "Geidea", "UnionPay", "BIN", "3DS", "CVV", "迪拉姆", "AED", "guarantee marketplace", "Dabai", "Xinbi") | where match(message_text, keywords) | stats count by channel_name, username, message_text, timestamp` [9d442804cf2929a1].
- High-value cash-out correlation: payment gateway transaction to luxury retailer (Chow Tai Fook jewelry, Selfridges gift cards) with cardholder geolocation mismatch, amount disproportionate to typical purchases, and card history showing prior testing pattern. Alert on gift card purchases at exactly 45% discount on secondary markets within 1-7 days of payment gateway transaction [9d442804cf2929a1].

## Pitfalls
- Banned BIN lists published by threat actors are an inverse detection opportunity: they reveal what doesn't work, so focus detection on non-banned BINs from the same countries using the same payment gateways [9d442804cf2929a1].
- Two-transaction-per-card limits and randomized decimal amounts are operational constraints to evade fraud systems. Baseline normal merchant behaviour first: legitimate businesses have higher transaction counts per card and more round-number amounts [9d442804cf2929a1].
- Guarantee marketplace vendor OPSEC is evolving: SIM-based tracking is obsolete against Fragment Market users. TON blockchain forensics and NFT username ownership chains are required to track infrastructure transfers between threat actors [9d442804cf2929a1].
- Cash-out via high-value portable goods (jewelry, gift cards) is harder to detect in payment logs alone. Correlate payment gateway transactions to luxury retailers with cardholder geolocation mismatches and amounts disproportionate to typical purchases [9d442804cf2929a1].
- Chinese bank-specific knowledge (ICBC overseas transfers without PIN, BOC <200k RMB SMS bypass) indicates insider knowledge or prior testing. These thresholds are actor-specific and may change [9d442804cf2929a1].
- Hosting ASNs marketed as KYC-free or anonymous VPS are a triage signal for prioritising alerts, but never block on hosting type alone because legitimate traffic also comes from VPS ranges [9d442804cf2929a1].
- When tracking guarantee marketplace vendors, record deposit amounts, platform pivots, and service offerings as indicators of scale and capability. Vendor pivots between platforms (Dabai → Xinbi) may indicate operational security concerns or law enforcement pressure [9d442804cf2929a1].

## Sources
- 9d442804cf2929a1-hunter: https://www.recordedfuture.com/research/tajin-group-gurantee-marketplace
