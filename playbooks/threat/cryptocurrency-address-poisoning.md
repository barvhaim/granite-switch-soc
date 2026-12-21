---
agent: threat
version: 1
updated: '2026-12-15'
last_confirmed: '2026-12-15'
sources: 1
claims: 51
single_source_claims: 25
uncited_claims: 26
confidence: low
from_proposal: 20261212-101933.json
---

# Cryptocurrency address poisoning (look-alike address scams)

## When it applies
- Cryptocurrency fraud investigations involving mistaken payments to addresses similar to legitimate recipients.
- Blockchain analysis of USDT/stablecoin theft patterns on TRON, Ethereum, or other chains.
- Wallet security investigations where victims report sending funds to 'the address in my transaction history' that turned out to be fraudulent.
- Cases where victims made immediate corrective payments (sending the same amount to the correct address right after the mistaken payment).

## Triage signals
- Victim wallet received dust transaction (<1 USDT) from address matching first 3-4 characters and last 5 characters of addresses in recent transaction history. [1174c66158b6f0d8]
- Large payment (≥10 USDT) to an address that matches the prefix/suffix of a legitimate recipient address but differs in the middle. [1174c66158b6f0d8]
- Victim made two payments for the same amount within minutes/hours: first to a look-alike address, second to the correct address (error correction pattern). [1174c66158b6f0d8]
- Time delta between incoming dust transaction and outgoing mistaken payment ranges from minutes to 49 hours, with median ~25 hours. [1174c66158b6f0d8]
- Payment concentration at high values: payments ≥100K USDT account for 62% of total loss; payments ≥1M account for 24%. [1174c66158b6f0d8]

## Investigation path
1. **When investigating a suspected mistaken payment, pivot from victim wallet to incoming dust transactions.** Query blockchain data for the victim's incoming transactions 1-49 hours before the large mistaken payment. Filter for very small amounts (<1 USDT) from addresses that partially match addresses in the victim's prior outgoing transaction history. The most common pattern matches first 3 characters (after 'T' prefix on TRON) and last 5 characters. [1174c66158b6f0d8]
2. **Calculate the time delta between lure delivery and victim payment.** Median time is ~25 hours, but 20% occur within an hour and 49% within a day. Largest single loss was 4.5M USDT less than a minute after lure, with victim having sent 5M to real address two minutes earlier—indicating automated payment systems or scripts. [1174c66158b6f0d8]
3. **Check for victim error correction behavior.** Query the victim's transaction history for outgoing payments matching the mistaken payment amount sent to a different address within hours. In 1,552 cases (23.4M USDT total), victims immediately sent the same amount to the correct address, indicating they noticed the error right away but couldn't reverse the transaction. This is a strong clustering signal for identifying additional victims. [1174c66158b6f0d8]
4. **Cluster victims by shared characteristics.** Focus on wallets making repeated payments to specific addresses (high-value transactors, payroll wallets, exchange hot wallets, merchant payment processors) since attackers monitor blockchain for repeat-payer patterns. Payment concentration analysis: 165 payments ≥100K USDT = 62% of total; 9 payments ≥1M = 24%. [1174c66158b6f0d8]
5. **Analyze the look-alike address generation pattern.** Most common pattern matches 3 characters at start and 5 at end (accounting for 2,077 of 3,894 payments). Nearly all cases match first 3-4 characters after 'T' prefix and last 5 characters. This dominance suggests attackers balance vanity address generation cost (computational difficulty increases exponentially with matched character count) against victim error rate at this threshold. [1174c66158b6f0d8]
6. **Pivot to the receiving addresses for attribution and clustering.** In the TRON study, 3,894 payments went to 3,817 look-alike addresses. Check if receiving addresses cluster by:
   - Shared funding sources or collection wallets
   - Similar creation timestamps (batch generation)
   - Overlapping transaction patterns (funds moving to same mixers/exchanges)
   - Geographic or operational patterns in cash-out activity
   [1174c66158b6f0d8]
7. **Check freeze/blacklist status of receiving addresses.** In the TRON case, Tether froze none of the 3,817 look-alike addresses, allowing scammers to retain funds. Query stablecoin issuer freeze lists (Tether, Circle, etc.) to determine if any receiving addresses have been frozen post-incident. Lack of freezes indicates either lack of issuer awareness or policy limitations. [1174c66158b6f0d8]
8. **Hunt for automated payment systems among victims.** The 4.5M USDT loss less than 1 minute after lure (with 5M to real address 2 minutes prior) indicates automated payment systems or scripts copying from recent history without verification. Look for victims with payment automation and prioritize outreach to them for detection improvements. [1174c66158b6f0d8]
9. **For large-scale investigations, use strict counting rules to establish a lower bound.** The TRON study counted only payments ≥10 USDT to look-alike addresses meeting strict matching criteria, resulting in 3,894 qualifying payments from 3,833 wallets totaling at least 89 million USDT. This is a lower bound; actual losses are likely higher when including smaller payments and partial matches. [1174c66158b6f0d8]

## Detection ideas
- **Wallet-level real-time protection:** Alert when wallet receives dust transaction (<1 USDT) from address matching first 3-4 chars and last 5 chars of addresses in recent transaction history (past 48 hours). [1174c66158b6f0d8]
- **Pre-transaction warning:** Block or warn on outgoing transaction if destination address appeared in incoming history within past 48 hours as a <1 USDT transaction AND shares prefix/suffix with a legitimate high-value recipient in wallet's history. [1174c66158b6f0d8]
- **Behavioral anomaly detection:** Alert when user copies address from transaction history (rather than from known contacts/address book) for outgoing payment >100 USDT. Requires wallet software logging whether addresses were copied from transaction history vs address book vs manual entry. [1174c66158b6f0d8]
- **Victim identification at scale:** Hunt blockchain data for wallets receiving multiple poisoning attempts: join incoming micro-transactions (<1 USDT) against victim's own history where LEFT(poisoner_address, 4) = LEFT(victim_history_recipient, 4) AND RIGHT(poisoner_address, 5) = RIGHT(victim_history_recipient, 5), then count distinct poisoners per victim and threshold at >2 lures. [1174c66158b6f0d8]
- **High-value transactor monitoring:** Prioritize detection for wallets with payment history ≥100K USDT since these account for 62% of total losses despite being a small fraction of victims. [1174c66158b6f0d8]

## Response checks
- Immediately contact stablecoin issuers (Tether, Circle, etc.) to request freezing of receiving addresses when address poisoning is confirmed. Provide evidence of fraudulent transaction chain.
- For wallet providers: implement pre-transaction warnings when destination address matches the look-alike pattern (recently appeared in incoming history, matches prefix/suffix of known recipient).
- For high-value victims with automated payment systems: audit payment automation scripts to ensure they verify full addresses rather than copying from recent transaction history.
- For blockchain analytics firms: build detection datasets identifying known look-alike addresses and monitor for new patterns (different character match counts, other chains beyond TRON).
- When multiple victims are identified, check if they shared infrastructure (same wallet provider, same payment processor) or behavioral patterns that made them targets.
- Educate users to:
  - Copy addresses from stored contacts/address book rather than transaction history
  - Verify full address (not just prefix/suffix) before sending high-value transactions
  - Be especially cautious of addresses that recently appeared in transaction history via small incoming amounts

## Pitfalls
- Dust transactions and airdrops are common on blockchains and do not always indicate address poisoning. Separate legitimate dust/airdrops from actionable poisoning signals by checking for the specific pattern: incoming dust from address matching prefix/suffix of addresses in victim's outgoing history. [1174c66158b6f0d8]
- The dominance of 3+5 character match pattern (2,077 of 3,894 payments) reflects a balance between generation cost and victim error rate; don't assume other patterns are absent. Hunt for 4+6, 5+5, and other combinations. [1174c66158b6f0d8]
- Victim error correction behavior (sending same amount to real address immediately after) accounts for ~40% of victims (1,552 cases, 23.4M USDT) but does not prevent loss—the original transaction is irreversible. Treat correction payments as confirmation of victimization, not mitigation. [1174c66158b6f0d8]
- Payment concentration matters for prioritization: 165 payments ≥100K USDT = 62% of total; 9 payments ≥1M = 24%. Target detection at high-value transactors who lack robust wallet controls, not just at victim count. [1174c66158b6f0d8]
- TRON blockchain transparency + lack of issuer freezes = ideal environment for this scam. When pivoting to other chains (Ethereum, BSC, etc.), check if stablecoin issuers have different freeze policies and if scam patterns adapted. [1174c66158b6f0d8]
- The 89 million USDT figure is a lower bound based on strict counting rules (≥10 USDT payments only). Actual losses are likely higher when including smaller payments and near-miss patterns. [1174c66158b6f0d8]
- Vanity address generation difficulty increases exponentially with matched character count. The computational cost of generating addresses matching 3+5 characters vs other patterns is a research question; don't assume attacker capabilities based solely on observed patterns. [1174c66158b6f0d8]

## Open questions
- What specific vanity address generation tools or services are scammers using to create these partial-match addresses at scale?
- How do scammers identify collection wallets and cash out without triggering exchange compliance?
- What is the computational cost of generating addresses matching 3+5 characters vs other patterns (4+6, 5+5)?
- Are similar campaigns active on Ethereum, BSC, or other EVM chains, and do match patterns differ by chain?
- What percentage of the 3,817 receiving addresses are unique vs controlled by a smaller set of operators?
- Reference to 'multi-victim TRON case reported publicly in August 2026' with 10.2M collection wallet—what is the original report source?
- What is the timeline of this campaign (when did it start and is it ongoing)?
- Have any of the 3,817 receiving addresses been linked to known cybercrime groups or attribution clusters?

## Sources
- 1174c66158b6f0d8-threat: https://www.schneier.com/blog/archives/2026/12/stealing-cryptocurrency-using-look-alike-addresses.html
