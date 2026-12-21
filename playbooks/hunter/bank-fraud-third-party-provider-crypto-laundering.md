---
agent: hunter
version: 1
updated: '2026-12-15'
last_confirmed: '2026-12-15'
sources: 1
claims: 16
single_source_claims: 15
uncited_claims: 1
confidence: low
from_proposal: 20261206-032612.json
---

# Bank fund theft via compromised third-party provider, followed by stablecoin → crypto laundering

## When it applies
- A bank (not an exchange) loses funds through fraudulent transfers sent from its *own* accounts. Access came through a service provider's platform, and the money is converted to stablecoins within hours. Example: Crédit Mutuel Arkéa, about €100–118M, November 2026. One source [bc3b3945aa17cbae].
- Don't assume an exchange hot-wallet or developer-compromise playbook (compare social-engineering-fake-job-interviews-crypto-sector.md). The first questions are about the banking access path [bc3b3945aa17cbae].

## How it was found
- External blockchain monitoring (ZachXBT) saw large withdrawals from centralized-exchange accounts and conversion of about €118M to USDC/USDT on 3–4 November, before the bank disclosed. About $30M was laundered by 3 November [bc3b3945aa17cbae].
- The bank's own investigation used internal logs and the provider platform. Access came through a service provider (not its Fortuneo subsidiary), and funds moved through other banks before crypto conversion [bc3b3945aa17cbae].

## Investigation path
1. **Provider access plane:** pull the provider platform's sessions, API calls and logins. Look for new geolocations, logins outside business hours, and spikes in sessions or IPs [bc3b3945aa17cbae].
2. **Payment plane:** look for beneficiaries newly added through the provider, value or velocity more than 3σ above baseline, many destination institutions in a short window, and approvals that bypass the normal workflow [bc3b3945aa17cbae].
3. **Onward bank hops:** coordinate with the receiving banks and exchanges. Exchange KYC accounts tie the fiat to on-chain addresses [bc3b3945aa17cbae].
4. **On-chain trace:** follow stablecoin receipt → swap to ETH → instant exchanges (WellWallet, Kyrrex) → XMR via Wagyu → cross-chain bridges. The freeze window is under about 48 hours [bc3b3945aa17cbae].
5. **Negative attribution:** compare the laundering sequence (which exchanges and mixers, in what order, with what timing) against known actor patterns. ZachXBT ruled out Lazarus this way. Keep a catalogue of these sequences across incidents [bc3b3945aa17cbae].
6. **After disclosure:** expect phishing that uses the incident as a lure against customers and partners within 7–14 days [bc3b3945aa17cbae].

## Detection ideas (reconstructed)
- **Provider transfers:** large wires or SEPA payments initiated through a provider integration to new or rare beneficiaries, outside business hours, with multiple institutions within 24 hours [bc3b3945aa17cbae].
- **Provider sign-in spike** (adapt the app names):
```kql
SigninLogs
| where AppDisplayName in ("<provider_platform>") and ResultType == "0"
| summarize N = count(), IPs = dcount(IPAddress), Locs = dcount(Location) by UserPrincipalName, bin(TimeGenerated, 1h)
| where N > 10 or IPs > 3
```
- **On-chain pattern within 72 hours:** more than $10M of stablecoin received, swapped to ETH, sent to instant exchanges, with privacy-coin conversion and bridges [bc3b3945aa17cbae].

## Pitfalls
- Stolen session tokens bypass sign-in-based rules. Watch provider API behaviour too [bc3b3945aa17cbae].
- The provider and the initial vector were not disclosed. Treat the access details as single-source and incomplete [bc3b3945aa17cbae].
- A bank's public statement of "no internal human error" points towards a supply-chain cause rather than an insider. That is a lead, not proof [bc3b3945aa17cbae].

## Sources
- bc3b3945aa17cbae-hunter: https://securityaffairs.com/202628/cyber-crime/attackers-exploit-third-party-provider-to-raid-french-bank-credit-mutuel-arkea.html
