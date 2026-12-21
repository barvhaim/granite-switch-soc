---
agent: webapp
version: 1
updated: '2026-12-15'
last_confirmed: '2026-12-15'
sources: 2
claims: 12
single_source_claims: 12
uncited_claims: 0
confidence: medium
from_proposal: 20261129-130940.json
---

# Recon: Search-Indexed Parameters and Legacy Features

Two cheap, passive-first recon habits that led to paid Google bugs.

## Indexed parameters to reflection to DOM XSS

1. Enumerate in-scope subdomains (Sublist3r, Knock) and browse each for URL parameters [32291469f25a5199]
2. Dork the parameter, e.g. `site:tez.google.com inurl:referrer_id=`, to collect every indexed variant [32291469f25a5199]
3. Search page source and DOM for the parameter value. Referral/invite params (`referrer_id`, `ref`, `invite_code`) get less sanitisation [32291469f25a5199]
4. If the existing values don't exploit anything, test your own value. Unencoded reflection is the bug [32291469f25a5199]
- Payout: $3,133.70 for DOM XSS on tez.google.com [32291469f25a5199]

## Legacy features to library source review

1. Look for "Classic", "Legacy" or "Old version" toggles in the UI. Google Sites had Classic Sites with XML gadget import [a04da6a2723a8417]
2. Identify the backing open-source library (Apache Shindig) and read its source to see which protections exist [a04da6a2723a8417]
3. For XML imports, test external entities for SSRF/exfil first. Entity-expansion DoS is a separate class: only test it with explicit written permission from the program. The researcher got permission first [a04da6a2723a8417]
4. A post-fix `entityExpansionLimit` error confirms the parser setting changed [a04da6a2723a8417]
- Payout: $500, despite Google's usual DoS exclusion [a04da6a2723a8417]

## Pitfalls

- Never send DoS payloads without program approval [a04da6a2723a8417]
- Dorked URLs must still be on in-scope hosts [32291469f25a5199]

## Sources

- [32291469f25a5199](https://pethuraj.com/blog/google-bug-bounty-writeup/)
- [a04da6a2723a8417](https://blog.intothesymmetry.com/2018/12/billion-laugh-attack-in.html)
