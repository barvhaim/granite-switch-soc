---
agent: hunter
version: 1
updated: '2026-12-15'
last_confirmed: '2026-12-15'
sources: 1
claims: 18
single_source_claims: 18
uncited_claims: 0
confidence: low
from_proposal: 20261129-125421.json
---

# CA / PKI compromise from weak key generation: exposure and MitM hunting

## When it applies
- Intermediate CA private keys can be derived from public certificates because key generation lacked randomness. Example: 8 eMudhra intermediates (2026), revoked by eMudhra and distrusted by browsers [75be670092290527].
- Same class as Debian OpenSSL 2008 and Taiwan CA 2017: weak RNG, keys derivable from the public material [75be670092290527].

## How it was found (reusable)
1. Cryptographic analysis of public certificates: statistical tests on public-key parameters (repeated or shared factors in moduli, predictable sequences) across many certificates revealed the low randomness [75be670092290527].
2. List every affected certificate from the CA's own issuance records [75be670092290527].
3. Work out impact through chain validation: any certificate signed with these keys validates for any domain on clients that trust the intermediate [75be670092290527].
4. Coordinate through browser/OS vendors and track the outcome in their bug trackers (Mozilla Bugzilla, Chromium issues) and security blogs. These often give serials and root cause before the CA does [75be670092290527].

## Investigation path (defender)
1. Certificate inventory: list active certificates chaining to the affected issuer and replace them [75be670092290527].
2. Proxy/TLS logs: search issuer CN/O and look for chains using revoked intermediates. Clients with stale trust stores or revocation checks turned off will still accept them [75be670092290527].
3. Custom trust stores: Java keystores, Python certifi, container images, mobile bundles, build pipelines [75be670092290527].
4. Certificate Transparency: query crt.sh for your domains, looking for issuance by unexpected CAs [75be670092290527].
5. Certificate-based authentication (VPN, SSO) during the exposure window: cross-check which chain was presented [75be670092290527].
6. Proactive: run the same statistical key checks against your internal CA's issued certificates [75be670092290527].

## Detection ideas (reconstructed)
- SPL: proxy/firewall TLS issuer like `%emudhra%`, counted by dest and src. Needs TLS inspection or issuer logging [75be670092290527].
- Daily CT check for your domains against a list of allowed CAs. Low cost [75be670092290527].
- Exposure: critical domains without CAA records [75be670092290527].
- Spike in handshake or validation failures (more than 3σ against a 30-day baseline) on VPN, SSO and API endpoints. Noisy while trust stores update [75be670092290527].

## Pitfalls
- The post gives no serials, timeline, or evidence of rogue issuance. Treat this as potential exposure until CT shows misuse [75be670092290527].
- One source [75be670092290527].

## Sources
- 75be670092290527-hunter: https://unit42.paloaltonetworks.com/emudhra-certificate-compromise/
