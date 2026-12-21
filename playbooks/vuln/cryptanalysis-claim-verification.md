---
agent: vuln
version: 1
updated: '2026-12-15'
last_confirmed: '2026-12-15'
sources: 5
claims: 48
single_source_claims: 30
uncited_claims: 10
confidence: medium
from_proposal: 20261206-033049.json
---

# Evaluating cryptographic break claims and AI-assisted cryptanalysis

## When it applies
- A rumour, preprint, vendor post or AI-lab report claims RSA/ECC/lattice/AES is "broken" or "weakened" [584b36569d539f94, fd94eacd5b3098d1].
- A quantum resource estimate drops and someone asks whether migration timelines change [55f7de93cfc06ce9].
- A government or review-body statement mentions "AI-discovered" cryptographic weaknesses [10a8449d6c6775aa, 89fda11baa6a094f].
- You're reviewing code for crypto agility or PQC migration bugs [89fda11baa6a094f, 55f7de93cfc06ce9].

## Triage signals
- Is the claim a rumour (no named claimant, no artifact), a theoretical result (a paper with no practical factors or keys) or a verified record (factors published and independently reproduced, with a cost estimate)? Classify it before doing anything else [584b36569d539f94].
- Rumours that cite each other with inconsistent targets ("elliptic curve", "lattice", "factoring" in the same thread) are the usual signature of garbled hearsay. Scott Aaronson's Nov 2026 "multiple reliable sources" remark came with his own warning that it might be garbled [584b36569d539f94, fd94eacd5b3098d1].
- An AI-lab result labelled "galactic" or described as having no practical consequences for today's systems is theoretical. It lowers long-term confidence but doesn't break deployed keys [89fda11baa6a094f, 10a8449d6c6775aa].

## Verification ladder (apply to every claim, and state which rung it reached)
1. Named target and key size.
2. For factoring, prime factors that multiply back to the published challenge number. This takes about 1 ms and needs no trust in the method.
3. Runnable code or a full paper.
4. Independent reproduction.
5. A cost estimate at the target size.
6. A statement from a review body. [584b36569d539f94]
- Since 2021, at least seven widely spread RSA-break claims failed rung 2 for real-size numbers. Schnorr's 2021 method found zero usable relations in 1,000 trials at 400 bits [584b36569d539f94].

## Investigation path
1. **Check the current record.** RSA challenge status as of 29 Nov 2026: 26 of 54 solved, largest 896 bits (Sept 2026). RSA-1024 and RSA-2048 remain unfactored. Re-check the record each time; it moves [584b36569d539f94].
2. **Compare cost at target size, not asymptotics.** A Google factoring paper of 25 Nov 2026 tightened proof bounds to about 2^6400 steps at 2048 bits, while the number field sieve needs about 2^117. It's a theoretical improvement that breaks nothing, and it wasn't peer reviewed (one source) [584b36569d539f94].
3. **For AI-found cryptanalytic improvements, record the reduction factor and the parameter set.**
   - HAWK-256 key recovery fell from ~2^64 to ~2^38 operations [fd94eacd5b3098d1].
   - A 200-800x faster attack on seven-round AES-128 [fd94eacd5b3098d1].
   - Both are attributed to Anthropic's Claude Mythos Preview. One secondary source; get the primary report before citing figures [fd94eacd5b3098d1].
   - Then ask two questions. Does the result cross a practical feasibility threshold? Does it carry over to sibling parameter sets (larger HAWK variants) or to full-round versions? [fd94eacd5b3098d1]
4. **For lattice claims, separate structured from unstructured lattices.**
   - Anthropic released four lattice papers on 30 Nov 2026. Only one was offensive: a "galactic" quasi-polynomial quantum algorithm against ML-KEM/ML-DSA. It's impractical against current parameters [89fda11baa6a094f].
   - The other three strengthen the case for simpler lattice designs without symmetric structure [89fda11baa6a094f].
   - The results were shared with the 21-member Cryptography Incident Review Group (CIRG) and the US government before publication [10a8449d6c6775aa, 89fda11baa6a094f].
5. **Track quantum resource estimates by their source of gain.**
   - Algorithmic: Chevignard-Fouque-Schrottenloher approximate modular exponentiation uses smaller work registers. Its operation overhead started at about 1000x; Google cut it to about 2x [55f7de93cfc06ce9].
   - Error correction: two-layer error correction tripled the storage density of idle logical qubits, and magic state cultivation shrank the workspace [55f7de93cfc06ce9].
   - Net result for RSA-2048: 20M physical qubits (2019) fell to about 1M noisy qubits running for a week [55f7de93cfc06ce9].
   - For 256-bit ECC, Google estimated under 500k physical qubits (March 2026; one secondary source) [fd94eacd5b3098d1].
6. **Map guidance and deadlines.**
   - NIST: deprecate vulnerable algorithms after 2030, disallow after 2035 [55f7de93cfc06ce9].
   - US executive order: high-value assets migrate key management by 2030 and signatures by 2031; full PQC by 2035 [10a8449d6c6775aa].
   - NSA: remove unapproved methods from classified systems and use 3072-bit RSA as a stopgap. Lattice standards stay unchanged despite the AI findings [10a8449d6c6775aa].
   - NIST rates 1024-bit RSA at about 80-bit security, below the 112-bit minimum. One estimate puts factoring it at about $30M of GPU time. Replace sub-2048 keys whatever the rumours say [584b36569d539f94].
7. **Prioritise migration review by harvest risk.**
   - In-transit key exchange (TLS, messaging) comes first because of harvest-now-decrypt-later [55f7de93cfc06ce9, 89fda11baa6a094f].
   - Long-lived, hardware-embedded signature keys come next; they're harder to rotate [55f7de93cfc06ce9].
   - Adversaries already ship PQC in their own tooling (ransomware since 2021; ML-KEM-1024-wrapped malware delivery in 2025), and fast exfiltration shrinks the time before data is harvested. The threat team covers actor details [89fda11baa6a094f].

## Code-review checks (implementation side)
- Look for crypto-agility blockers: hardcoded algorithm identifiers, certificate pinning and key-size assumptions [89fda11baa6a094f].
- In early PQC integrations (e.g. cloud KMS client libraries), look for key-type confusion, hybrid-to-classical fallback logic and algorithm-negotiation bugs [55f7de93cfc06ce9].
- One dataset (AI Science Tracker, 470,569 merged records) counts 273 TLS/crypto-library CVEs in 2026 against 36 in 2025. Audit recent patches in those libraries for timing leaks, missing validation and state-machine bugs, the classes automated tools now find at scale. Treat AI causation as a hypothesis [fd94eacd5b3098d1].

## Detection ideas
- Baseline TLS ClientHello metadata. Alert on unexpected PQC/hybrid extensions from non-browser processes, hybrid-to-classical downgrades and handshake sizes outside the baseline [89fda11baa6a094f].
- Alert on runtime TLS secret logging (SSLKEYLOGFILE) in unexpected contexts [89fda11baa6a094f].

## Pitfalls
- A rise in CVE counts may come from wider source coverage or better human tooling, not AI. The card itself leaves this open [fd94eacd5b3098d1].
- Dates for the ~1M-qubit RSA estimate differ between sources: 2024 [55f7de93cfc06ce9] vs 2025 [fd94eacd5b3098d1]. Cite the primary Google post.
- One card gives the galactic attack's requirement as ">21,000 quantum computing steps" and elsewhere as a qubit scale. That's an internal inconsistency; read the paper before quoting it [89fda11baa6a094f].
- Government statements saying "frontier AI companies" (plural) found weaknesses name only Anthropic. Don't assume other undisclosed breaks without evidence [10a8449d6c6775aa].

## Sources
- fd94eacd5b3098d1: https://hackernoon.com/ai-is-coming-for-cryptographys-hardest-problems?source=rss
- 55f7de93cfc06ce9: https://blog.google/security/tracking-cost-of-quantum-factori/?ref=hackernoon.com
- 584b36569d539f94: https://hackernoon.com/did-ai-break-rsa-2048-ask-for-the-factors?source=rss
- 89fda11baa6a094f: https://unit42.paloaltonetworks.com/cryptographic-threat-horizon/
- 10a8449d6c6775aa: https://therecord.media/cisa-oncd-nsa-cryptography-warnings-quantum-resistance-guidance
