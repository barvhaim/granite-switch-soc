---
agent: vuln
version: 1
updated: '2026-12-15'
last_confirmed: '2026-12-15'
sources: 1
claims: 53
single_source_claims: 26
uncited_claims: 27
confidence: low
from_proposal: 20261213-074833.json
---

# Cryptographic Nonce Bias in ECDSA/Schnorr Signatures: Private Key Recovery from Hardware Wallets

## When it applies
- Auditing hardware wallets, HSMs, or embedded devices that implement ECDSA or Schnorr signatures
- Investigating unexplained cryptocurrency fund losses where seed phrases were not compromised
- Reviewing signature implementations in SDKs shared across multiple applications
- Analyzing blockchain transactions for cryptographic weaknesses in signing operations

## Root cause pattern
The vulnerability occurs in the conversion of hardware RNG output into signature nonces, not in the RNG itself. When mapping a larger random value (e.g., 256 bits) to the required range (e.g., secp256k1 curve order), implementations may introduce bias through non-uniform modular reduction. This bias leaks information about the private key with each signature, enabling lattice-based cryptanalysis after observing sufficient signatures (~55 for Ledger's Taproot case). [33205b2c90ccf9f7-vuln]

The bug is typically in:
1. Modular reduction or range mapping code
2. Conversion between hardware RNG output format and signature nonce format
3. Shared SDK/library code called by multiple applications

The correct mitigation is deterministic nonce generation per RFC 6979 (ECDSA) or BIP-340 (Schnorr), which derives nonces from the message and private key rather than relying solely on random number generation. [33205b2c90ccf9f7-vuln]

## Investigation path
1. **Identify the signature implementation entry point.** For hardware wallets, this is typically in firmware or SDK code that handles signing requests. Grep for signature function names: `ecdsa_sign`, `schnorr_sign`, `sign_transaction`, or crypto library calls. [33205b2c90ccf9f7-vuln]
2. **Trace nonce generation from RNG to signature.** Follow the data flow from hardware RNG output through any conversions, reductions, or range mappings to the final nonce value used in the signature equation. The bug is usually in this transformation, not the RNG. [33205b2c90ccf9f7-vuln]
3. **Audit modular reduction and range mapping.** Look for code that converts RNG output (e.g., 256-bit value) into the required range (e.g., 1 to curve_order - 1). Check if the mapping is uniform:
   - Naive modulo operation introduces bias if the RNG range is not a multiple of the target range
   - Rejection sampling (generate again if value exceeds target) is correct but check if implemented properly
   - Bit truncation without rejection is almost always biased [33205b2c90ccf9f7-vuln]
4. **Check for deterministic nonce generation.** Verify if the implementation follows RFC 6979 (ECDSA) or BIP-340 (Schnorr):
   - Nonce should be derived from HMAC-SHA256(private_key, message + extra_randomness)
   - Extra randomness should be from hardware RNG, but nonce must be deterministic given the same inputs
   - If implementation uses only hardware RNG without message mixing, it's vulnerable to bias [33205b2c90ccf9f7-vuln]
5. **Test for bias in generated nonces.** Capture multiple signatures from the same private key (test key, not production). Analyze nonce distribution:
   - Extract nonces from signatures (r value in ECDSA, R in Schnorr)
   - Statistical tests: chi-square, Kolmogorov-Smirnov for uniformity
   - Lattice attack simulation: attempt private key recovery with collected signatures [33205b2c90ccf9f7-vuln]
6. **Review all applications using the same SDK.** If the bug is in shared SDK code (like Ledger's randomness API), enumerate all apps that call it. Ledger's bug affected Bitcoin Taproot plus 7 other cryptocurrency apps. [33205b2c90ccf9f7-vuln]
7. **Blockchain analysis for exploitation.** For cryptocurrency implementations:
   - Identify address types that use the vulnerable code path (Ledger: Taproot bc1p* addresses)
   - Search for addresses with high signature counts (>50 signed inputs from same address)
   - Look for temporal clustering of fund withdrawals (automated exploitation)
   - Check if withdrawals are surgical (vulnerable address drained, sibling addresses untouched) [33205b2c90ccf9f7-vuln]

## Exploitation mechanics
Attackers need:
1. **Public signatures** from the target private key (blockchain transactions, signed messages)
2. **Sufficient signatures** to recover the key via lattice attack (~55 for observed Ledger case; threshold depends on bias severity)
3. **Lattice reduction algorithms** (LLL, BKZ) to solve the Hidden Number Problem created by biased nonces

Attack is **passive**: no interaction with victim required, all data is on the blockchain. [33205b2c90ccf9f7-vuln]

## Variant hypotheses
- **Other hardware wallets and HSMs:** When one vendor's SDK has a nonce bias bug, audit other vendors' modular reduction code—the same mistake (naive modulo, incorrect rejection sampling) is common. [33205b2c90ccf9f7-vuln]
- **Other signature algorithms in the same codebase:** If ECDSA/Schnorr is vulnerable, check EdDSA, RSA-PSS, or any signature scheme that requires random nonces. The same RNG-to-nonce conversion code may be reused. [33205b2c90ccf9f7-vuln]
- **Multi-coin wallet SDKs:** Wallets supporting multiple cryptocurrencies often share signing primitives. If Bitcoin signing is biased, check Ethereum, Litecoin, etc. [33205b2c90ccf9f7-vuln]
- **Address reuse as attack amplifier:** Implementations that reuse addresses for multiple transactions accumulate more signatures per key, lowering the attacker's collection effort. Grep for address generation logic: does it create new addresses per transaction (BIP-44 HD wallets) or reuse? [33205b2c90ccf9f7-vuln]

## Detection ideas
- **For blockchain-based assets:** Monitor for addresses with high transaction counts (>50 signed inputs from same address) followed by complete balance withdrawal to previously unseen addresses. Flag if multiple such withdrawals occur in the same block or within short time windows. [33205b2c90ccf9f7-vuln]
- **Statistical monitoring:** If you have access to signing operations (HSM logs, wallet telemetry), perform ongoing statistical tests on nonce distributions. Alert on deviations from uniformity.
- **Code review triggers:** Flag any signature implementation that does not use RFC 6979 or BIP-340 deterministic nonce generation. These standards exist specifically to avoid RNG bias issues.

## Pitfalls
- **UUIDs/randomness in other contexts are not nonces.** This bug is specific to cryptographic nonces in signature schemes where bias leaks key material. Random IDs, session tokens, etc., have different security properties.
- **The RNG itself may be perfect.** Hardware RNGs (TPM, Secure Element) often provide high-quality entropy. The bug is in the *conversion* of that entropy into the signature nonce range. Don't dismiss the issue because "the RNG is certified."
- **Blockchain disclosure challenges:** Once the vulnerability is understood, all historical signatures are public and analyzable. Silent patching is risky—attackers can analyze the blockchain independently. The window between researcher discovery and mass exploitation can be very short. [33205b2c90ccf9f7-vuln]
- **Signature count threshold is empirical, not disclosed.** Vendors often don't reveal the exact number of signatures needed for key recovery. The ~55 figure came from observation, not Ledger's disclosure. When assessing risk, test with actual lattice attack tools. [33205b2c90ccf9f7-vuln]
- **Migrating funds doesn't help if you reuse the key.** Even after moving funds from a drained address, if the same private key is used for a new address, historical signatures can still be used for key recovery. Users must generate new keys from a different derivation path or seed. [33205b2c90ccf9f7-vuln]

## Takeaways
- To find nonce bias vulnerabilities in signing implementations, audit the modular reduction or range mapping code that converts hardware RNG output into signature nonces—the bug is often in the conversion, not the RNG itself. Look for non-uniform distributions when mapping larger ranges to smaller ones. [33205b2c90ccf9f7-vuln]
- When reviewing cryptocurrency signature code, check if implementations follow deterministic nonce generation (BIP-340 for Schnorr, RFC 6979 for ECDSA) which derives nonces from the message and private key rather than relying solely on random number generation. [33205b2c90ccf9f7-vuln]
- Blockchain-based vulnerabilities create unique disclosure challenges: once you understand the flaw, all historical signatures are already public and analyzable by attackers. Silent patching is risky—the window between researcher discovery and mass exploitation can be very short. [33205b2c90ccf9f7-vuln]
- To identify address reuse as an attack amplifier, grep for wallet code that generates new addresses per transaction versus reusing addresses—signature count per key is the attack surface for nonce bias issues. [33205b2c90ccf9f7-vuln]
- In hardware security modules and secure elements, verify that shared SDK/library code is audited separately from application code—Ledger's bug affected 8+ apps because they all called the same flawed SDK randomness API. [33205b2c90ccf9f7-vuln]
- When analyzing potential cryptographic exploits on blockchains, look for temporal clustering (multiple victims in the same block) and surgical targeting (specific address types drained while sibling addresses untouched) as evidence of automated exploitation versus user error. [33205b2c90ccf9f7-vuln]
- For variant analysis of this bug class, examine other cryptocurrency wallet SDKs that abstract signature operations, especially those supporting multiple coins/apps through shared signing primitives—the same modular reduction mistake could exist elsewhere. [33205b2c90ccf9f7-vuln]

## Example: Ledger Hardware Wallet SDK (November 2024)
**Affected:** Taproot Bitcoin accounts (bc1p*), plus 7 other apps: Kaspa, Qtum, Acre, Babylon Vault, Core, Hashi, Solar [33205b2c90ccf9f7-vuln]

**Root cause:** SDK's randomness API introduced bias when converting Secure Element RNG output to signature nonces. The bug was in the range conversion, not the hardware RNG. [33205b2c90ccf9f7-vuln]

**Fix:** Switched from device-only randomness to BIP-340 compliant deterministic nonce generation (message + extra randomness). Released as Bitcoin app version 2.6.0 on November 12, 2024, without mentioning the security implication. [33205b2c90ccf9f7-vuln]

**Exploitation:** Approximately 55 signatures from the same address were sufficient for private key recovery via lattice attack. Galaxy Research found 25 withdrawals totaling 5.67 BTC; Bitquery found 422 Taproot addresses emptied for 2.03 BTC post-public-warning, plus 22 addresses (1.19 BTC) in the 10 days prior, with 16 emptied in the same block suggesting automated exploitation. [33205b2c90ccf9f7-vuln]

## Open questions
- What is the exact mathematical threshold for key recovery at different confidence levels (the ~55 signatures figure came from observation, not vendor disclosure)? [33205b2c90ccf9f7-vuln]
- When did Ledger first learn of the vulnerability—was the October code change reactive or proactive? [33205b2c90ccf9f7-vuln]
- Were the 7 other affected apps exploited, or only Bitcoin Taproot? [33205b2c90ccf9f7-vuln]
- Can historical signatures from addresses that have since been emptied be used to drain newly-funded addresses under the same private key? [33205b2c90ccf9f7-vuln]

## Sources
- 33205b2c90ccf9f7-vuln: https://thehackernews.com/2026/12/ledger-urges-affected-users-to-move.html (Ledger SDK nonce bias affecting Taproot Bitcoin and 7 other apps, ~55 signature threshold, lattice attack exploitation)
