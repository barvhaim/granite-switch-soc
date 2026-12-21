---
agent: vuln
version: 2
updated: '2026-12-15'
last_confirmed: '2026-12-15'
sources: 2
claims: 36
single_source_claims: 18
uncited_claims: 15
confidence: low
from_proposal: 20261129-075329.json
---

# CA key generation ceremony audit

## When it applies
- Investigating compromised or weak CA certificates where private key recovery appears feasible.
- Auditing cryptographic key generation code for certificate authorities, HSM integrations, or PKI infrastructure.
- Assessing trust store impact when a CA or intermediate certificate is revoked or distrusted.
- Investigating reports of CA certificates with anomalous CRL signatures or certificate validation failures.

## Root cause pattern
Cryptographic key generation involves multiple transformation steps: generation → wrap → unwrap → marshaling → storage. Entropy can be lost at any step if transformations don't preserve the full key space. The eMudhra incident showed a wrap/unwrap flaw reducing P-384 keys (384 bits) to 3-8 bytes of entropy, making private key recovery trivial. [7de87cd350aa2fef-vuln] A separate eMudhra bug involved a custom Python script that reduced eight ECDSA private keys to a single byte and processed eight RSA keys in host memory outside HSM protection. [c13c660071cbc757-vuln]

Unlike traditional CA compromises (theft, policy violations, misuse), generation failures create cryptographically weak keys that appear valid but can be brute-forced.

## Investigation path
1. **When a CA compromise is reported**, determine the failure mode first: was the private key stolen, or is it cryptographically weak? For weak keys, request the ceremony logs, HSM operation records, and key generation source code. [7de87cd350aa2fef-vuln]
2. **Test actual private key strength**, not just input parameters. If you have access to the public certificate, attempt to brute-force the private key with a reduced keyspace. For eMudhra's case, 256 possible values (single byte) were testable in seconds, demonstrating catastrophic weakness. [c13c660071cbc757-vuln]
3. **Map the key generation pipeline**: Identify every transformation step from initial random generation through wrap/unwrap, encoding, serialization, and storage. Each step must preserve entropy. [7de87cd350aa2fef-vuln] [c13c660071cbc757-vuln]
4. **Investigate custom scripts and tooling**: Check for custom Python scripts, shell scripts, or other automation used for HSM operations (key transfer between vendors, batch key generation, ceremony initialization). These are high-risk because they may lack the same validation as vendor-provided tools. For eMudhra, a custom Python script used for HSM vendor key transfer contained the bugs. [c13c660071cbc757-vuln]
5. **For wrap/unwrap operations specifically**, verify that the wrapping key, algorithm, and unwrapping process correctly handle the full key size. Check for:
   - Size truncation during wrap (e.g., wrapping a 384-bit key as if it were 256-bit).
   - Padding or encoding issues that collapse the key space.
   - Endianness mismatches between wrap and unwrap.
   - Incorrect length parameters passed to HSM commands. [7de87cd350aa2fef-vuln]
6. **Check for HSM CPS violations**: Verify that RSA private keys are never processed in host memory outside the HSM. Certificate Practice Statements typically require all private key operations to occur within the HSM boundary. The eMudhra incident violated CPS §6.2.6 by handling keys in host process memory. [c13c660071cbc757-vuln]
7. **Retrospective analysis of CRLs and certificates**: Review historical CRLs for signatures that don't match the expected signing key. Mismatched signatures are early warning signs of faulty key generation. For eMudhra, a June 2025 incident with mismatched CRL signatures was an early indicator, but the root cause was not investigated at the time. [c13c660071cbc757-vuln]
8. **Verify post-generation validation procedures**: Check whether the CA validates generated key strength (entropy testing, bit distribution analysis) and confirms that keys used for certification match those originally created in the HSM. eMudhra did not perform these checks. [c13c660071cbc757-vuln]
9. **Assess trust store impact** by mapping where the compromised certificates are trusted:
   - System trust stores (OpenSSL, SChannel, NSS) usually update via vendor patches.
   - Language runtimes with independent X.509 implementations (Go crypto/x509, Rust webpki, Java KeyStore) create separate trust boundaries.
   - Embedded systems, VPNs, IoT firmware, and static binaries may bundle stale trust stores.
   - Check whether revocation (CRL/OCSP) is enforced; distrust-by-hash fixes (like Go's SPKI SHA-256 filtering) survive offline/airgapped environments where revocation fails. [7de87cd350aa2fef-vuln]
10. **Reproduce key recovery** if you have access to weak certificates. For entropy collapsed to single digits, brute-force or mathematical attacks become feasible. For eMudhra's 3-8 byte keys, recovery would be trivial. [7de87cd350aa2fef-vuln] [c13c660071cbc757-vuln]

## Variant hypotheses
- Other CA key generation ceremonies using the same HSM vendor, software, or process may contain identical wrap/unwrap flaws or custom script bugs. [7de87cd350aa2fef-vuln] [c13c660071cbc757-vuln]
- If one ceremony on a specific date failed, check other ceremonies from the same day or using the same operator/configuration. [7de87cd350aa2fef-vuln]
- Wrap/unwrap bugs may affect other key types (RSA, Ed25519) generated with the same tooling, not just P-384 ECDSA. [7de87cd350aa2fef-vuln]
- Custom scripts used for HSM operations in other CAs may have similar validation gaps. [c13c660071cbc757-vuln]

## Detection ideas
- For existing certificates, test if the public key has unexpectedly low entropy by analyzing its bit distribution or attempting recovery with reduced search spaces.
- Monitor for CA intermediates with creation dates clustered around known ceremony dates; if one ceremony failed, others from the same window are suspect.
- In environments with custom X.509 implementations, check if they enforce revocation or rely on distrust-by-hash; the latter is more reliable for offline scenarios. [7de87cd350aa2fef-vuln]
- Alert on CRL signature mismatches where the signing key doesn't correspond to the expected CA certificate—this was an early warning sign in the eMudhra case. [c13c660071cbc757-vuln]
- Monitor Certificate Transparency logs for CAs issuing multiple intermediates in short time windows, especially after reported incidents or vendor patches. [c13c660071cbc757-vuln]

## Pitfalls
- A CA's revocation alone doesn't protect all environments. Go's CVE-2026-111943 required explicit distrust patches because Go's crypto/x509 may use embedded or stale root pools that ignore revocation. [7de87cd350aa2fef-vuln]
- Browsers blocking certificates doesn't mean VPNs, enterprise proxies, load balancers, IoT devices, or container runtimes do; each trust boundary must be checked separately. [7de87cd350aa2fef-vuln]
- Key generation testing after a compromise may not reveal the flaw if the bug was environmental (e.g., specific HSM firmware version, operator error during one ceremony). Request historical ceremony records, not just current test runs.
- Anomalous behavior in cryptographic operations (like CRL signature mismatches) should trigger root-cause investigation, not just operational fixes—they may indicate deeper key handling failures. [c13c660071cbc757-vuln]
- Don't assume vendor-provided tools are the only risk; custom scripts written by CA operators or integrators may have even less validation than commercial software. [c13c660071cbc757-vuln]

## Sources
- 7de87cd350aa2fef-vuln: https://blog.talosintelligence.com/compromised-intermediate-certificates/ (eMudhra intermediate CA key generation flaw, P-384 entropy collapse to 3-8 bytes)
- c13c660071cbc757-vuln: https://www.bleepingcomputer.com/news/security/emudhra-revokes-8-more-ca-certificates-after-private-key-mishap/ (eMudhra custom Python script bug, ECDSA keys reduced to single byte, RSA keys in host memory, June 2025 CRL mismatch early warning)
