---
agent: hunter
version: 1
updated: '2026-12-15'
last_confirmed: '2026-12-15'
sources: 1
claims: 23
single_source_claims: 23
uncited_claims: 0
confidence: low
from_proposal: 20261129-125015.json
---

# Compromised or weak-key CA / intermediate certificates: trust-store exposure hunting

## When it applies
- A CA or intermediate is distrusted because its private key is (or may be) recoverable or compromised. Example: eight eMudhra intermediates (six TLS, two code-signing) under the emSign G3 roots were generated with 3–8 bytes of entropy instead of 384 bits. A wrap/unwrap flaw in the April 30, 2025 key ceremony caused it [7de87cd350aa2fef].
- The job is exposure hunting, not IR: find every client that still trusts the bad intermediates, then look for fraudulent certificates or MITM on exactly those clients [7de87cd350aa2fef].
- One source so far (Talos). Treat specific numbers as a lead [7de87cd350aa2fef].

## Triage signals
- A browser/OS distrust announcement, a Mozilla bug or CCADB entry, or a language-runtime CVE that ships a hardcoded SPKI blocklist. Go shipped patched releases for this case because crypto/x509 does not reliably check revocation [7de87cd350aa2fef].
- Assets with static or embedded trust stores: containers, IoT/embedded firmware, VPN clients and gateways, proxies, load balancers, CI/CD runners [7de87cd350aa2fef].
- Code-signing intermediates in scope: binaries signed under them can look legitimate to anything that trusts the root [7de87cd350aa2fef].

## Investigation path (ordered)
1. **Understand the root cause before hunting.** The failure here was in key material generation (entropy collapsed during wrap/unwrap), not a stolen key. Anyone who reproduces the weakness can recover the private key, so treat every client that trusts these intermediates as exposed, not only those that saw a suspicious handshake [7de87cd350aa2fef].
2. **Get canonical certificate identity from CCADB/Mozilla bug**: CCADB IDs, serials, SHA-256 fingerprints and SPKI hashes. Use SPKI for blocklists because re-issued certs share the key [7de87cd350aa2fef].
3. **Map trust boundaries by category**: system libraries (SChannel/OpenSSL/macOS), language runtimes (Go, Java), application bundles (VPN clients, IoT firmware, appliances). For each, record whether revocation is enforced. Each is an independent trust boundary, and a browser blocklist does not reach the others [7de87cd350aa2fef].
4. **Go runtime inventory**: Go's crypto/x509 does its own chain verification and often uses embedded or legacy root pools that ignore revocation. This affects cloud-native tooling such as Docker, Kubernetes, Terraform and Prometheus. List binaries and images built with Go versions before the patched releases (`go version -m <binary>` prints the toolchain version), then join that list with outbound TLS usage [7de87cd350aa2fef].
5. **TLS-terminating appliances**: VPN gateways and enterprise proxies keep their own trust stores. Check vendor patch status or remove the roots/intermediates by hand [7de87cd350aa2fef].
6. **Certificate Transparency sweep**: query CT logs for leaf certificates issued under the affected intermediates between the ceremony date and revocation. Any leaf for an unexpected domain counts as a fraud candidate [7de87cd350aa2fef].
7. **Network telemetry**: look for handshakes whose chain includes an affected intermediate. Zeek ssl.log `cert_chain_fps` joined to x509.log `fingerprint` (my reconstruction, not from the card) shows the whole chain. Suricata's `tls.cert_fingerprint` covers the leaf only [7de87cd350aa2fef].
8. **Code-signing**: list binaries whose Authenticode chain ends at the affected CS intermediates. Rely on provenance checks (lockfile hashes, known-good signer keys) instead of trusting the certificate [7de87cd350aa2fef].
9. **Ceremony assurance (for your own PKI)**: test the entropy of the generated key material itself, not only the input parameters. Wrap/unwrap can collapse entropy without failing input validation [7de87cd350aa2fef].

## Detection ideas
- **Trust-bundle sweep (YARA, from card)**: run it over container image layers, firmware dumps and app install directories to find bundles that still carry the intermediates. A hit means exposure, not compromise [7de87cd350aa2fef].
```yara
rule Bundle_Contains_eMudhra_G3_Intermediates {
  strings:
    $root1 = "emSign Root TLS CA - G3" ascii wide
    $root2 = "emSign Root CS CA - G3" ascii wide
    $i1 = "EM EV TLS CA - G3B" ascii wide
    $i2 = "EM OV TLS CA - G3B" ascii wide
    $i3 = "EM DV TLS CA - G3B" ascii wide
    $i4 = "EM EV TLS CA - G3C" ascii wide
    $i5 = "EM OV TLS CA - G3C" ascii wide
    $i6 = "EM DV TLS CA - G3C" ascii wide
    $i7 = "EM OV CS CA - G3B" ascii wide
    $i8 = "EM OV CS CA - G3C" ascii wide
  condition:
    any of ($root*) and any of ($i*)
}
```
  It misses DER-only bundles where names aren't plain strings in the expected encoding, and stores holding only hashes. Pair it with a script that parses the certificates [7de87cd350aa2fef].
- **Chain hunt (Zeek, reconstructed)**: `ssl.log` rows whose `cert_chain_fps` contains any affected intermediate SHA-256 from the expiring IOC store. Baseline: legitimate eMudhra customers will match before revocation, so the follow-up question is whether the leaf is one you expect [7de87cd350aa2fef].
- **Go runtime exposure (heuristic, from card)**: Go binaries/images below the patched versions that make external TLS connections, especially static containers. Prioritise those connecting to previously unseen domains [7de87cd350aa2fef].
- Snort SIDs 67363–67374 cover the eight fingerprints at TLS inspection points [7de87cd350aa2fef].

## Pitfalls
- The card's "Suricata" rules match SHA-256 bytes against `tls.cert_fingerprint`. In Suricata that keyword is the leaf's SHA-1 colon-hex string, so they won't fire as written. They are really Snort content. Rewrite them before deploying (my note) [7de87cd350aa2fef].
- The card's KQL uses `TlsCertificateFingerprint`/`TlsIntermediateCertificateFingerprint`, which do not exist in DeviceNetworkEvents. Port it to whatever TLS log you actually have (Zeek/Corelight) [7de87cd350aa2fef].
- Browser vendor distrust does not cover Go/Java runtimes, appliances or firmware. Don't close the case on "Chrome/Mozilla blocked it" [7de87cd350aa2fef].
- Code-signing exposure is hard to see after the fact. Put the effort into provenance controls rather than retro-hunting signatures [7de87cd350aa2fef].

## Sources
- 7de87cd350aa2fef-hunter: https://blog.talosintelligence.com/compromised-intermediate-certificates/
