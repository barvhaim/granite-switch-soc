---
agent: vuln
version: 1
updated: '2026-12-15'
last_confirmed: '2026-12-15'
sources: 2
claims: 16
single_source_claims: 12
uncited_claims: 0
confidence: medium
from_proposal: 20261205-220743.json
---

# TLS peer authentication bypass in clients and integration connectors

(Related, not loaded here: playbooks/mtls-certificate-chain-validation.md covers chain validation.)

## When it applies
- Auditing TLS client stacks (language runtimes, embedded TLS) or HTTP clients inside integration connectors that carry secrets. [bb42441983ef0001, 2b22b4c7e280fddc]
- Advisories saying "MitM", "server impersonation" or "improper certificate validation" (CWE-295). [bb42441983ef0001, 2b22b4c7e280fddc]

## Root cause patterns
1. **State machine accepts a missing message.** The Erlang/OTP TLS 1.2 client accepts a handshake with NO Certificate message and an unsigned ServerKeyExchange (anonymous ECDH) while an authenticated ECDHE_RSA suite was negotiated, and treats the peer as authenticated. TLS 1.3 is not affected. [bb42441983ef0001]
2. **Verification simply off.** The SMSEagle OpenOTP connector (1.0–1.1) does not validate the server certificate, and it also sends credentials and message content as URL parameters. [2b22b4c7e280fddc]

## Investigation path
1. **Map every trust-critical handshake message** (Certificate, ServerKeyExchange signature, CertificateVerify). For each, ask: what if it is absent, not just invalid? Tests with a self-signed certificate miss the absent-certificate case. [bb42441983ef0001]
2. **Check anonymous suite isolation.** Confirm the ECDH_anon/DH_anon code paths cannot be reached when an authenticated suite was negotiated, and that skipping a step fails the handshake. [bb42441983ef0001]
3. **Test with a malicious server.** Write a TLS 1.2 server that negotiates ECDHE_RSA, omits Certificate and sends an unsigned ServerKeyExchange. If the client completes the handshake with verify enabled, the bug is confirmed. [bb42441983ef0001]
4. **For connectors, read the HTTP client initialisation.** Look for SSL_VERIFY_NONE, InsecureSkipVerify, verify=False, CURLOPT_SSL_VERIFYPEER=0, or empty or always-true verification callbacks. [2b22b4c7e280fddc]
5. **Confirm by proxying** the connector through a self-signed MitM proxy. If the connection succeeds silently, the bug is confirmed. [2b22b4c7e280fddc]
6. **Check how requests are built near authentication code.** Credentials in GET parameters leak to proxy, load-balancer and server logs even when TLS is correct. That gives extra places to show impact. [2b22b4c7e280fddc]
7. **When reviewing a fix,** check whether both issues were fixed (verification AND moving credentials out of the URL). [2b22b4c7e280fddc]

## Variant hypotheses
- Other TLS 1.2 implementations: look for optional-message handling where authentication is never re-checked after the message is skipped. [bb42441983ef0001]
- In patch diffs of TLS stacks, look at changes to message-presence checks and signature-verification order. [bb42441983ef0001]
- Other connectors from the same vendor, and other SMS/OTP gateways crossing organisational boundaries. [2b22b4c7e280fddc]

## Pitfalls
- Exploitation needs a network position (MitM). State that precondition in impact. [2b22b4c7e280fddc, bb42441983ef0001]
- Both cards are advisory-level. Neither shows the exact code path, so reproduce before you rate it. [bb42441983ef0001, 2b22b4c7e280fddc]

## Sources
- bb42441983ef0001: https://thehackernews.com/2026/11/critical-erlangotp-tls-flaw-could-let.html
- 2b22b4c7e280fddc: https://cert.pl/en/posts/2026/11/CVE-2026-127118/
