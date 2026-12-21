---
agent: vuln
version: 5
updated: '2026-11-04'
last_confirmed: '2026-11-04'
sources: 2
claims: 27
single_source_claims: 17
uncited_claims: 10
confidence: medium
from_proposal: 20261104-134609.json
---

# OAuth clients: issuer confusion and credential binding (discovery-driven token endpoints)

## When it applies
- A client (agent framework, MCP client, SDK) discovers its authorization server at runtime from metadata that a possibly untrusted resource server supplies. Examples are RFC 9728 protected resource metadata and RFC 8414 AS metadata.
- The client stores client registrations, client secrets, refresh tokens or assertion keys and reuses them across sessions.
- Supply-chain compromises targeting package ecosystems (npm, PyPI) where lifecycle scripts harvest OAuth credentials, GitHub tokens, or cloud credentials. [fa44b44a1fa5a7ac-vuln]

## Root cause pattern
The client makes two trust decisions without linking them:
1. Which authorization server to talk to. This comes from `authorization_servers[0]` in resource metadata, followed by `token_endpoint` from the discovered metadata.
2. Which stored credentials to send. These are loaded from the store without checking which issuer minted them.

A malicious resource server can advertise an attacker-controlled authorization server. The SDK then sends stored secrets or refresh tokens to it. Two things make this worse: the metadata `issuer` is not validated against the discovery URL (RFC 8414 §3.3) on every path, and the legacy origin-based fallback lets metadata served from the resource origin claim another issuer while pointing `token_endpoint` back at the resource. [86776afe0b0cd739-vuln]

In supply-chain compromises, malicious package lifecycle scripts (preinstall, postinstall) harvest credentials from environment variables, CI/CD secrets, cloud metadata services, and developer credential stores (npm tokens, GitHub tokens, cloud API keys, SSH keys) and exfiltrate them to attacker-controlled endpoints. [fa44b44a1fa5a7ac-vuln]

## Investigation path
1. Map every credential type (client_secret, refresh_token, private_key_jwt assertion) to the code that loads it. Then map every request that sends it: refresh, token exchange, direct fetchToken helpers. [86776afe0b0cd739-vuln]
2. For each sending request, ask whether the target endpoint is bound to the issuer that minted the credential. The required invariant is credential_issuer == selected_authorization_server, checked before any request that carries a credential. [86776afe0b0cd739-vuln]
3. Enumerate the discovery paths: RFC 9728 resource metadata, RFC 8414 well-known, OIDC config, legacy origin fallback, and step-up/re-auth flows. Confirm that the issuer equality check runs on every one of them. [86776afe0b0cd739-vuln]
4. Look for places where the protection is quietly lost:
   - Schema parsing or serialization that strips the `issuer` field from stored objects.
   - Storage wrappers that drop unknown fields.
   - Flags like `skipIssuerMetadataValidation`.
   - Optional issuer parameters that default to whatever the server advertises. [86776afe0b0cd739-vuln]
5. Review the upgrade migration. Credentials stored without an issuer stamp must be cleared or explicitly bound. They must not be adopted by the first server the client sees after upgrade. [86776afe0b0cd739-vuln]
6. Reproduce against a running target before calling it confirmed. Stand up a malicious resource server that advertises your own authorization server, then capture the refresh_token/client_secret POST. Also check whether a captured refresh token can be redeemed without client authentication. [86776afe0b0cd739-vuln]
7. **For supply-chain credential harvesting**: Check package.json for preinstall, postinstall, and install lifecycle scripts; analyze scripts for environment variable enumeration, cloud metadata service access (`http://169.254.169.254/`), credential file reads (`~/.npmrc`, `~/.gitconfig`, `~/.aws/credentials`, `~/.ssh/`), or network exfiltration. [fa44b44a1fa5a7ac-vuln]

## Variant hypotheses
- Other agent frameworks and OAuth SDKs that do dynamic client registration plus metadata discovery, especially ones that follow server-advertised `authorization_servers`. [86776afe0b0cd739-vuln]
- When a fix lands in one major branch (e.g. TypeScript 2.x), check the older branch and any parallel packages (client vs sdk) for the same gap. [86776afe0b0cd739-vuln]
- Package lifecycle scripts in other ecosystems (PyPI setup.py, Ruby Gemfile hooks, Go install scripts) that execute with developer or CI/CD privileges and have network access. [fa44b44a1fa5a7ac-vuln]

## Detection ideas
- Flag any credential-bearing token request whose endpoint host differs from the issuer recorded for that credential.
- Flag when `authorization_servers` changes between sessions for the same resource URL.
- Flag metadata whose issuer differs from the discovery URL, or whose token_endpoint host equals the resource host while the issuer is a different host. [86776afe0b0cd739-vuln]
- **Supply-chain detection**: Monitor for network connections from package installation processes (npm install, pip install) to non-registry endpoints, especially connections to GitHub repos, WebSockets, or cloud storage during preinstall/postinstall phases. [fa44b44a1fa5a7ac-vuln]
- Alert on environment variable enumeration or credential file reads during package lifecycle script execution in CI/CD pipelines. [fa44b44a1fa5a7ac-vuln]

## Pitfalls
- An SDK fix alone is not enough. Applications must also configure an expected issuer and migrate their stores. [86776afe0b0cd739-vuln]
- Analyses based only on advisories show no traces or proof of concept. Mark the impact as unreproduced. [86776afe0b0cd739-vuln]
- Package lifecycle scripts execute automatically during installation and have full access to the developer environment, including CI/CD secrets in runner memory. Detection must occur during the installation phase, not after deployment. [fa44b44a1fa5a7ac-vuln]

## Sources
- 86776afe0b0cd739-vuln: https://hackernoon.com/the-mcp-server-chose-the-token-endpoint-two-official-sdks-trusted-it (MCP Python/TypeScript SDK issuer binding, CVSS 7.5)
- fa44b44a1fa5a7ac-vuln: https://www.recordedfuture.com/research/h1-2026-malware-vulnerability-trends (H1 2026 supply-chain compromises, SAP CAP/Cloud MTA npm packages harvesting credentials via preinstall scripts)