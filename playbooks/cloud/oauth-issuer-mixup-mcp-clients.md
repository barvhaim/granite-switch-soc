---
agent: cloud
version: 3
updated: '2026-11-04'
last_confirmed: '2026-11-04'
sources: 1
claims: 19
single_source_claims: 8
uncited_claims: 11
confidence: low
from_proposal: 20261104-143938.json
---

# OAuth issuer mix-up in MCP and other agent/tool client SDKs

## When it applies
- Reviewing or responding to an OAuth-enabled client that connects to remote MCP servers or other resource servers, where the resource server advertises its authorization server (RFC 9728 protected resource metadata).
- Refresh tokens or client secrets for an AI-tool integration may have leaked, or an MCP server may be malicious or compromised.
- Affected SDKs (CVE-2026-115563, CVE-2026-104850; GHSA-qx49-fqc8-xw99, GHSA-6qxp-vccf-f47h; CVSS 7.5):
  - Python `mcp` 1.9.1–1.29.1 and 2.0.0a1–pre-2.2.0. Fixed in 1.30.0 / 2.2.0.
  - TypeScript `@modelcontextprotocol/sdk` 1.12.0–1.30.1 (fixed in 1.31.0) and `@modelcontextprotocol/client` 2.0.0–2.1.0 (fixed in 2.2.0). [86776afe0b0cd739-cloud]

## Core invariant
Discovering an authorization server must never entitle the client to send it credentials issued by a different server. Before any credential-bearing request, require `credential_issuer == selected_authorization_server`. [86776afe0b0cd739-cloud]

## Triage signals
- Code that picks the AS straight from remote metadata. Example: Python `oauth2.py` sets `auth_server_url = prm.authorization_servers[0]` and then POSTs the stored refresh_token and client auth to the token_endpoint it discovered. [86776afe0b0cd739-cloud]
- Credentials at risk: client secrets, refresh tokens, PKCE verifiers, client assertions.
- AS metadata whose `issuer` doesn't match the issuer used to build the discovery URL (RFC 8414 §3.3). Also a token_endpoint hosted on the MCP origin itself.

## Investigation path
1. Find where the AS URL is selected. Check every path: protected resource metadata, the legacy `/.well-known/oauth-authorization-server` fallback on the MCP origin, and step-up after `403 insufficient_scope`. [86776afe0b0cd739-cloud]
2. Find where stored client_id, secret and refresh_token are read (TypeScript: `provider.clientInformation()`, `provider.tokens()`, `refreshAuthorization()`).
3. Find the URL the token or refresh POST actually goes to. If the source of the credentials and the destination of the POST differ, that is the bug.
4. Check that the issuer stamp survives serialization, schema parsing and custom storage callbacks. In TypeScript 2.x the schema stripped the issuer, so the protection silently disappeared. [86776afe0b0cd739-cloud]
5. Remediation check, done as one task: upgrade the SDK, configure `issuer`/`expectedIssuer`, and migrate or clear stored credentials that have no issuer. Look for opt-outs (`skipIssuerMetadataValidation: true`, direct `fetchToken()` calls or other lower-level helpers). Fix-side names: `validate_metadata_issuer`, `discardIfIssuerMismatch`, `AuthorizationServerMismatchError`. [86776afe0b0cd739-cloud]
6. If exposure is suspected, revoke and rotate refresh tokens and client secrets at the legitimate AS, then check its logs for redemptions from unexpected IPs. Whether a stolen token can be redeemed depends on the AS's binding and rotation; the post doesn't demonstrate it. [86776afe0b0cd739-cloud]

## Detection ideas
- Log the token_endpoint host per client_id. Alert when it changes from the recorded issuer, or when a refresh_token grant goes to a host outside the allowlist (application telemetry or egress proxy). [86776afe0b0cd739-cloud]
- Alert on AS metadata responses where `issuer` doesn't equal the discovery issuer.

## Pitfalls
- The Python warning for missing issuer config is a `DeprecationWarning`, which is hidden by default. Treat missing issuer configuration as a finding in its own right. [86776afe0b0cd739-cloud]
- In TypeScript, legacy records without a stamp get associated with the first AS selected after the upgrade. Whether that can be abused has not been evaluated.
- No in-the-wild exploitation or public PoC has been reported. Rate exposure, not compromise.

## Sources
- 86776afe0b0cd739-cloud: https://hackernoon.com/the-mcp-server-chose-the-token-endpoint-two-official-sdks-trusted-it?source=rss