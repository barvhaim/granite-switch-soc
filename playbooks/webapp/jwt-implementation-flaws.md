---
agent: webapp
version: 1
updated: '2026-12-15'
last_confirmed: '2026-12-15'
sources: 2
claims: 55
single_source_claims: 20
uncited_claims: 34
confidence: low
from_proposal: 20261130-045544.json
---

# JWT Implementation Flaws and Key Confusion

JSON Web Tokens (JWT) used for authentication and authorization often contain critical implementation flaws: missing signature validation, key confusion between token types, shared signing keys across privilege levels, and token-purpose validation failures. These issues allow attackers to forge tokens, escalate privileges, or impersonate arbitrary users.

## When this applies

- Applications using JWT for authentication or session management
- Multi-token systems with different JWT types (session, API, browser, admin, editor, viewer)
- Document collaboration and office platforms with role-based JWTs
- APIs validating JWTs without checking token purpose or audience
- Systems where multiple services share JWT signing keys

## Triage signals

- Multiple JWT types or purposes visible in API traffic (session vs. API vs. browser tokens)
- JWT endpoints that accept tokens issued for different purposes
- Error messages revealing JWT validation logic or key selection
- Different privilege levels (admin, editor, viewer, author) using JWT authentication
- Document or file access control using JWTs
- Refresh token endpoints that issue new JWTs

## Investigation path

### Test signature validation

1. **Capture valid JWT** → Extract JWT from authenticated request *(via proxy or browser tools)* → Decode payload to understand claims structure
2. **Modify user identifier** → Change user ID, username, or email in payload *(via JWT manipulation tool)* → Keep original signature [ed2cd273a7df74c9-webapp]
3. **Submit modified JWT** → Send request with modified payload and original signature *(via HTTP client)* → If accepted, signature validation is missing or broken [ed2cd273a7df74c9-webapp]
4. **Remove signature entirely** → Test with signature section removed or set to empty string *(via JWT manipulation)* → Some implementations accept unsigned tokens
5. **Test algorithm confusion** → Change alg header to 'none' or switch between HS256/RS256 *(via JWT header modification)* → Check if validation accepts mismatched algorithms

### Test token purpose validation

1. **Enumerate JWT types** → Identify different token purposes from API traffic or documentation *(via proxy logs, API docs, JavaScript analysis)* → Common types: session, browser, editor, viewer, inbox, API [f99fdb44752116a2-webapp]
2. **Cross-submit tokens** → Use low-privilege token (viewer, browser) on high-privilege endpoint (admin, editor, docbuilder) *(via token substitution)* → Example: submit Editor JWT to /docbuilder endpoint that should require DocBuilder-specific token [f99fdb44752116a2-webapp]
3. **Check key selection logic** → Observe which signing key validates which token type *(via error messages or successful validation)* → If multiple token types share a signing key, test if validators check token purpose before accepting [f99fdb44752116a2-webapp]
4. **Test view-only to write escalation** → Capture view-only JWT, submit to write/modify/delete endpoints *(via API testing)* → Document platforms often have view vs. edit token separation [f99fdb44752116a2-webapp]

### Test JWT refresh and issuance flows

1. **Capture refresh request** → Intercept JWT refresh or token issuance *(via proxy)* → Identify what claims from old token carry forward to new token
2. **Modify refresh token claims** → Change user ID or privilege level in refresh token *(via JWT manipulation)* → Submit for new token issuance [ed2cd273a7df74c9-webapp]
3. **Test if new token inherits claims** → Check if modified claims from refresh token appear in issued token *(via comparing JWT payloads)* → If signature isn't validated on refresh, arbitrary claims can be injected

### Test shared key exploitation

1. **Identify key-sharing patterns** → Look for token types that might share signing keys *(via error messages, timing analysis, or trial-and-error)* → Document platforms often use same key for browser and inbox tokens [f99fdb44752116a2-webapp]
2. **Obtain low-privilege token** → Capture browser, viewer, or public-access token *(via normal application usage)* → This token's signature proves you have the shared key
3. **Forge high-privilege token** → Create new JWT with admin/editor claims using same key *(via JWT signing)* → If key is shared and purpose not validated, high-privilege access is granted [f99fdb44752116a2-webapp]

## Common vulnerable patterns

- **Missing signature validation**: Application accepts JWTs with modified payloads and original signatures, or with no signature at all [ed2cd273a7df74c9-webapp]
- **Token purpose confusion**: Low-privilege token (viewer, browser) accepted by endpoints requiring high-privilege tokens (editor, admin, docbuilder) due to shared signing keys without purpose validation [f99fdb44752116a2-webapp]
- **Refresh token trust**: Refresh endpoints trust claims in incoming token without validating signature, allowing claim injection [ed2cd273a7df74c9-webapp]
- **Key-sharing across privilege levels**: Multiple token types with different privilege levels share the same signing key; validators check signature but not token purpose [f99fdb44752116a2-webapp]

## Proof of impact

- **Account takeover**: Demonstrate logging in as arbitrary user (admin or target victim) via forged JWT
- **Privilege escalation**: Show view-only access escalating to edit, delete, or admin capabilities
- **Data access**: Prove access to documents, files, or resources belonging to other users
- **Command execution**: Chain JWT forgery with dangerous functionality like DocBuilder, file operations, or admin APIs [f99fdb44752116a2-webapp]

## Detection ideas

**For defenders:**

```heuristic
Alert on JWT validation failures that include attempts with modified user identifiers. Log and flag requests where JWT signature is missing, invalid, or uses unexpected algorithm.
```

```heuristic
Monitor for token purpose mismatches: detect when Editor/Browser JWTs are submitted to endpoints that should require DocBuilder, Admin, or Session tokens. Check c_oAscSecretType or equivalent purpose field against endpoint requirements.
```

```heuristic
Flag token refresh flows where user identifier or privilege claims change between incoming refresh token and issued token, especially if incoming signature wasn't validated.
```

**For testing:**

1. Decode all JWTs seen in traffic and categorize by purpose/type
2. Build matrix of token types vs. endpoints
3. Test each endpoint with each token type
4. For signature bypass: modify user claim, keep signature, submit
5. For refresh flows: modify refresh token claims and observe issued token

## Pitfalls

- Some JWT libraries validate signature but application logic still needs to check claims like user ID, roles, expiration
- Token-purpose validation must happen alongside signature validation; one without the other is insufficient
- Shared signing keys aren't inherently vulnerable; lack of purpose validation when keys are shared is the bug
- Testing token manipulation may lock accounts or trigger fraud detection; use test accounts
- JWT decode tools show payload but don't validate signature; always test actual submission

## Related techniques

- JWT algorithm confusion (alg: none, HS256 vs RS256)
- JWT key confusion attacks
- Session token forgery
- OAuth token substitution

## Real-world cases

- **Edito CMS CVE-2026-59074**: JWT refresh endpoint accepted self-crafted tokens with modified user identifiers without validating signature, returning valid session tokens for arbitrary users including admins. Full account takeover via single modified JWT. [ed2cd273a7df74c9-webapp]
- **ONLYOFFICE Docs CVE-2026-113627**: The /docbuilder endpoint validated JWT using getRequestParams() which selected Inbox secret key without checking token purpose. Editor JWTs (including view-only tokens) shared the same signing key as Inbox tokens, so view-only Editor JWTs were accepted for DocBuilder operations. This enabled file read (CVE-2026-113630) and chained to container root via stolen Session JWT signing key and command injection. [f99fdb44752116a2-webapp]

## Takeaways

- On JWT refresh endpoints, craft tokens with modified user identifiers but keep original signatures; if signature isn't validated before issuance, arbitrary claims can be injected [ed2cd273a7df74c9-webapp]
- When testing document collaboration platforms, enumerate all JWT types (session, browser, editor, viewer, inbox, docbuilder) and systematically test each type against every endpoint; shared signing keys without purpose validation enable privilege escalation [f99fdb44752116a2-webapp]
- If an application has multiple token types, check which signing key validates each type; if a low-privilege token (viewer, browser) can reach an endpoint that accepts the same key but doesn't check token purpose, you can access high-privilege functionality [f99fdb44752116a2-webapp]
- For office/document platforms with DocBuilder or server-side generation APIs, test if view-only or browser tokens are accepted; these endpoints often have file-read and other dangerous primitives [f99fdb44752116a2-webapp]
- JWT signature validation and token purpose validation are separate checks; applications often implement one but not the other, so test both independently [ed2cd273a7df74c9-webapp, f99fdb44752116a2-webapp]

## Sources

- [ed2cd273a7df74c9-webapp](https://cert.pl/en/posts/2026/11/CVE-2026-59074/) - Edito CMS JWT signature bypass via refresh endpoint
- [f99fdb44752116a2-webapp](https://www.rapid7.com/blog/post/ve-from-view-only-access-to-container-root-five-vulnerabilities-in-onlyoffice-docs-fixed) - ONLYOFFICE Docs JWT purpose confusion and key sharing
