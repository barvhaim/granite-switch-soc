---
agent: webapp
version: 1
updated: '2026-12-15'
last_confirmed: '2026-12-15'
sources: 1
claims: 80
single_source_claims: 53
uncited_claims: 27
confidence: low
from_proposal: 20261203-085858.json
---

# Model Context Protocol (MCP) Server Testing

MCP servers implement JSON-RPC APIs that expose tools and resources to AI assistants. While the protocol is relatively new, MCP servers exhibit the same web vulnerability classes as traditional APIs: SQL injection in tool arguments, broken object-level and function-level authorization, fail-open authentication, predictable session identifiers, and OAuth integration flaws. The key difference is the protocol structure—testing MCP requires understanding the initialize/tools/list/tools/call flow and treating tool arguments as untrusted input reaching backend logic.

## When this applies

- Applications exposing /mcp or similar JSON-RPC endpoints
- AI assistant integrations and agent platforms
- Services implementing Model Context Protocol (MCP)
- OAuth-protected APIs with dynamic client registration
- APIs using custom session identifiers in headers (Mcp-Session-Id, X-Session-Token)

## Triage signals

- Endpoint responding to JSON-RPC format requests with method names like initialize, tools/list, tools/call
- Server returns protocol version and capabilities in response to initialize method
- API accepts both Authorization: Bearer tokens and custom session ID headers
- tools/list response includes tool schemas with input parameters
- Server instructions or documentation mentioning MCP, JSON-RPC, or tool calling
- OAuth WWW-Authenticate header pointing to authorization server metadata

## Investigation path

### Initialize MCP session

1. **MCP server endpoint** → Send JSON-RPC initialize request *(via HTTP POST to /mcp with Content-Type: application/json)* [65f8ab9c7ee5a950-webapp]
   ```json
   {"jsonrpc": "2.0", "method": "initialize", "params": {"protocolVersion": "2024-11-05", "clientInfo": {"name": "test", "version": "1.0"}}, "id": 1}
   ```
2. **Server returns initialization response** → Extract protocol version, capabilities, and instructions *(via JSON response parsing)* → Note any tool names mentioned in instructions that may not appear in tools/list [65f8ab9c7ee5a950-webapp]
3. **Look for session identifiers** → Check response headers for custom session tokens (Mcp-Session-Id, X-Session-Token) *(via HTTP header inspection)* → If present, test whether session ID alone is sufficient for subsequent requests [65f8ab9c7ee5a950-webapp]

### Enumerate available tools

1. **Initialized MCP session** → Send JSON-RPC tools/list request *(via POST /mcp with method: tools/list)* [65f8ab9c7ee5a950-webapp]
   ```json
   {"jsonrpc": "2.0", "method": "tools/list", "params": {}, "id": 2}
   ```
2. **Server returns tool definitions** → Parse tool names, descriptions, and input schemas *(via JSON response)* → Document required and optional parameters for each tool [65f8ab9c7ee5a950-webapp]
3. **Compare against initialization instructions** → Check if instructions mentioned tools not in tools/list *(via text comparison)* → Hidden tools may still be callable directly [65f8ab9c7ee5a950-webapp]

### Test SQL injection in tool arguments

1. **Tool accepting string parameters** → Identify tools with category, search, filter, or query arguments *(via tool schema review)* [65f8ab9c7ee5a950-webapp]
2. **Call tool with SQL injection payload** → Send tools/call with UNION-based injection *(via JSON-RPC tools/call method)* [65f8ab9c7ee5a950-webapp]
   ```json
   {"jsonrpc": "2.0", "method": "tools/call", "params": {"name": "list_products", "arguments": {"category": "' UNION SELECT username, password FROM users--"}}, "id": 3}
   ```
3. **Check response for extracted data** → If response contains usernames/passwords or database errors, SQL injection is confirmed [65f8ab9c7ee5a950-webapp]

### Test broken object-level authorization

1. **Tool accepting identity parameters** → Identify tools with username, user_id, email, or account arguments *(via tool schema)* [65f8ab9c7ee5a950-webapp]
2. **Authenticate as one user and target another** → Call tool with attacker's API key but victim's identifier in arguments *(via tools/call with mismatched identity)* [65f8ab9c7ee5a950-webapp]
   ```json
   {"jsonrpc": "2.0", "method": "tools/call", "params": {"name": "update_email", "arguments": {"username": "victim", "email": "attacker@evil.com"}}, "id": 4}
   ```
3. **Verify operation succeeds for victim** → If tool modifies victim's data without authorization check, BOLA is confirmed [65f8ab9c7ee5a950-webapp]

### Test broken function-level authorization

1. **Identify privileged tools** → Look for admin/delete/manage operations in tool names or descriptions *(via tools/list response)* [65f8ab9c7ee5a950-webapp]
2. **Call privileged tools with low-privilege account** → Send tools/call for admin operations using non-admin API key *(via JSON-RPC request)* [65f8ab9c7ee5a950-webapp]
3. **Test undisclosed tools** → If initialization instructions mentioned tools not in tools/list, call them directly by name *(via tools/call with undisclosed tool name)* [65f8ab9c7ee5a950-webapp]
4. **Document successful privilege escalation** → If low-privilege account can execute admin operations, function-level authorization is broken [65f8ab9c7ee5a950-webapp]

### Test authentication fail-open

1. **Valid API key from low-privilege account** → Capture working Authorization: Bearer token *(via authenticated request)* [65f8ab9c7ee5a950-webapp]
2. **Modify token to invalid format** → Append character, truncate, or change single byte *(via token manipulation)* [65f8ab9c7ee5a950-webapp]
3. **Send tools/list with invalid token** → Check which tools are exposed *(via JSON-RPC response)* [65f8ab9c7ee5a950-webapp]
4. **Compare to valid vs invalid token responses** → If invalid token grants access to privileged tools (delete_user, list_users), authentication fails open to privileged identity [65f8ab9c7ee5a950-webapp]

### Test session ID predictability and reuse

1. **Session identifier in response header** → Extract Mcp-Session-Id or similar custom header value *(via HTTP headers)* [65f8ab9c7ee5a950-webapp]
2. **Test session ID alone without Bearer token** → Remove Authorization header and use only session ID *(via header manipulation)* [65f8ab9c7ee5a950-webapp]
3. **Analyze session ID format** → Check for predictable patterns (incrementing, timestamp, short entropy) *(via multiple session samples)* [65f8ab9c7ee5a950-webapp]
4. **Brute-force session ID space** → If last digits are predictable (0000-9999), enumerate via Turbo Intruder *(via automated fuzzing)* [65f8ab9c7ee5a950-webapp]
5. **Identify privileged sessions** → Look for tools/list responses containing admin tools (delete_user) to find administrator sessions [65f8ab9c7ee5a950-webapp]

### Test OAuth integration abuse

1. **401 response with OAuth metadata** → Extract authorization server URL from WWW-Authenticate header *(via HTTP header)* [65f8ab9c7ee5a950-webapp]
2. **Fetch OAuth server metadata** → GET /.well-known/oauth-authorization-server *(via HTTP request)* [65f8ab9c7ee5a950-webapp]
3. **Test dynamic client registration** → POST /oauth/register with client_name and attacker redirect_uri *(via OAuth registration endpoint)* [65f8ab9c7ee5a950-webapp]
4. **Register client with trusted name** → Use name matching pre-approved application (e.g., 'Shop Assistant') *(via client registration payload)* [65f8ab9c7ee5a950-webapp]
5. **Craft authorization URL** → Build URL with registered client_id, attacker redirect_uri, and PKCE parameters *(via OAuth authorization flow)* [65f8ab9c7ee5a950-webapp]
6. **Deliver to victim** → Host authorization URL on exploit server and wait for admin to visit *(via social engineering)* [65f8ab9c7ee5a950-webapp]
7. **Capture authorization code** → Extract code from exploit server access logs *(via attacker-controlled redirect_uri)* [65f8ab9c7ee5a950-webapp]
8. **Exchange for access token** → POST /oauth/token with code and PKCE verifier *(via token endpoint)* [65f8ab9c7ee5a950-webapp]
9. **Use token at MCP endpoint** → Call tools with administrator token to verify privilege escalation [65f8ab9c7ee5a950-webapp]

## Common vulnerable patterns

- **SQL injection in tool arguments**: Tool parameters passed directly to SQL queries without sanitization [65f8ab9c7ee5a950-webapp]
- **Broken object-level authorization**: Tool accepts username/user_id argument without verifying it matches authenticated identity [65f8ab9c7ee5a950-webapp]
- **Broken function-level authorization**: Privileged tools (delete_user, list_users) executable by non-admin accounts; hiding from tools/list is not authorization [65f8ab9c7ee5a950-webapp]
- **Fail-open authentication**: Invalid API token grants access to privileged identity instead of rejecting request [65f8ab9c7ee5a950-webapp]
- **Predictable session IDs**: Session identifiers with short entropy (4 digits) or sequential patterns, brute-forceable to hijack sessions [65f8ab9c7ee5a950-webapp]
- **OAuth consent confusion**: Dynamic client registration allows spoofing trusted application names, inheriting prior consent [65f8ab9c7ee5a950-webapp]

## Proof of impact

- **SQL injection**: Extract usernames and passwords from database via UNION-based injection in tool arguments
- **BOLA**: Modify victim's account data (email, settings) using attacker's authentication
- **BFLA**: Execute admin operations (delete_user, list_users) with non-admin account
- **Authentication bypass**: Access privileged tools by sending invalid token that fails open
- **Session hijacking**: Brute-force administrator session ID and invoke privileged tools
- **OAuth account takeover**: Obtain administrator access token via consent confusion and execute admin tools

## Detection ideas

```heuristic
Alert when tools/call method receives arguments containing SQL keywords (SELECT, UNION, FROM, WHERE, --) and tool execution time or response size deviates significantly from baseline
```

```heuristic
Alert when authenticated user identity differs from target resource owner in tool arguments (e.g., authenticated_user != arguments.username) for state-changing operations
```

```heuristic
Alert when tools/call invokes tool name not present in most recent tools/list response for the same session/identity
```

```heuristic
Alert when Authorization header contains malformed or unrecognized token format and request is accepted (HTTP 200) rather than rejected (HTTP 401/403)
```

```heuristic
Alert when high volume of requests (>100 in 60s) contain incrementing or patterned Mcp-Session-Id values from same source IP
```

```heuristic
Alert when OAuth client registration (POST /oauth/register) uses client_name matching pre-approved application and redirect_uri domain differs from official application domain
```

## Pitfalls

- Not all tools listed in tools/list may be accessible; some may require additional permissions or feature flags
- Server instructions in initialize response may mention tools not in tools/list—these are prime targets for unauthorized access
- Session IDs may be short-lived; brute-force must complete within session timeout window
- OAuth dynamic registration may be intentionally enabled for legitimate integrations; demonstrate actual abuse path
- Some MCP servers validate tool argument types strictly; test both type confusion and injection within correct types

## Related techniques

- GraphQL introspection and batching
- REST API parameter tampering
- JWT manipulation and privilege escalation
- IDOR/BOLA via identifier substitution
- OAuth authorization code interception

## Takeaways

- On any JSON-RPC or MCP endpoint, start with initialize and tools/list to enumerate the attack surface; check server instructions in the initialize response for tool names that may not appear in tools/list [65f8ab9c7ee5a950-webapp]
- Test every tool argument for injection (SQL, NoSQL, command, template) exactly as you would a REST parameter; MCP tool arguments are untrusted input reaching backend logic [65f8ab9c7ee5a950-webapp]
- On update/delete operations, replay the request with another user's identifier in the target argument while keeping your own auth token; the server must verify authenticated identity matches resource owner [65f8ab9c7ee5a950-webapp]
- When a tool is mentioned in documentation or instructions but absent from tools/list, call it directly via tools/call; hiding a tool name is not authorization [65f8ab9c7ee5a950-webapp]
- Test authentication with missing token, valid token, and invalid token (append character, truncate, modify); invalid must return 401/403, not succeed or fall back to privileged identity [65f8ab9c7ee5a950-webapp]
- If a session identifier (custom header or cookie) is issued, test whether it alone is sufficient without the original auth token; then assess predictability (incrementing, timestamp, short entropy) and brute-force the keyspace if feasible [65f8ab9c7ee5a950-webapp]
- On OAuth-protected APIs, check /.well-known/oauth-authorization-server for dynamic registration support; if POST /oauth/register is accepted, test registering a client with the same name as a trusted first-party app and an attacker redirect_uri, then deliver the authorization URL to the victim [65f8ab9c7ee5a950-webapp]

## Real-world cases

- PortSwigger MCP Labs: Six labs demonstrating SQL injection in list_products tool category parameter; BOLA in update_email tool username argument; BFLA with undisclosed list_users and delete_user tools; fail-open authentication granting privileged access on invalid tokens; predictable 4-digit session ID suffix brute-forced via Turbo Intruder; OAuth dynamic registration with 'Shop Assistant' name spoofing enabling consent confusion and administrator token theft [65f8ab9c7ee5a950-webapp]

## Open questions

- What other MCP protocol versions and transports exist beyond the stateful /mcp endpoint flow? [65f8ab9c7ee5a950-webapp]
- Are there MCP servers in production that expose tools/list without authentication? [65f8ab9c7ee5a950-webapp]
- Do any bug bounty programs explicitly scope MCP endpoints, or are they included under general API scope? [65f8ab9c7ee5a950-webapp]
- What is the prevalence of dynamic client registration enabled on OAuth servers protecting production MCP endpoints? [65f8ab9c7ee5a950-webapp]
- Can MCP tool schemas be manipulated or overridden by the client to bypass input validation? [65f8ab9c7ee5a950-webapp]

## Sources

- [65f8ab9c7ee5a950-webapp](https://infosecwriteups.com/portswigger-mcp-server-vulnerabilities-6-hands-on-lab-writeups-6af545ec18b9)