---
agent: webapp
version: 1
updated: '2026-11-04'
last_confirmed: '2026-11-04'
sources: 1
claims: 40
single_source_claims: 18
uncited_claims: 22
confidence: low
from_proposal: 20261104-140645.json
---

# Google Internal API IDOR and Filter Injection

Exploiting Google's internal debugging endpoints and public APIs with broken object-level authorization, combined with filter parameter abuse to extract UUIDs via binary search. Achieved by targeting APIs that authorize on project ID in URL path but not on resource UUID ownership.

## When this applies

- Google Cloud Platform APIs
- Internal Google debugging/workflow endpoints
- Multi-tenant APIs with project/tenant path parameters and resource UUIDs
- APIs with AIP-160 compliant filter parameters
- Any Google API behind `*.clients6.google.com` or `*.googleapis.com`

## Triage signals

- API endpoints with paths like `/projects/{pid}/resources/{uuid}`
- Filter parameters supporting comparison operators (`>`, `<=`, `>=`, `<`)
- Debug endpoints with names containing `Proto`, `Definition`, `Queue`, `Debug`
- Load balancer inconsistencies allowing routing to unpatched backends
- Discovery documents or JavaScript bundles revealing internal task types

## Investigation path

1. **Fuzz for debug endpoints** → Test for unusual API paths on `*.googleapis.com` or internal domains *(via automated fuzzing or API enumeration)* → Look for endpoints like `/v1/integrationPlatform:getProtoDefinition`, `listQuotaQueue` [647da95c60c4f886]
2. **Test filter parameter injection** → Send requests with AIP-160 filter syntax using comparison operators *(via filter parameter with `client_id>"123"` or similar)* → Observe if responses leak internal data or allow filtering beyond intended scope [647da95c60c4f886]
3. **Bypass browser domain restrictions** → Use `alt=proto` with `X-Goog-Encode-Response-If-Executable: base64` header *(via HTTP headers on `*.clients6.google.com`)* → Receive base64-encoded protobuf responses [647da95c60c4f886]
4. **Exploit IDOR in resource access** → Reference own project ID in URL path but victim UUID in resource identifier *(via API request with mixed project/resource IDs)* → If operation succeeds, authorization checks project but not UUID ownership [647da95c60c4f886]
5. **Leak victim UUIDs via filter binary search** → Use ListTestCases or similar endpoint with filter field accepting comparison operators *(via filter parameter with range queries)* → Perform binary search extracting UUIDs one hex character at a time (~128 requests per UUID) [647da95c60c4f886]
6. **Test execution with placeholder parents** → Use execution endpoints with parent paths like `versions/-` *(via test case execution API)* → Check if placeholder bypasses ancestry validation [647da95c60c4f886]
7. **Abuse internal task types in public API** → Create resources using `taskConfigsInternal` field with internal-only types *(via Application Integration API)* → Test if `PythonTask`, `GenericStubbyTypedTaskV2`, or other internal primitives execute [647da95c60c4f886]

## Related techniques

- Classic IDOR/BOLA (without UUID extraction step)
- Protobuf schema leakage for response decoding
- RPC primitive abuse for privilege escalation
- DNS race conditions during patch rollout

## Detection ideas

**For defenders:**

- Alert on filter parameters with comparison operators accessing resources outside user's tenant
- Monitor for binary search patterns: repeated filter requests narrowing UUID range character-by-character
- Detect when authorization passes for project ID but resource UUID belongs to different project
- Flag test case executions with placeholder parent paths (`versions/-`)

**For testing:**

```python
# Binary search UUID extraction
def extract_uuid_via_filter(api_client, known_test_case_id, start_char=0):
    chars = '0123456789abcdef'
    extracted = ''
    for pos in range(32):  # UUIDv4 is 32 hex chars
        for c in chars:
            filter_query = f'workflow_id>="{extracted}{c}" AND test_case_id="{known_test_case_id}"'
            response = api_client.list_test_cases(filter=filter_query)
            if response.has_results():
                extracted += c
                break
    return extracted
```

## Pitfalls

- Load balancer inconsistencies mean patched endpoints may still be exploitable for 1-2 hours if you retry repeatedly
- Not all internal task types fully function in public APIs; some reach backend code but fail validation
- Filter syntax varies by API; test both AIP-160 standard and custom implementations
- UUID extraction requires a known anchor value (like test case ID); pure brute-force is infeasible

## Takeaways

- On internal/debug APIs, test filter parameters for AIP-160 compliance (comparison operators like `>`, `<=`)—these can enable binary search extraction of supposedly secret identifiers even when direct enumeration is blocked [647da95c60c4f886]
- On Google APIs behind `*.clients6.google.com`, use `X-Goog-Encode-Response-If-Executable: base64` with `alt=proto` to bypass browser domain protections and receive binary protobuf responses as base64 [647da95c60c4f886]
- When authorization fixes are deployed, immediately retry the same request multiple times—load balancer inconsistencies may route you to backends where patches haven't propagated yet (1-2 hour window) [647da95c60c4f886]
- On APIs with resource paths like `/projects/{pid}/resources/{uuid}`, test if authorization checks the `pid` but not whether the `uuid` actually belongs to that `pid`—classic IDOR pattern in multi-tenant systems [647da95c60c4f886]
- If you can leak test case IDs or other child resource identifiers across tenants, check if execution endpoints accept placeholder parents (like `versions/-`) that bypass proper ancestry validation [647da95c60c4f886]
- When you find a proto definition leak, immediately check if it exposes internal task types or workflow primitives that shouldn't be accessible from external APIs—these often have RPC execution capabilities [647da95c60c4f886]
- On workflow/automation platforms, look for task types with names like `GenericStubbyTask`, `RPCTask`, `PythonTask` in discovery docs or JS bundles—these are high-value primitives if you can configure them [647da95c60c4f886]

## Real-world cases

- Google Cloud Integration Platform: Debug endpoint `/v1/integrationPlatform:getProtoDefinition` leaked protobuf schemas for any service; `listQuotaQueue` with filter injection leaked internal workflow queues [647da95c60c4f886]
- Google Application Integration IDOR: GetIntegrationVersion authorized on project ID in path but not UUID, allowing cross-tenant data access once UUIDs extracted [647da95c60c4f886]
- ListTestCases filter parameter supported range queries enabling binary search extraction of victim UUIDs in ~128 requests per target [647da95c60c4f886]
- Internal task types (`GenericStubbyTypedTaskV2`, `PythonTask`) partially functional in public API via `taskConfigsInternal` field, reaching production backend code [647da95c60c4f886]

## Sources

- [647da95c60c4f886](https://brutecat.com/articles/google-cloud-rce/)