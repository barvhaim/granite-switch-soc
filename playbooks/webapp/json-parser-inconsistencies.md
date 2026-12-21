---
agent: webapp
version: 1
updated: '2026-12-15'
last_confirmed: '2026-12-15'
sources: 1
claims: 70
single_source_claims: 22
uncited_claims: 48
confidence: low
from_proposal: 20261211-085325.json
---

# JSON Parser Inconsistencies and Deserialization Cache Poisoning

JSON parsing libraries may implement persistent caches or optimizations that cause the same validly signed JWT or JSON object to be interpreted differently across operations or users. When deserialization caches use weak hash functions and persist across requests, an attacker controlling field names in one request can poison cached keys, causing subsequent unrelated requests (including from other users) to misread their own data. This enables privilege escalation without forging signatures, as the same JWT validates correctly but is parsed as containing different claims.

## When this applies

- Applications using high-performance JSON libraries with caching optimizations (orjson, ujson, simdjson)
- JWT authentication flows where multiple libraries or parsers are used
- Multi-user applications where JSON parsing is shared across sessions
- APIs that validate JWTs once but parse them multiple times during request lifecycle
- Applications migrating between JSON libraries or using multiple parsers for validation and business logic

## Triage signals

- Application uses orjson, ujson, or other high-performance JSON libraries (check requirements.txt, package.json, go.mod)
- JWT claims parsed differently by authentication middleware vs application logic
- Intermittent authorization failures or privilege escalation reports that are hard to reproduce
- Application parses same JSON multiple times during request processing
- Caching layers between JWT validation and claim usage

## Investigation path

### Test for parser inconsistency

1. Create valid JWT with claims including user role or privilege level [7947fd21641ad574-webapp]
2. Parse same JWT with both standard library (json, encoding/json) and high-performance library (orjson, ujson) [7947fd21641ad574-webapp]
3. Compare parsed output for all claim values:
   ```python
   import json
   import orjson
   
   jwt_payload = '{"role": "user", "admin": false}'
   standard = json.loads(jwt_payload)
   fast = orjson.loads(jwt_payload)
   
   assert standard == fast  # May fail due to parser differences
   ```
4. If outputs differ for same input, JWT signature validates but application may read wrong claims [7947fd21641ad574-webapp]

### Test for cache poisoning via field name collision

1. Identify if library uses persistent deserialization cache (check library documentation or source code for cache implementation) [7947fd21641ad574-webapp]
2. Craft JSON with field name designed to collide with victim's field name in weak hash:
   ```python
   # Attacker controls one field name
   attacker_payload = '{"crafted_field_name": "value", "other": "data"}'
   # Victim's subsequent request
   victim_payload = '{"role": "user", "other": "data"}'
   ```
3. Submit attacker payload first to populate cache with collision
4. Submit victim payload immediately after from different session/user
5. Check if victim's JSON is misparsed due to cached key collision [7947fd21641ad574-webapp]
6. Orjson's key cache used weak hash allowing collisions, causing victim requests to misread cached keys from attacker's earlier request [7947fd21641ad574-webapp]

### Test JWT privilege escalation via cache poisoning

1. Obtain valid JWT for low-privilege account with crafted claim name designed to collide with admin claim [7947fd21641ad574-webapp]
2. Send request using attacker JWT to populate parser cache
3. Have victim with admin JWT send request using same parser instance
4. Victim's JWT validates correctly (signature check passes) but parser reads poisoned cache, misinterpreting admin claim as non-admin [7947fd21641ad574-webapp]
5. Alternatively, craft attacker JWT where non-admin claim name collides with admin claim name, causing attacker's subsequent requests to read admin from cache
6. Demonstrate same signed JWT being accepted by authentication but granting wrong privileges in application logic

### Enumerate parser differences systematically

1. Create test suite with edge cases:
   - Duplicate keys (last-write-wins vs first-write-wins vs error)
   - Unicode normalization differences
   - Numeric precision and type coercion
   - Empty string vs null vs missing key
   - Escape sequence handling
2. Parse each test case with all JSON libraries used in application stack
3. Document which cases produce different outputs across parsers
4. Identify if authentication uses one parser while authorization uses another

## Common vulnerable patterns

- **Persistent cache with weak hash**: Deserialization cache using hash function that allows practical collisions, persisting across requests and users [7947fd21641ad574-webapp]
- **Multi-parser JWT handling**: Authentication validates JWT with standard library while business logic parses with high-performance library, causing inconsistent claim interpretation [7947fd21641ad574-webapp]
- **Shared parser instances**: Parser or cache shared across user sessions without isolation, enabling cross-user cache poisoning [7947fd21641ad574-webapp]

## Proof of impact

- **Privilege escalation**: Show same validly signed JWT granting admin access due to cache poisoning, without forging or modifying the JWT itself [7947fd21641ad574-webapp]
- **Cross-user impact**: Demonstrate that attacker's request causes victim's subsequent request to misparse, affecting other users
- **Authentication bypass**: Prove signature validation passes but authorization check reads wrong claims
- **Parser output comparison**: Document exact JSON input and differing outputs from each parser library

## Detection ideas

- Monitor for JWT claims parsed differently between authentication and authorization stages
- Alert on authorization decisions that contradict authenticated user's actual role or privileges
- Log full JWT claim set at multiple points (validation, authorization, business logic) and detect inconsistencies
- Detect rapid successive requests from different users to same endpoints, potentially indicating cache-poisoning attempts
- Instrument JSON parsing libraries to detect hash collisions in deserialization caches
- Compare parser outputs for same input across different libraries in test environments before production deployment

## Pitfalls

- Not all JSON parser differences are exploitable; focus on cases where authentication and authorization use different parsers [7947fd21641ad574-webapp]
- Cache poisoning may require specific timing—test with concurrent requests to increase reliability
- Some programs may not consider parser inconsistencies as vulnerabilities if both parsers meet JSON spec; emphasize security boundary violation
- Testing may require finding actual hash collisions, which depends on library's hash function—reverse engineering may be needed
- Intermittent behavior makes reproduction difficult; document exact steps and timing for reliable PoC

## Related techniques

- JWT algorithm confusion
- JWT key confusion attacks
- Hash collision attacks in other contexts (Git, password hashing)
- Race conditions in authentication flows
- Parser differentials in XML, URL parsing

## Real-world cases

- orjson JWT privilege escalation (CVE-2026-120505, CVE-2026-120506): orjson's persistent deserialization cache used weak hash allowing collisions. Attacker controlling one field name in JWT could collide with victim's role claim, causing same validly signed JWT to parse as admin in orjson but non-admin in standard json module. Cache poisoning persisted across operations, affecting unrelated subsequent requests including from other users. Reported August 6, 2026; unpatched as of December 10, 2026. Researchers recommend migrating to Python's json module or pydantic_core, or using temporary fork meteorjson. [7947fd21641ad574-webapp]

## Takeaways

- When testing JSON parsing libraries, compare behavior against standard implementations (like Python's json module) with the same input—inconsistent parsing of authentication tokens can lead to privilege escalation without touching signatures [7947fd21641ad574-webapp]
- Look for persistent caches in deserialization paths, especially those using weak hashes—cache poisoning from one request can affect unrelated subsequent requests including other users [7947fd21641ad574-webapp]
- On widely-used libraries with millions of downloads, check if the project accepts public issues/PRs—closed development models are red flags for unpatched vulnerabilities [7947fd21641ad574-webapp]
- When a JWT parses differently across libraries despite valid signature, trace field name handling and any caching layers—the bug is likely in deserialization infrastructure, not crypto [7947fd21641ad574-webapp]
- Check dependency trees for transitive inclusions of vulnerable libraries—orjson affected ~3,000 direct and ~17,000 indirect dependents [7947fd21641ad574-webapp]
- If vendor is unresponsive to critical vulnerabilities (no patch after 4+ months), consider public disclosure timelines and coordination through CERT/CC or similar bodies [7947fd21641ad574-webapp]

## Open questions

- What specific hash function does orjson use for its key cache that makes collision tractable? [7947fd21641ad574-webapp]
- How exactly does the cache persist across operations—per process, per thread, globally? [7947fd21641ad574-webapp]
- Are there other high-performance JSON libraries (ujson, simdjson, sonic-json) with similar cache-poisoning issues?
- Can the cache poisoning be exploited in single-user applications, or does it require multi-user/multi-request scenarios?
- What is the collision rate for the weak hash—how many attempts are needed to reliably poison a target claim?

## Sources

- [7947fd21641ad574-webapp](https://thehackernews.com/2026/12/python-library-with-238-million-monthly.html)
