---
agent: vuln
version: 7
updated: '2026-12-15'
last_confirmed: '2026-12-15'
sources: 2
claims: 57
single_source_claims: 25
uncited_claims: 30
confidence: low
from_proposal: 20261130-020704.json
---

# IDOR: UUID extraction and path parameter substitution

## When it applies
- APIs that use UUIDs, sequential IDs, or predictable paths to reference user resources (documents, images, files, conversations)
- File upload features with path parameters in API requests
- AI/LLM features that process user-uploaded content (vision, OCR, document analysis)
- E-commerce cart/basket implementations with item or cart identifiers
- Any endpoint where resource identifiers appear in URLs, request bodies, or headers

## Root cause pattern
The application generates resource identifiers (UUIDs, paths, numeric IDs) that reference user-owned objects but does not validate that the requesting user is authorized to access that specific resource. An attacker can extract another user's identifier from their own legitimate requests, substitute it into their own requests, and access the victim's resources. [697eb7ce2807e1bb-vuln]

This is distinct from:
- **Missing authentication**: No login required at all.
- **Broken access control on role boundaries**: Checking if user is admin, but not if user owns the resource.

IDOR specifically means: authentication and some authorization exist, but the per-resource ownership check is missing.

## Investigation path

### Finding IDOR vulnerabilities
1. **Identify resource-referencing parameters**: Use a proxy (Burp Suite, mitmproxy) to intercept requests for features that handle user content. Look for parameters containing UUIDs, paths, numeric IDs, filenames, or hash-like strings in URLs, POST bodies, JSON payloads, or headers. [697eb7ce2807e1bb-vuln]
2. **Extract your own resource identifiers**: Perform legitimate actions (upload a file, create a document, start a conversation, add items to cart) and capture the identifiers assigned to your resources. [697eb7ce2807e1bb-vuln]
3. **Create a second test account**: Repeat the same actions with a second account to obtain that account's resource identifiers. [697eb7ce2807e1bb-vuln]
4. **Substitute identifiers across accounts**: While authenticated as User A, take a request that references User A's resource and replace the identifier with User B's identifier. Send the modified request. [697eb7ce2807e1bb-vuln]
5. **Confirm unauthorized access**: If the response contains User B's data or performs an action on User B's resource, the IDOR is confirmed. [697eb7ce2807e1bb-vuln]

### Specific case: AI/LLM upload features
6. **Test image/file upload APIs**: AI features like vision, OCR, document analysis often accept file uploads and return processed results. These are high-value IDOR targets because they may expose sensitive content. [697eb7ce2807e1bb-vuln]
7. **Example (Google Bard Vision)**: User uploads image, proxy shows request to `/_/BardChatUi/data/assistant.lamda.BardFrontendService/StreamGenerate` with image path parameter. User substitutes another user's image path in the parameter. Bard describes the other user's image including OCR of sensitive text, confirming IDOR. [697eb7ce2807e1bb-vuln]

### Specific case: E-commerce cart implementations
8. **Test cart modification endpoints**: Cart services often accept `cart_id` or `item_id` parameters. Check if these identifiers are:
   - Sequential or predictable (enables enumeration)
   - Bound to the session (required for security)
   - Validated before state modification [d54fdcc5c8248757-vuln]
9. **Example (visualTicket CVE-2026-113443)**: Cart service accepted `cart_id` parameter without session validation. Sequential IDs allowed prediction. Attacker could modify or delete other users' cart items by supplying their cart IDs. [d54fdcc5c8248757-vuln]

### Assessing impact
10. **Determine data sensitivity**: What type of data is exposed? For vision/OCR features, this can include photos with personal information, documents, screenshots of sensitive applications, ID cards, credit cards, medical records. For cart systems, this includes purchase details, payment information, pricing. [697eb7ce2807e1bb-vuln, d54fdcc5c8248757-vuln]
11. **Check for write/delete operations**: Can the IDOR be used to modify or delete other users' resources, not just read them? Cart manipulation can enable pricing fraud or denial of service. [d54fdcc5c8248757-vuln]
12. **Estimate scale**: Is the identifier space enumerable (sequential IDs) or large but guessable (UUIDs with low entropy)? [d54fdcc5c8248757-vuln]

## Variant hypotheses
- When an IDOR is found in one feature (e.g., Bard Vision), check all other features that accept user uploads or reference user resources in the same product. [697eb7ce2807e1bb-vuln]
- If one parameter in an API is vulnerable (image path), test all other parameters in the same request (conversation IDs, session tokens, workspace IDs). [697eb7ce2807e1bb-vuln]
- Look for sibling products from the same vendor that use similar API patterns. Shared backend services or authentication frameworks often replicate the same IDOR vulnerability. [697eb7ce2807e1bb-vuln]
- Check for IDORs in related operations: if reading is vulnerable, test update, delete, share, and export endpoints for the same resources.
- When auditing cart/basket implementations in e-commerce or ticketing systems, verify that object identifiers are bound to the session before any state modification; check if IDs are sequential or predictable, which amplifies IDOR impact. [d54fdcc5c8248757-vuln]

## Detection ideas
- Monitor API access logs for requests where the authenticated user ID does not match the resource owner ID. Alert when User A accesses resources owned by User B.
- Track resource access patterns: flag when a single user accesses resources from many different owners in a short time (bulk enumeration).
- For UUID-based resources, alert on requests with UUIDs that don't match the user's creation history.
- Log failed authorization checks and correlate with subsequent successful accesses using substituted identifiers.
- For cart systems: alert on cart modification requests where `cart_id` doesn't match the session-bound cart identifier. [d54fdcc5c8248757-vuln]

## Pitfalls
- **UUID does not equal secure**: UUIDs are not secret tokens. If an identifier can be extracted from legitimate interactions (shared links, public profiles, leaked logs), it's not protected by obscurity. Always validate ownership. [697eb7ce2807e1bb-vuln]
- **Client-side checks are not authorization**: JavaScript or mobile app code that hides UI elements or filters lists does not prevent direct API access with substituted identifiers.
- **Indirect references still leak**: Even if the API uses indirect tokens (session-scoped references), test whether manipulating those tokens grants access to other users' resources.
- **Rate limiting is not a fix**: Rate limiting slows enumeration but does not prevent targeted IDOR attacks where the attacker already knows a specific victim's identifier.
- **Sequential IDs dramatically increase risk**: When identifiers are sequential or predictable, attackers can enumerate all resources. Combined with missing authorization, this enables mass data harvesting. [d54fdcc5c8248757-vuln]

## Exploitation example: Google Bard Vision IDOR
Google Bard's Vision feature allowed users to upload images for AI description and OCR. The upload flow sent a POST request to `/_/BardChatUi/data/assistant.lamda.BardFrontendService/StreamGenerate` with an image path parameter. The path was predictable and not validated per-user.

**Attack steps**:
1. User A uploads image → intercepts request with Burp Suite → extracts User A's image path parameter
2. User B performs the same action → extracts User B's image path
3. User A submits a new request with User A's authentication but User B's image path substituted
4. Bard processes User B's image and returns description including OCR of sensitive text visible to User A

**Impact**: Unauthorized access to other users' uploaded images including personal photos, documents, screenshots, ID cards. [697eb7ce2807e1bb-vuln]

## Exploitation example: visualTicket Cart IDOR (CVE-2026-113443)
visualTicket cart service accepted `cart_id` parameter without session validation. Cart IDs were sequential.

**Attack steps**:
1. Attacker creates account and adds items to cart → captures own `cart_id` (e.g., 12345)
2. Attacker guesses or enumerates other cart IDs (12346, 12347, etc.)
3. Attacker sends cart modification request with victim's `cart_id`
4. Application processes request without checking if attacker owns that cart
5. Victim's cart items are modified or deleted

**Impact**: Cart manipulation, pricing fraud, denial of service by deleting legitimate users' carts. [d54fdcc5c8248757-vuln]

## Chaining with other vulnerabilities
IDORs can be chained with other vulnerabilities to increase impact:
- **IDOR + CSP bypass**: Use IDOR to leak data, then use CSP bypass (like AMP redirect to attacker-controlled googleusercontent.com) to exfiltrate it. Example: Google Bard markdown injection exfiltrated Gmail content via CSP bypass after IDOR-like access to user's mailbox. [697eb7ce2807e1bb-vuln]
- **IDOR + XSS**: Leak sensitive data via IDOR, then use XSS to deliver it to attacker without user interaction.
- **IDOR + prompt injection**: In LLM contexts, use prompt injection to access data, then IDOR patterns to access other users' data.
- **IDOR + payment manipulation**: In e-commerce, combine cart IDOR with pricing vulnerabilities to manipulate totals before checkout. [d54fdcc5c8248757-vuln]

## Takeaways
- When auditing file upload APIs, check that all directory/path operations validate against base folder restrictions, especially in admin-accessible scripting APIs and programmatic interfaces where validation might be assumed but not implemented.
- Path parameters in upload APIs are high-value IDOR targets. Intercept your own upload to extract path structure, then test substituting path components (user IDs, timestamps, random tokens) from a second account. [697eb7ce2807e1bb-vuln]
- OCR and AI description features increase IDOR impact because they can leak text content from images (IDs, credit cards, passwords, personal information) not just image metadata. [697eb7ce2807e1bb-vuln]
- For IDOR hunting in upload/file APIs, intercept your own upload to extract path structure, then test substituting path components (user IDs, timestamps, random tokens) from a second account. [697eb7ce2807e1bb-vuln]
- When hunting IDOR variants in AI upload features, check if the CSP policy allows attacker-controlled subdomains (like *.googleusercontent.com for GCP instances)—the CSP enumeration can turn a low-severity IDOR into a high-severity exfiltration chain. [697eb7ce2807e1bb-vuln]
- When auditing cart/basket implementations, verify that object identifiers are bound to the session before any state modification; check if IDs are sequential or predictable, which amplifies IDOR impact by enabling mass enumeration rather than targeted attacks. [d54fdcc5c8248757-vuln]
- In security testing, always create two test accounts and attempt cross-account resource access—single-account testing misses the entire IDOR class. [697eb7ce2807e1bb-vuln, d54fdcc5c8248757-vuln]

## Sources
- 697eb7ce2807e1bb-vuln: https://www.landh.tech/blog/20240304-google-hack-50000/ (Google Bard Vision IDOR allowing unauthorized access to other users' image descriptions, including OCR of sensitive text)
- d54fdcc5c8248757-vuln: https://cert.pl/en/posts/2026/11/CVE-2026-113443/ (visualTicket cart service IDOR CVE-2026-113443, sequential cart IDs, missing session validation)
