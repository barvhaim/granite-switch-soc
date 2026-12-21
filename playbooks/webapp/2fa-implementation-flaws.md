---
agent: webapp
version: 4
updated: '2026-12-15'
last_confirmed: '2026-12-15'
sources: 5
claims: 113
single_source_claims: 49
uncited_claims: 62
confidence: low
from_proposal: 20261201-110512.json
---

# Two-Factor Authentication Implementation Flaws

Two-factor authentication implementations often contain critical vulnerabilities that allow attackers who have compromised the primary credential (password) to bypass the second factor entirely. These issues range from missing rate limits enabling brute force to session handling bugs, header spoofing for IP-based bypasses, and input type validation failures allowing multiple credentials per request.

## When this applies

- Applications with TOTP/OTP-based 2FA
- Custom 2FA implementations (not using established libraries)
- 2FA with IP-based exemptions or trusted location features
- Plugins and extensions adding 2FA to existing platforms
- Multi-step authentication flows with intermediate session states
- JSON-based authentication endpoints accepting credential parameters
- Login and password reset flows with OTP verification steps

## Triage signals

- 2FA verification is implemented as separate endpoint after initial authentication
- OTP/code entry form appears after successful password authentication
- Application offers "trusted device" or "trusted IP" features
- Session cookies are set before 2FA completion
- Custom 2FA plugin or module rather than platform-native implementation
- JSON authentication payloads with scalar credential parameters (password, username, token)
- Response timing differences between valid and invalid credentials (>50ms delta)
- JWT tokens using HS256 algorithm visible in session storage or cookies

## Investigation path

### Test rate limiting on OTP verification

1. Authenticate with valid credentials to reach 2FA prompt [ec3d828767f2972b, bca7bc40ecff946d-webapp]
2. Submit 10-20 incorrect OTP codes rapidly
3. Check if account locks out, adds delays, or continues accepting attempts
4. 6-digit TOTP codes have only 1 million combinations; without rate limiting, brute force is practical [ec3d828767f2972b]
5. Estimate time required: ~16.6 hours at 1 req/sec, 10-minute window requires ~10,000 requests at 100 threads [bca7bc40ecff946d-webapp]

### Test password parameter array injection

1. Capture normal login request with JSON body containing password as string [d1d43b520007b9c4-webapp]
2. Modify password parameter from single string to array containing 2-3 test passwords:
   ```json
   {"username": "victim@example.com", "password": ["password123", "admin123", "welcome1"]}
   ```
3. Submit request and observe authentication response [d1d43b520007b9c4-webapp]
4. If authentication succeeds when correct password is in array, backend processes each element sequentially
5. Test with longer arrays to determine practical limit before timeout or error [d1d43b520007b9c4-webapp]
6. Verify rate limiting counts requests, not authentication attempts—array injection bypasses per-request limits

### Test timing oracle for account enumeration

1. Send login requests with known-invalid email addresses and measure response time using Burp Intruder [17ac8b09d7395802-webapp]
2. Send login requests with known-valid email addresses and measure response time [17ac8b09d7395802-webapp]
3. Compare timing across 10-20 samples per email to establish baseline [17ac8b09d7395802-webapp]
4. If valid emails consistently take >50ms longer (e.g., 120-140ms vs 30-50ms), timing oracle exists for account enumeration [17ac8b09d7395802-webapp]
5. Test forgot-password endpoint similarly—different response bodies or timing confirm valid accounts [17ac8b09d7395802-webapp]

### Test JWT weak secret cracking

1. Obtain JWT token from authenticated session (cookies, local storage, or response headers) [17ac8b09d7395802-webapp]
2. Decode JWT header and payload to identify algorithm (HS256, HS512) and structure [17ac8b09d7395802-webapp]
3. If algorithm is HMAC-based (HS256/HS512), attempt offline brute-force with rockyou.txt and brand-related wordlist [17ac8b09d7395802-webapp]
4. Test organization name, product names, common passwords as secrets [17ac8b09d7395802-webapp]
5. If secret is cracked, forge JWT with modified claims (email, role, user_id) and re-sign [17ac8b09d7395802-webapp]
6. Test forged JWT on application endpoints to verify acceptance [17ac8b09d7395802-webapp]

### Test session persistence after failed 2FA

1. Authenticate with valid password to reach 2FA prompt [ec3d828767f2972b]
2. Submit incorrect 2FA code
3. Intercept logout redirect in proxy
4. Ignore the redirect and replay authenticated requests (check profile, dashboard, API endpoints)
5. If requests succeed, session was not destroyed server-side after failed 2FA [ec3d828767f2972b]
6. This is CWE-613: Insufficient Session Expiration

### Test IP-based exemption bypasses

1. Enable any "trusted IP" or "skip 2FA from office network" features [ec3d828767f2972b]
2. During authentication request, inject headers:
   ```
   Client-IP: 10.0.0.1
   X-Forwarded-For: 10.0.0.1
   X-Real-IP: 10.0.0.1
   ```
3. Use known trusted IP ranges from reconnaissance (office IPs from DNS, SPF records)
4. Check if application bypasses 2FA based on spoofed headers without validating actual connection source [ec3d828767f2972b]
5. This succeeds when application trusts load-balancer headers without confirming they came from legitimate proxy

### Test 2FA enforcement consistency

1. After normal login with 2FA, capture authenticated session token
2. Clear cookies and authenticate via OAuth, SSO, or API key if available
3. Check if alternative authentication paths skip 2FA requirement
4. Test whether API endpoints enforce 2FA when web interface does

### Test remember/trust device tokens

1. Complete 2FA and select "trust this device" option
2. Capture the trust token/cookie issued
3. Use that token from different IP, user-agent, or account
4. Check if trust token is bound to specific session/device or can be reused

### Test backup codes and recovery flows

1. Generate backup codes or trigger account recovery for 2FA
2. Test if backup codes are rate-limited separately from primary OTP
3. Check if recovery flow fully bypasses 2FA or requires additional verification
4. Test if old backup codes remain valid after regeneration

## Common vulnerable patterns

- **No rate limiting**: Accepts unlimited OTP attempts (CWE-307) [ec3d828767f2972b, bca7bc40ecff946d-webapp]
- **Array parameter injection**: Accepts password as array, processes multiple values per request, bypasses per-request rate limits [d1d43b520007b9c4-webapp]
- **Session persistence**: Session valid after failed 2FA check (CWE-613) [ec3d828767f2972b]
- **Header trust**: Validates IP from X-Forwarded-For without verification [ec3d828767f2972b]
- **Timing oracle**: Response time differences reveal valid vs invalid accounts [17ac8b09d7395802-webapp]
- **Weak JWT secrets**: HS256 tokens signed with common passwords or brand names [17ac8b09d7395802-webapp]
- **Race conditions**: Parallel requests bypass verification counter
- **Response manipulation**: Client-side checks without server validation

## Proof of impact

- **Brute force**: Calculate time to brute force 6-digit code without rate limiting
- **Array injection**: Show multiple authentication attempts in single request bypassing rate limits [d1d43b520007b9c4-webapp]
- **Session takeover**: Show authenticated request succeeding after failed 2FA
- **IP bypass**: Demonstrate 2FA skip via header injection from unauthorized network location
- **Account access**: After bypass, show access to sensitive data or privileged actions
- **MFA policy violation**: Show how this undermines organization's security requirements
- **Account enumeration**: Demonstrate timing differences or response discrepancies revealing valid accounts [17ac8b09d7395802-webapp]
- **JWT forgery**: Show forged token granting unauthorized access [17ac8b09d7395802-webapp]

## Detection ideas

- Monitor for high volume of failed 2FA attempts from single source (>10 in 5 minutes)
- Alert on authenticated requests immediately following failed 2FA verification
- Flag authentication requests with Client-IP/X-Forwarded-For headers from ranges outside known proxies
- Log all 2FA bypass events (trusted device, trusted IP, backup code) for audit
- Track ratio of 2FA attempts to successful completions per account
- Alert when authentication request contains password parameter with array type instead of string type [d1d43b520007b9c4-webapp]
- Monitor for requests where JSON scalar parameters (username, password, email) are submitted as array or object [d1d43b520007b9c4-webapp]
- Alert when multiple authentication attempts occur within a single HTTP request session [d1d43b520007b9c4-webapp]
- Detect login endpoint response times varying by >50ms between valid and invalid emails [17ac8b09d7395802-webapp]
- Flag rapid sequential password reset requests for different emails from same source IP (>5 unique emails in 5 minutes) [17ac8b09d7395802-webapp]
- Alert on JWT tokens that validate but were issued before last key rotation date [17ac8b09d7395802-webapp]

## Pitfalls

- Brute-forcing OTP without permission may be considered DoS; stay within program rules
- Session persistence may be intentional for retry UX; prove it allows access to protected resources
- IP header injection may only work from specific network positions; test from scope-approved locations
- Some programs differentiate between "2FA bypass" and "2FA brute force" for severity; frame findings correctly
- Testing with production accounts may trigger security alerts; use dedicated test accounts
- Array injection may only work on specific JSON parsers/frameworks; verify backend actually processes multiple values [d1d43b520007b9c4-webapp]
- Timing analysis requires statistical samples (10-20 requests per test case) to rule out network jitter [17ac8b09d7395802-webapp]
- Offline JWT cracking has no rate limit but requires the token uses HMAC algorithms (HS256/HS512) [17ac8b09d7395802-webapp]

## Related techniques

- SMS/email OTP interception and social engineering
- OAuth and SSO integration bypasses
- Time-based race conditions in verification
- Account enumeration via 2FA status disclosure
- Mass assignment allowing credential type confusion
- JSON type confusion and parameter pollution

## Takeaways

- On any JSON authentication endpoint, test whether scalar parameters (password, username, email, token) accept arrays instead of strings—modify the request to send password as an array with 2-3 test values and observe if multiple authentication attempts occur [d1d43b520007b9c4-webapp]
- When rate-limiting appears present on login endpoints, verify it counts actual authentication attempts rather than just HTTP requests—array parameters may allow batching multiple attempts per request [d1d43b520007b9c4-webapp]
- Look for input validation weaknesses where the application assumes parameter types but doesn't enforce them—JSON parsers often accept type mismatches that application logic doesn't handle securely [d1d43b520007b9c4-webapp]
- On password reset, MFA verification, and API key validation endpoints, test the same array technique—any credential verification flow may have this flaw if it uses similar validation patterns [d1d43b520007b9c4-webapp]
- On login endpoints, measure response timing using Burp Intruder with 10-20 samples per email—valid accounts taking >50ms longer than invalid ones (e.g., 120-140ms vs 30-50ms) indicates a timing oracle for account enumeration [17ac8b09d7395802-webapp]
- Always test forgot-password endpoints for account enumeration via response body differences alongside login timing analysis—password reset flows frequently leak valid emails through different messages or status codes [17ac8b09d7395802-webapp]
- On JWT endpoints using HS256, attempt offline cracking with rockyou.txt and brand-related terms (organization name, product names)—no rate limit applies to offline attacks and weak secrets are common even on enterprise platforms [17ac8b09d7395802-webapp]
- When enumerating OTP endpoints for brute-force, calculate time requirements: 6-digit codes with 10-minute windows need ~10,000 requests at 100 threads, which is practical if no rate limiting exists [bca7bc40ecff946d-webapp]

## Real-world cases

- ARKETEAM Protectel (CVE-2025-68392): Low-privileged users could access admin functionality by forging direct requests to specific endpoints, bypassing front-end authorization [c6d1d44af6acf67e]
- Georgia DHS mobile benefits portal (m.gateway.ga.gov): verifyEmail endpoint accepted 6-digit OTP with no rate limiting; brute-force 000000-999999 within 10-minute expiration achieved account takeover. $60,000 total bounty across multiple findings. [bca7bc40ecff946d-webapp]
- aistudent.community (Intel/CBSE platform): Login endpoint showed 120-140ms response for valid emails vs 30-50ms for invalid; forgot-password revealed account existence via different response bodies; HS256 JWT signed with 'intel' cracked via rockyou.txt enabling full account takeover when chained with sequential user ID brute-force. [17ac8b09d7395802-webapp]
- Unnamed authentication endpoint: JSON login API accepted password parameter as array instead of single string, processing each array element sequentially and authenticating if any matched, bypassing per-request rate limiting. [d1d43b520007b9c4-webapp]

## Sources

- [ec3d828767f2972b](https://cert.pl/en/posts/2026/10/CVE-2026-107145/)
- [d1d43b520007b9c4-webapp](https://infosecwriteups.com/exploiting-broken-brute-force-protection-with-multiple-credentials-per-request-6bf33d5d9c5f)
- [bca7bc40ecff946d-webapp](https://infosecwriteups.com/the-devil-went-down-to-georgia-how-i-made-60k-hacking-the-dhs-5401fe833c58)
- [17ac8b09d7395802-webapp](https://infosecwriteups.com/intel-inside-how-a-cracked-jwt-key-led-to-full-account-takeover-on-intel-and-cbses-ai-platform-f06bb84ac1a2)
