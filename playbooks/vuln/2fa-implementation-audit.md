---
agent: vuln
version: 2
updated: '2026-12-15'
last_confirmed: '2026-12-15'
sources: 2
claims: 39
single_source_claims: 27
uncited_claims: 6
confidence: medium
from_proposal: 20261130-093936.json
---

# Two-Factor Authentication Implementation Audit

## When it applies
- Any application implementing TOTP, SMS, or other time-based/code-based 2FA
- Plugins or extensions that add 2FA to existing applications
- Authentication flows with IP whitelisting or other 2FA bypass mechanisms

## Root cause patterns
Four critical boundaries in 2FA implementations are commonly vulnerable:
1. **Missing rate limiting**: Code verification endpoints accept unlimited attempts, making 6-digit TOTP brute-force feasible (~500K attempts expected to succeed against 10^6 keyspace) [ec3d828767f2972b]
2. **Improper session handling**: Failed 2FA triggers client-side redirect but no server-side session.destroy(), allowing continued API access with the still-valid session [ec3d828767f2972b]
3. **Trusting client-supplied headers**: IP whitelist checks use Client-IP, X-Forwarded-For, or X-Real-IP without validating against actual source IP, enabling spoofing to bypass 2FA entirely [ec3d828767f2972b]
4. **Session state persistence across failures**: Session variables that gate access to 2FA (like twofaUid in Gitea) remain valid indefinitely after failed attempts, allowing unlimited replay of verification requests with different codes [b9567dc154186996-vuln]

## Investigation path
1. **Rate limiting on code verification**: Grep for 2FA verification endpoints (verify_code, check_totp, validate_2fa, authenticate_mfa). Check if they implement attempt counting or time-based throttling before the verification logic. Calculate attack complexity: for 6-digit codes, rate-unlimited verification makes brute-force practical. [ec3d828767f2972b]
2. **Session lifecycle after auth failures**: Trace what happens to the session object when 2FA fails. Look for client-side logout redirects without server-side session.destroy() or equivalent. Test whether API endpoints remain accessible after failed 2FA when the redirect is ignored. **Specifically examine error handling logic to confirm twofaUid or similar session value persistence pattern**: check if the session key that gates access to the 2FA verification page survives failed attempts, allowing unlimited retries without re-authenticating at the password step. [ec3d828767f2972b, b9567dc154186996-vuln]
3. **IP whitelist implementation**: Search for header parsing (X-Forwarded-For, Client-IP, X-Real-IP, CF-Connecting-IP) in any code that makes security decisions. Verify whether the code validates headers against actual connection source IP. Common bug: `ip = request.headers['X-Forwarded-For']` used for security without checking it matches the socket peer address. [ec3d828767f2972b]
4. **CAPTCHA application scope**: Check which specific endpoints have CAPTCHA protection vs which don't. CAPTCHA on the password verification step (SignInPost) does not protect the 2FA verification step (TwoFactorPost). Enumerate all authentication checkpoints and verify CAPTCHA scope independently for each. [b9567dc154186996-vuln]
5. **Fail2ban and logging effectiveness**: Check what log lines are emitted on 2FA failures and whether they contain the data needed for fail2ban rules (source IP, username, timestamp). If the application does not log 2FA failures at all, fail2ban cannot protect against brute-force. [b9567dc154186996-vuln]
6. **Replay protection vs brute-force protection**: Distinguish between mechanisms that prevent same-code reuse (replay protection) and mechanisms that limit total attempts with different codes (brute-force protection). Replay protection alone does not stop an attacker from trying all possible codes sequentially. [b9567dc154186996-vuln]
7. **All checks across all code paths**: Verify rate limiting, proper session destruction, IP validation, CAPTCHA scope, and replay protection on every authentication flow: initial login, session refresh, step-up auth, password reset, API authentication headers (like X-Gitea-OTP), recovery/scratch codes, and any admin override mechanisms. [ec3d828767f2972b, b9567dc154186996-vuln]
8. **Reproduce against running target**: Stand up the application, enable 2FA, then test: (a) brute-forcing codes without rate limiting, (b) ignoring logout redirect to keep session alive, (c) spoofing whitelisted IP via headers, (d) measuring actual request throughput to calculate realistic attack time. [ec3d828767f2972b, b9567dc154186996-vuln]

## Variant hypotheses
- Search for other plugins or extensions that add 2FA to existing platforms (WordPress, Joomla, Roundcube, Nextcloud, Gitea, GitLab) - they often replicate these patterns [ec3d828767f2972b, b9567dc154186996-vuln]
- When a vulnerability is found in a 2FA plugin, check the main application's native 2FA implementation for the same issues
- Look for other Roundcube plugins with authentication flows [ec3d828767f2972b]
- Check whether admin panels or API keys have separate 2FA implementations with the same gaps
- When one authentication endpoint (sign-in) has missing rate limiting, check all parallel entry points: password reset 2FA flows, API authentication headers, recovery/scratch code endpoints [b9567dc154186996-vuln]

## Detection ideas
- Alert on multiple failed 2FA verification attempts from the same session or IP within a short time window (>10 attempts in 60 seconds suggests brute-force) [ec3d828767f2972b]
- **For applications without 2FA failure logging, monitor at reverse proxy/access log layer**: group POST requests to 2FA verification endpoints by session cookie or session ID, threshold >10 requests in 60 seconds. This is the only pre-patch detection surface when applications emit zero logs on 2FA failure. [b9567dc154186996-vuln]
- Monitor for sessions that remain active after 2FA failure without proper re-authentication - flag API/webmail access from sessions that should have been destroyed [ec3d828767f2972b]
- Alert on authentication requests containing Client-IP or X-Forwarded-For headers that match whitelisted IP ranges but originate from different source IPs at network edge - compare actual source IP with header values [ec3d828767f2972b]
- Flag when the same account has both successful and failed 2FA attempts in close succession (may indicate attacker brute-forcing while legitimate user is also active)

## Pitfalls
- Don't assume admin or privileged contexts don't need rate limiting - if the attacker has the password, rate-unlimited 2FA is the only remaining barrier [ec3d828767f2972b]
- Client-side logout is not logout - always verify server-side session destruction [ec3d828767f2972b]
- Any header starting with "X-" is client-controllable unless your reverse proxy is explicitly configured to strip and re-add it based on connection source [ec3d828767f2972b]
- CAPTCHA on password step ≠ CAPTCHA on 2FA step. Test each control's actual scope independently. [b9567dc154186996-vuln]
- Replay protection ≠ brute-force protection. Preventing same-code reuse does not stop trying all codes sequentially. [b9567dc154186996-vuln]
- **TOTP skew multiplies success probability**: A skew of 1 means three valid codes exist simultaneously (previous, current, next 30-second window), tripling the per-guess odds. Calculate attack feasibility as: (keyspace / valid_codes_per_window) / requests_per_second. [b9567dc154186996-vuln]

## Takeaways
- When auditing 2FA implementations, always check four critical boundaries: rate limiting on code verification, proper session destruction on auth failures, validation of any IP-based bypass mechanisms, and session state that persists across failures [ec3d828767f2972b, b9567dc154186996-vuln]
- Trust boundary violation: any code that uses Client-IP or X-Forwarded-For headers for security decisions without validating against actual source IP is vulnerable to spoofing. Always check how the application determines client identity [ec3d828767f2972b]
- Session handling bugs: look for authentication flows where failed verification triggers client-side redirect but no server-side session.destroy() or equivalent. The session object may persist even after logout redirect. **Specifically trace the twofaUid or equivalent session variable**: if it remains valid after failed 2FA attempts, unlimited retries are possible without re-entering the password. [ec3d828767f2972b, b9567dc154186996-vuln]
- To find rate-limiting bugs, grep for authentication verification endpoints (verify_code, check_totp, validate_2fa) and check if they implement attempt counting or time-based throttling before the verification logic [ec3d828767f2972b]
- In plugin security reviews, IP whitelist features are high-value targets: search for header parsing (X-Forwarded-For, Client-IP, X-Real-IP) and verify they validate against actual connection source [ec3d828767f2972b]
- TOTP/6-digit code brute-force is feasible without rate limiting: 10^6 possible codes means ~500K attempts expected to succeed. Always calculate attack complexity for any rate-unlimited authentication mechanism [ec3d828767f2972b]
- **Measure actual request throughput against the target to calculate realistic attack time**: The difference between 500 and 1,233 req/s changes exploit economics significantly. Don't rely on theoretical limits. [b9567dc154186996-vuln]
- **When existing defenses seem present (CAPTCHA, fail2ban, replay protection), verify they apply to the specific code path under test.** Absence of logging makes fail2ban ineffective; CAPTCHA scope must cover each checkpoint independently. [b9567dc154186996-vuln]

## Sources
- ec3d828767f2972b: https://cert.pl/en/posts/2026/10/CVE-2026-107145/ (CVE-2026-107145, CVE-2026-107146, CVE-2026-107147: Roundcube twofactor_gauthenticator plugin, rate limiting + session handling + IP spoofing)
- b9567dc154186996-vuln: https://infosecwriteups.com/cve-2026-123002-how-i-found-a-2fa-bypass-in-gitea-and-wrote-the-patch-3cae290b9902 (CVE-2026-123002: Gitea 2FA brute-force, missing rate limiting, twofaUid session persistence, TOTP skew, CAPTCHA scope gaps, fail2ban logging analysis, replay vs brute-force distinction)
