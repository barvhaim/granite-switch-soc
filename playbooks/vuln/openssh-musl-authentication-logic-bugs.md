---
agent: vuln
version: 1
updated: '2026-12-15'
last_confirmed: '2026-12-15'
sources: 2
claims: 60
single_source_claims: 36
uncited_claims: 17
confidence: medium
from_proposal: 20261111-082323.json
---

# OpenSSH Authentication Logic Bugs with musl C Library

## When it applies
- Auditing authentication implementations that integrate multiple components (OpenSSH, C library crypt(), PAM)
- Investigating authentication bypass reports on Alpine Linux, OpenWrt, or other musl-based distributions
- Hunting for error-value collision vulnerabilities where library functions return sentinel values
- Analyzing timing-attack mitigations that introduce new code paths with security implications

## Root cause in one sentence
OpenSSH's 2016 timing-attack mitigation introduced unconditional password hashing for all accounts (including those with '*' password hashes indicating disabled passwords), and musl's crypt() implementation returns '*' as an error sentinel when passwords exceed 256 bytes, creating an exploitable match between the error return and the stored disabled-password marker. [90a9e74aa19bf7e0-vuln, 0104ffe0a06b05b6-vuln]

## How it was found
Discovered in 2026 by AI-assisted automated testing running ~17,600 authentication tests with boundary-value inputs across different C library backends. The testing revealed that oversized passwords (257-1024 bytes) allowed login to accounts with '*' password hashes on musl systems but not glibc systems, indicating library-specific behavior. [0104ffe0a06b05b6-vuln]

## Trust boundaries
- **C library crypt() → authentication decision**: Authentication code assumes crypt() return values represent valid hash comparisons, but error sentinels like '*' can collide with legitimate stored values
- **Error-handling semantics across C library implementations**: musl's error-return behavior differs from glibc, making cross-platform authentication logic vulnerable to library-specific edge cases [90a9e74aa19bf7e0-vuln, 0104ffe0a06b05b6-vuln]
- **Timing-attack mitigation → new attack surface**: Fake operations added for timing consistency (hashing passwords for disabled accounts) create exploitable paths when those operations fail [0104ffe0a06b05b6-vuln]

## Investigation path

### Finding the vulnerability in code
1. **Identify authentication code using crypt() on musl systems**: Search for crypt() calls in authentication handlers, especially in OpenSSH, PAM modules, or custom authentication daemons. Check which C library is in use (musl vs glibc). [90a9e74aa19bf7e0-vuln]
2. **Trace the complete authentication flow**: Follow the path from user input → crypt() invocation → return value comparison → stored password hash. Check if any code path compares crypt() return values against stored values without validating the return indicates success rather than error. [90a9e74aa19bf7e0-vuln]
3. **Examine musl crypt() error conditions**: Review musl's crypt() implementation to identify all conditions that cause it to return '*' as an error sentinel:
   - Passwords longer than 256 bytes (DoS protection added Aug 29, 2012)
   - Malformed salt formats
   - Unsupported hash algorithms
   - Other failure conditions [90a9e74aa19bf7e0-vuln, 0104ffe0a06b05b6-vuln]
4. **Check for timing-attack mitigations that introduce dummy operations**: Look for code that performs password hashing even when no valid password exists (to prevent username enumeration). OpenSSH's CVE-2016-6210 fix from July 15, 2016 introduced salt borrowing from other accounts for this purpose. [90a9e74aa19bf7e0-vuln]
5. **Test with boundary-value inputs**: Submit passwords at size boundaries (256, 257, 1024 bytes) and other edge cases (null bytes, format strings, malformed UTF-8) to authentication handlers. Monitor whether oversized inputs cause crypt() to return sentinel values that match stored disabled-password markers. [0104ffe0a06b05b6-vuln]
6. **Verify preconditions for exploitation**:
   - PAM must be disabled (or authentication must bypass PAM)
   - PasswordAuthentication must be enabled in SSH config
   - At least one account must have '*' as password hash
   - Another account must have $5$ or $6$ hash (for salt borrowing in OpenSSH) [90a9e74aa19bf7e0-vuln, 0104ffe0a06b05b6-vuln]

### Testing and reproduction
1. **Set up test environment**: Deploy Alpine Linux or other musl-based distribution with OpenSSH, create accounts with '*' password hashes (passwordless accounts), and configure PasswordAuthentication=yes with PAM disabled. [90a9e74aa19bf7e0-vuln]
2. **Attempt authentication with oversized passwords**: Submit SSH login attempts with passwords between 257-1024 bytes for accounts that should have password authentication disabled. [90a9e74aa19bf7e0-vuln]
3. **Monitor authentication logs**: Check /var/log/messages or equivalent for 'Accepted password' entries on accounts that should be key-only or disabled. [90a9e74aa19bf7e0-vuln, 0104ffe0a06b05b6-vuln]
4. **Cross-reference with /etc/shadow**: Verify that successfully authenticated accounts show '*' or '!!' in the password field, confirming the bypass. [0104ffe0a06b05b6-vuln]

## Variant hypotheses
- **Other musl functions returning sentinel values**: Audit other musl C library functions used in security-critical code (authentication, cryptography, input validation) for error conditions that return values matching legitimate states [90a9e74aa19bf7e0-vuln]
- **Other authentication systems on musl**: Check PAM modules, login utilities, and custom authentication daemons on musl-based systems for similar crypt() error-value collision bugs [0104ffe0a06b05b6-vuln]
- **Salt borrowing in other contexts**: Search for other code that borrows credentials or metadata from one account to validate another (for timing-attack mitigation or other reasons). Check whether error states in borrowed data can match valid states in the target [90a9e74aa19bf7e0-vuln]
- **Cross-library authentication**: Systems that switch between glibc and musl (containers, chroot environments) may have authentication logic tested only on one library. Test all authentication paths on both [0104ffe0a06b05b6-vuln]
- **Default accounts with privilege escalation**: Alpine's 'alpine' account has passwordless doas. Search for similar default accounts in other distributions (OpenWrt 'root', Buildroot default users) that combine disabled passwords with sudo/doas privileges [0104ffe0a06b05b6-vuln]

## Exploitation
**Attack flow**:
1. Identify target running OpenSSH on musl-based system (Alpine Linux, OpenWrt, etc.) with PasswordAuthentication enabled and PAM disabled
2. Submit SSH login request with username of a passwordless account (e.g., 'alpine', 'root', service accounts) and password 257-1024 bytes long
3. musl's crypt() returns '*' due to oversized input
4. OpenSSH compares '*' return value against stored '*' hash, match succeeds
5. Authentication granted with single connection, no brute-forcing required [90a9e74aa19bf7e0-vuln, 0104ffe0a06b05b6-vuln]

**Privilege escalation on Alpine Linux cloud images**: The default 'alpine' account has passwordless doas privileges, allowing immediate escalation to root after successful authentication bypass [0104ffe0a06b05b6-vuln]

## Detection ideas
- **Cross-reference authentication logs with shadow file**: Monitor SSH authentication logs for 'Accepted password' entries, then check /etc/shadow to identify accounts that should not allow password authentication (those with '*' or '!!' in password field) [90a9e74aa19bf7e0-vuln, 0104ffe0a06b05b6-vuln]
- **Alert on authentication to default accounts**: Flag successful SSH password logins to known default accounts (alpine, root, service accounts) on distributions where these accounts should be key-only [0104ffe0a06b05b6-vuln]
- **Monitor for oversized password attempts**: Log password length in authentication handlers and alert when attempts exceed 256 bytes, especially on musl-based systems [90a9e74aa19bf7e0-vuln]
- **Baseline disabled accounts**: Build inventory of accounts with '*' or '!!' password hashes, then continuously monitor for any password-based authentication to those accounts [0104ffe0a06b05b6-vuln]

## Pitfalls
- **Error return values are data, not metadata**: Don't assume library functions signal errors via special channels (errno, NULL, exceptions). Some return sentinel values in-band that can collide with legitimate data. Always validate returns indicate success before using them. [90a9e74aa19bf7e0-vuln, 0104ffe0a06b05b6-vuln]
- **Timing-attack mitigations create new attack surface**: Code paths added for timing consistency (fake hashing, dummy operations) must be as secure as real operations. Trace error paths in mitigation code as carefully as primary paths. [0104ffe0a06b05b6-vuln]
- **Cross-platform testing is essential for authentication**: Code that works correctly on glibc may be vulnerable on musl, uclibc, or other C library implementations due to different error-handling semantics. Test authentication on all target platforms. [0104ffe0a06b05b6-vuln]
- **The fix is a workaround, not a root cause fix**: OpenSSH 10.6p2 blocks matches when stored field is under four characters, but this doesn't fix musl's error-return behavior. The underlying issue remains in the C library. [90a9e74aa19bf7e0-vuln]

## Takeaways
- When auditing authentication code, trace the complete error-return path from low-level library functions (like crypt()) through all callers. Sentinel values like '*' or empty strings used to signal errors can become exploitable if they match valid stored states. [90a9e74aa19bf7e0-vuln]
- Integration bugs between components developed years apart are high-value targets: this combined a 2012 musl DoS mitigation with a 2016 OpenSSH timing-attack fix. To find variants, look for security mitigations in one layer that assume behavior that another layer's mitigations violate. [90a9e74aa19bf7e0-vuln]
- In authentication systems, any code path that 'borrows' data from one account to validate another (e.g., for timing-attack mitigation) creates risk. Check whether error states in the borrowed data can match valid states in the target. [90a9e74aa19bf7e0-vuln]
- To find similar bugs: grep for crypt() calls with untrusted input, check if they handle passwords longer than expected, verify whether error returns are compared against stored values, and look for any salt-borrowing or timing-attack mitigations. [90a9e74aa19bf7e0-vuln]
- Library-specific behavior creates vulnerabilities invisible in cross-platform code review: explicitly test authentication logic on musl, uclibc, and other alternative C libraries with different error-handling semantics, not just glibc. [0104ffe0a06b05b6-vuln]
- Automated testing with boundary-value inputs (oversized, undersized, malformed) across multiple configurations found this 8-year-old bug: invest in harnesses that test authentication with extreme inputs (very long passwords, null bytes, format strings, unicode) across different library backends. [0104ffe0a06b05b6-vuln]
- The /etc/shadow asterisk convention (disable password login) is a semantic agreement, not enforced by the file format: any code that compares hash outputs against stored values must explicitly check for and reject '*' before comparison, or risk bypass when a function legitimately returns '*'. [0104ffe0a06b05b6-vuln]

## Configuration preconditions
For Alpine Linux specifically:
- PAM must be disabled (openssh-server, not openssh-server-pam package) [90a9e74aa19bf7e0-vuln]
- PasswordAuthentication must be enabled in /etc/ssh/sshd_config (check /etc/ssh/sshd_config.d/ for drop-in configs on Alpine 3.19+) [90a9e74aa19bf7e0-vuln]
- At least one account with '*' password hash must exist [90a9e74aa19bf7e0-vuln]
- Another account with $5$ or $6$ hash must exist (for salt borrowing) [90a9e74aa19bf7e0-vuln]
- Alpine tiny-cloud images 3.18.11-3.24.3 have vulnerable default 'alpine' account with passwordless doas [90a9e74aa19bf7e0-vuln]

## Open questions
- What is the exact size threshold that triggers crypt() failure in musl—is it precisely 257 bytes or some other boundary? [0104ffe0a06b05b6-vuln]
- Are there other musl functions that return sentinel values on error that could create similar authentication logic bugs when integrated with OpenSSH or other authentication systems? [90a9e74aa19bf7e0-vuln]
- What other crypt() error conditions in musl return '*' or other potentially-matchable values beyond oversized input? [0104ffe0a06b05b6-vuln]
- What is the exploitability on OpenWrt with OpenSSH installed, Buildroot, and Yocto—do they have similar default configurations with passwordless accounts? [90a9e74aa19bf7e0-vuln]
- Did OpenSSH observe actual AI agents rediscovering this bug during their testing, or was that a general statement about their policy change on embargoes? [90a9e74aa19bf7e0-vuln]

## Sources
- 90a9e74aa19bf7e0-vuln: https://thehackernews.com/2026/11/openssh-issues-emergency-fix-for-flaw.html (OpenSSH/musl authentication bypass via oversized passwords, musl crypt() returns '*' on >256 byte input, salt borrowing from CVE-2016-6210 fix)
- 0104ffe0a06b05b6-vuln: https://www.bleepingcomputer.com/news/security/openssh-flaw-lets-attackers-log-into-password-disabled-linux-accounts/ (OpenSSH "*sshole" authentication bypass, AI-assisted discovery via 17,600 automated tests, Alpine cloud image default account privilege escalation)