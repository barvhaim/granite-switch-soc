---
agent: vuln
version: 1
updated: '2026-12-15'
last_confirmed: '2026-12-15'
sources: 2
claims: 20
single_source_claims: 11
uncited_claims: 4
confidence: medium
from_proposal: 20261205-221011.json
---

# Weak PRNG secrets → session forgery → admin RCE (and error-path disclosure chains)

## When it applies
- Session-signing keys, tokens or nonces come from a non-cryptographic RNG, and some output of that same generator reaches clients. [fed00cf74f222417, dac88c09e79d2877]
- An admin feature runs code, which turns any authentication bypass into RCE. [fed00cf74f222417]

## Case: Rejetto HFS CVE-2026-61500 (3.0.0–3.2.0, in KEV)
- HFS derives the cookie-signing key from JavaScript's `Math.random()` and leaks outputs of that generator to unauthenticated clients during login. [fed00cf74f222417]
- The chain: collect login responses, reconstruct the PRNG state, recover the key, forge an admin cookie, then get RCE through the `server_code` setting. [fed00cf74f222417, dac88c09e79d2877]
- GT13 used compromised HFS servers as relays against Check Point management servers. [fed00cf74f222417, dac88c09e79d2877]

## Investigation path
1. **Grep for weak RNGs in security code.** Look for `Math.random()`, `rand()`, or `java.util.Random` without SecureRandom, near `sign`, `secret`, `key`, `token`, `session`, `cookie`. [fed00cf74f222417, dac88c09e79d2877]
2. **Find leaks from the same generator instance.** Check for random-looking values in unauthenticated responses (login challenges, IDs, nonces). A shared instance makes state reconstruction feasible. [fed00cf74f222417]
3. **Work out feasibility:**
   - how many samples are needed
   - whether they can be collected without authentication
   - the PRNG algorithm (e.g. V8's xorshift128+ for Math.random)
   - which security decisions depend on its output. [dac88c09e79d2877]
4. **Reproduce on a lab instance.** Forge an admin cookie and show a privileged action works. [fed00cf74f222417]
5. **Map paths from privilege to code execution** (plugin upload, script config, `server_code`). [fed00cf74f222417]
6. **Check the patch for coverage.** Confirm every secret-generation callsite moved to a CSPRNG, not just one. [fed00cf74f222417]

## Related chain: error-path disclosure → stored XSS (TYPO3 CVE-2026-125160, in KEV)
- Force a file upload to fail, e.g. with a filename longer than the filesystem allows. The Form Framework error then leaks the storage path, the supposedly unguessable folder name and the temp path. [dac88c09e79d2877]
- Build the public URL of an uploaded HTML file from that path. Where no CSP applies, the file runs as XSS. [dac88c09e79d2877]
- To find variants, audit upload, path-resolution and resource-limit error handlers for path leaks. Then check whether HTML uploads are served inline and whether a CSP applies. [dac88c09e79d2877]

## Detection ideas
- Many /login hits from one IP, followed by admin actions with no matching successful login. [fed00cf74f222417, dac88c09e79d2877]
- `server_code` changes from sessions that never authenticated interactively. Also check outbound connections from HFS servers, which may be relaying. [fed00cf74f222417]

## Sources
- fed00cf74f222417: https://www.bleepingcomputer.com/news/security/cisa-orders-feds-to-patch-critical-hfs-flaw-exploited-in-attacks-by-thursday/
- dac88c09e79d2877: https://securityaffairs.com/204439/security/u-s-cisa-adds-rejetto-http-file-server-and-typo3-cms-flaws-to-its-known-exploited-vulnerabilities-catalog.html
