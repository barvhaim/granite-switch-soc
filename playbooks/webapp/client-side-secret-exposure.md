---
agent: webapp
version: 6
updated: '2026-12-15'
last_confirmed: '2026-12-15'
sources: 4
claims: 74
single_source_claims: 47
uncited_claims: 27
confidence: medium
from_proposal: 20261213-075145.json
---

# Client-Side Secret Exposure in JavaScript Bundles and HTTP Headers

Server-side secrets (API keys, database credentials, webhook URLs, storage credentials) shipped in client-accessible JavaScript bundles downloaded by every visitor, or exposed via debug HTTP response headers. Common in AI-built sites, no-code platforms, and applications where developers place backend credentials in client-accessible configuration fields. Also applies to cloud development environments where CSRF-vulnerable file uploads can write secrets to shell profiles for persistence. CDN and cloud infrastructure debug functionality can leak secrets via HTTP headers when misconfigured.

## When this applies

- Newly registered domains and AI-built websites
- No-code/low-code platforms (Bubble, Next.js, WordPress)
- Sites with multiple sibling domains sharing infrastructure
- Any web application serving bundled JavaScript to browsers
- Third-party JavaScript supply chain (RUM, analytics, monitoring scripts)
- Cloud development shells and browser-based IDEs
- File upload features in cloud platforms
- CDN and cloud infrastructure with debug functionality (Akamai, AWS, Azure) [8527323b3e8551f3-webapp]
- Edge compute platforms (Akamai EdgeWorkers, Cloudflare Workers, AWS Lambda@Edge) [8527323b3e8551f3-webapp]

## Triage signals

- Short generic domain names suggesting template reuse (ask, call, chat, get, hello)
- Bubble platform markers: `x-bubble-perf` HTTP header, `dynamic.js` bundle
- Next.js build artifacts: `_app.js`, page bundles with inlined configuration
- Recently registered domains (check WHOIS age)
- Multiple domains under same operator/brand
- File upload responses with text/html Content-Type
- Cloud shell or browser-based IDE features
- Debug response headers (Pragma: akamai-x-get-extracted-values, X-Akamai-Session-Info) [8527323b3e8551f3-webapp]
- Edge compute debug functionality exposed (Akamai-Ew-Trace tokens) [8527323b3e8551f3-webapp]

## Investigation path

### Test JavaScript bundle exposure

1. **Pull main JavaScript bundle** → Download and examine main application JavaScript *(via browser DevTools Sources tab, or curl/wget)* → Extract all .js files loaded by the page [229ca1cd91c40cc8]
2. **Grep for server-side credential patterns** → Search bundle content for secret-like strings *(via grep, IDE search, or automated scanner)* → Look for `sk_`, `sk_live_`, `service_role`, `hooks.slack.com`, `aws_access_key`, OpenAI API keys [229ca1cd91c40cc8]
3. **Filter out browser-safe values** → Eliminate noise from legitimate client-side keys *(via pattern matching)* → Ignore reCAPTCHA site keys, Stripe `pk_`, Supabase `anon` keys—only server-only tokens matter [229ca1cd91c40cc8]
4. **Check for secret reuse across domains** → If domain has generic name, search for sibling domains and check their bundles *(via WHOIS, certificate transparency, DNS enumeration)* → Clone-and-leak pattern: same secret may appear on all related sites [229ca1cd91c40cc8]
5. **Verify platform type** → Check HTTP response headers and bundle structure *(via HTTP headers, bundle naming conventions)* → Bubble apps serve config in `dynamic.js`; Next.js inlines it in `_app` or page bundles [229ca1cd91c40cc8]
6. **Scan for multiple distinct secrets** → Review entire bundle, not just first match *(via comprehensive grep)* → A single site can ship multiple secrets for different features [229ca1cd91c40cc8]

### Test CDN/infrastructure debug headers

1. **Test Akamai debug headers** → Send request with `Pragma: akamai-x-get-extracted-values` *(via curl or Burp)* [8527323b3e8551f3-webapp]
2. **Check for X-Akamai-Session-Info response** → Response header contains Property Manager variable names and values [8527323b3e8551f3-webapp]
3. **Extract leaked variables** → Parse response for JWT values, NS_HOSTNAME, NS_KEYNAME, NS_KEY, NS_CPCODE, origin hostnames [8527323b3e8551f3-webapp]
4. **Test extracted credentials** → Use leaked tokens as Authorization headers or leaked NetStorage credentials with netstorageapi library [8527323b3e8551f3-webapp]
5. **Test edge compute debug functionality** → For EdgeWorkers, generate valid trace token using leaked HMAC key with `Akamai-Ew-Trace` header format [8527323b3e8551f3-webapp]
6. **Analyze debug responses** → Look for JavaScript stack traces, variable values, internal configuration [8527323b3e8551f3-webapp]

### Test file upload contexts

1. **Test file upload response handling** → On cloud shells or file storage platforms, upload a file and inspect the response Content-Type and body *(via file upload feature)* → If Content-Type is text/html and response echoes parameters like uri, path, or filename, test for reflected XSS [218fb00e008c5db9]
2. **Test CSRF on file upload endpoints** → Attempt file upload via cross-origin form submission or fetch without CSRF tokens *(via attacker-controlled webpage)* → Target shell profile files like `.bash_profile`, `.bashrc`, `.zshrc` for persistence [218fb00e008c5db9]

## Related techniques

- Hardcoded credentials in source code (CWE-798)
- Cleartext storage of sensitive information (CWE-312)
- Third-party JavaScript supply chain compromise
- DNS hijacking leading to malicious script injection
- CSRF file upload for persistence (see Thick-client desktop app testing playbook)
- Reflected XSS in file upload responses
- Debug functionality abuse
- Cloud API credential theft

## Detection ideas

**For defenders:**

- Scan client-side bundles during CI/CD for secret patterns before deployment
- Use CSP with Subresource Integrity (SRI) hashes to prevent CDN/DNS compromise from injecting code
- Monitor third-party script domains for DNS/IP address changes (passive DNS)
- Alert on file uploads to privileged shell profile paths from cross-origin requests [218fb00e008c5db9]
- Flag file upload responses with text/html Content-Type that reflect user-controlled parameters [218fb00e008c5db9]
- Monitor for Pragma: akamai-x-get-extracted-values or similar debug headers from non-administrative sources [8527323b3e8551f3-webapp]
- Alert on X-Akamai-Session-Info responses containing sensitive variable names (JWT, NS_KEY, NS_HOSTNAME) [8527323b3e8551f3-webapp]
- Detect Akamai-Ew-Trace header usage from external clients [8527323b3e8551f3-webapp]
- Flag NetStorage API access using credentials that shouldn't be client-accessible [8527323b3e8551f3-webapp]

**For testing:**

```bash
# Download and scan main bundle
curl -s https://target.com | grep -oP 'src="[^"]+\.js"' | while read url; do
  curl -s "$url" | grep -E '(sk_|sk_live_|service_role|hooks\.slack\.com|aws_access_key|sk_test_)'
done
```

```bash
# Test Akamai debug headers
curl -H "Pragma: akamai-x-get-extracted-values" -v https://target.com | grep X-Akamai-Session-Info
```

## Pitfalls

- Thousands of false positives from browser-safe values (reCAPTCHA site keys, Stripe `pk_`, Supabase `anon` keys)—filter these out before reporting [229ca1cd91c40cc8]
- Not all exposed secrets are exploitable; verify the secret type matches server-side-only patterns
- Some platforms provide warnings when developers place secrets in client fields; document whether the platform failed to warn
- CSRF file upload may require specific network positions or authentication states; test from scope-approved locations [218fb00e008c5db9]
- File upload XSS may only trigger when response is viewed in certain contexts (direct navigation vs fetch response) [218fb00e008c5db9]
- Debug functionality may be intentionally enabled for specific use cases; verify whether exposure is a misconfiguration [8527323b3e8551f3-webapp]
- Leaked "JWT" values may not actually be JWTs—validate by attempting to use them, not just by name [8527323b3e8551f3-webapp]
- Some debug headers may be platform-wide misconfigurations affecting many targets; programs may already be aware [8527323b3e8551f3-webapp]

## Takeaways

- On newly registered domains, pull the main JavaScript bundle and grep for `sk_`, `sk_live_`, `service_role`, `hooks.slack.com`, and `aws_access_key` patterns to find server-side secrets shipped to the browser [229ca1cd91c40cc8]
- Bubble apps serve client config in `dynamic.js`; Next.js builds inline it in `_app` or page bundles. Both can leak secrets if the developer placed them in client-accessible fields [229ca1cd91c40cc8]
- Browser-safe values (reCAPTCHA site keys, Stripe `pk_`, Supabase `anon` keys) appear thousands of times and are noise; filter them out before reporting. Only `sk_`, `sk_live_`, `service_role`, and similar server-only tokens matter [229ca1cd91c40cc8]
- A single AI-built site can ship multiple distinct secrets for different features—one site had 12 OpenAI keys, one per content category. Check the whole bundle, not just the first match [229ca1cd91c40cc8]
- When third-party monitoring or analytics scripts are in scope, check their DNS history and infrastructure changes using passive DNS—sudden hosting provider changes (e.g., from Google Cloud to unknown server) may indicate compromise [3c8da2a0b6d392cf]
- On web3 trading platforms, test whether third-party scripts have DOM access to wallet signer objects and can programmatically trigger signature requests without user interaction—this is a critical privilege escalation path [3c8da2a0b6d392cf]
- On cloud development platforms with file upload, test whether the upload response Content-Type is text/html and whether parameters like uri, path, or filename are reflected unescaped—this creates reflected XSS [218fb00e008c5db9]
- When finding CSRF-able file upload in cloud shells, target `.bash_profile`, `.bashrc`, `.zshrc` for persistence; use cross-origin form submission to write attacker-controlled code that executes on every shell login [218fb00e008c5db9]
- Test Pragma: akamai-x-get-extracted-values on Akamai CDN targets; X-Akamai-Session-Info response may leak Property Manager variables including access tokens, NetStorage credentials (NS_KEY, NS_HOSTNAME, NS_KEYNAME, NS_CPCODE), or origin hostnames [8527323b3e8551f3-webapp]
- When you find leaked Akamai EdgeWorkers debug keys (HMAC secrets), generate valid Akamai-Ew-Trace tokens to access JavaScript stack traces and internal variable values via Pragma: akamai-x-ew-debug-subrequest [8527323b3e8551f3-webapp]
- Build wordlists from documentation: mine GitHub via BigQuery for HTTP headers by frequency, test debug headers at scale with Param Miner rather than manually guessing [8527323b3e8551f3-webapp]
- NetStorage credentials (NS_HOSTNAME, NS_KEYNAME, NS_KEY, NS_CPCODE) exposed in debug headers can be used directly with netstorageapi Python library for full read/write access to NetStorage accounts [8527323b3e8551f3-webapp]

## Real-world cases

- 35 of 22,306 AI-built sites exposed live server-side secrets in client JavaScript: OpenAI API keys (5 sites), Stripe secret keys (6 sites), Supabase service-role JWTs (4 sites), AWS keys (5 sites) [229ca1cd91c40cc8]
- One operator cloned same Slack webhook across 13 Bubble domains; another exposed identical Stripe `sk_live_` key across 4 domains under two brands [229ca1cd91c40cc8]
- DebugBear RUM script compromised via DNS hijack, injected code into Polymarket to drain $2.7M from 33 wallets by reusing browser sessions to sign transactions [3c8da2a0b6d392cf]
- Google Cloud Shell: File upload response reflected uri parameter unescaped in text/html response, enabling XSS; CSRF on file upload endpoints allowed writing to `.bash_profile` for persistence; combined with markdown viewer stored XSS and NEL poisoning to steal OAuth tokens; $20k total bounty [218fb00e008c5db9]
- Akamai debug headers at scale: Pragma: akamai-x-get-extracted-values exposed Property Manager variables on many bug bounty targets; leaked EdgeWorkers debug HMAC key enabled generating valid trace tokens; exposed NS_HOSTNAME, NS_KEYNAME, NS_KEY, NS_CPCODE NetStorage credentials with full read/write access; leaked JWT value (actually access token) bypassed authentication on sibling test domain [8527323b3e8551f3-webapp]

## Sources

- [229ca1cd91c40cc8](https://cyble.com/blog/secret-exposure-across-ai-built-websites/)
- [3c8da2a0b6d392cf](https://thehackernews.com/2026/11/hackers-steal-about-27-million-from.html)
- [218fb00e008c5db9](https://obmiblog.blogspot.com/2022/12/gcp-2022-few-bugs-in-google-cloud-shell.html)
- [8527323b3e8551f3-webapp](https://portswigger.net/research/pwned-as-intended)