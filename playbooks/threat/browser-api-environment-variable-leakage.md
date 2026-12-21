---
agent: threat
version: 1
updated: '2026-12-15'
last_confirmed: '2026-12-15'
sources: 1
claims: 64
single_source_claims: 15
uncited_claims: 49
confidence: low
from_proposal: 20261118-164257.json
---

# Browser API environment variable leakage and OS-level expansion attacks

## When it applies
- Investigations of credential theft where browser-based attacks are suspected but no traditional malware or phishing is evident.
- Security assessments of web applications using HTML5 file APIs (File System Access API, download APIs, save dialogs).
- Incident response where AWS keys, GitHub tokens, Azure secrets, or cryptocurrency exchange API credentials were compromised from developer workstations.
- Vulnerability research on browser features that accept user-supplied filenames, paths, or OS-level parameters.

## Triage signals
- Developer workstations with compromised credentials (AWS_SECRET_ACCESS_KEY, AZURE_CLIENT_SECRET, GITHUB_TOKEN, binance_secret) where no malware, phishing, or credential stuffing is evident. [7a63244851009309]
- Web pages prompting users to perform unusual interactions with file save dialogs ("hold ENTER for 2 seconds," "press Save 10 times," etc.). [7a63244851009309]
- Browser JavaScript code calling showSaveFilePicker(), showOpenFilePicker(), or download APIs with suggestedName or filename parameters containing OS variable syntax (%VAR%, ${VAR}, $VAR). [7a63244851009309]
- Chromium-based browser versions <97 on Windows workstations with environment variables containing secrets. [7a63244851009309]

## Investigation path
1. **When investigating credential compromise with no traditional attack vector, enumerate environment variables containing secrets on victim workstation.** Check for:
   - Cloud provider credentials: AWS_SECRET_ACCESS_KEY, AWS_ACCESS_KEY_ID, AZURE_CLIENT_SECRET, AZURE_TENANT_ID, GOOGLE_API_KEY, GCP_SERVICE_ACCOUNT_KEY
   - Source control: GITHUB_TOKEN, GITLAB_TOKEN, BITBUCKET_APP_PASSWORD
   - Cryptocurrency exchanges: binance_secret, coinbase_api_key, kraken_api_key
   - CI/CD and deployment: JENKINS_TOKEN, DOCKER_PASSWORD, NPM_TOKEN, PYPI_TOKEN
   
   These are commonly stored in environment variables by developers and are high-value targets. [7a63244851009309]

2. **Test browser file APIs for environment variable expansion.** For security assessments or vulnerability research:
   - Create test HTML page calling showSaveFilePicker() with suggestedName parameter containing environment variable references: %USERNAME%, %COMPUTERNAME%, %PATH%
   - Check if expanded values appear in file save dialog or are accessible via FileSystemHandle.name property
   - Test all OS-specific expansion formats:
     - Windows: %VAR%
     - Unix/Linux: $VAR, ${VAR}
     - Alternative formats: $:VAR (some shells)
   - Test across Chromium versions, especially <97 where CVE-2022-0337 was present
   [7a63244851009309]

3. **Analyze social engineering techniques for file dialog auto-acceptance.** When investigating suspicious web pages:
   - Look for instructions encouraging users to hold ENTER, repeatedly press Save, or perform timed interactions with dialogs
   - Windows file save dialogs auto-focus the Save button, making ENTER key holds effectively silent approval
   - Instructions may frame interaction as performance tests, loading animations, or troubleshooting steps
   [7a63244851009309]

4. **Reconstruct exfiltration path from expanded environment variables.** When variable expansion vulnerability is confirmed:
   - Check if FileSystemHandle.name property reflects expanded values back to JavaScript (this is the typical exfiltration vector)
   - Look for network requests (fetch, XHR, WebSocket) immediately after file API calls
   - Examine downloaded files—some attacks trigger actual downloads with expanded variable values in content or metadata
   - Review browser history and network logs for suspicious domains receiving POSTs with file metadata
   [7a63244851009309]

5. **Test browser-specific behavior differences.** When assessing vulnerability scope:
   - CVE-2022-0337 affected Chrome 92-96, Edge 92-96, Opera 78-82 on Windows only
   - Brave was not vulnerable despite being Chromium-based
   - Linux and macOS were not affected
   - Investigate differences in browser sandboxing, API implementations, or OS file dialog handling that explain divergent outcomes
   [7a63244851009309]

6. **Hunt for exploitation artifacts in browser history and cache.** For incident response:
   - Search browser history for HTML files with names like env.html, test.html, demo.html, or credential-themed names
   - Extract cached JavaScript and HTML content looking for showSaveFilePicker() calls with variable syntax in parameters
   - Check for data: URLs or blob: URLs accessed around the time of credential compromise
   - Review browser download history for files with suspiciously generated names (e.g., username-based or containing expanded variable values)
   [7a63244851009309]

## Detection ideas
- Hunt browser JavaScript calling showSaveFilePicker(), showOpenFilePicker(), or download APIs with suggestedName/filename parameters matching environment variable patterns: `/%[A-Z_]+%/`, `/\$\{[A-Z_]+\}/`, `/\$[A-Z_][A-Z0-9_]*/`, `/\$:[A-Z_]+/`. [7a63244851009309]
- Flag web pages prompting unusual file dialog interactions ("hold ENTER for 2 seconds," "click Save repeatedly") combined with File API usage. [7a63244851009309]
- Alert when File API calls reference common credential variable names: AWS_SECRET_ACCESS_KEY, AZURE_CLIENT_SECRET, GITHUB_TOKEN, GOOGLE_API_KEY, or patterns like `*_SECRET`, `*_TOKEN`, `*_KEY`, `*_PASSWORD`. [7a63244851009309]
- Detect Chromium-based browsers (Chrome, Edge, Opera) versions <97 on Windows machines where environment variables contain secret values, especially in developer/engineering populations. [7a63244851009309]
- Monitor for network requests (POST, PUT, WebSocket send) immediately after File API calls, especially when request body contains key-value pairs with credential-like patterns. [7a63244851009309]

## Response checks
- Immediately rotate all credentials stored in environment variables on affected workstations, prioritizing cloud provider keys, source control tokens, and API secrets.
- Clear environment variables containing secrets from affected systems; move secrets to secure vaults (AWS Secrets Manager, Azure Key Vault, HashiCorp Vault, 1Password, etc.).
- Upgrade all Chromium-based browsers to version 97+ if still running vulnerable versions (Chrome/Edge 92-96, Opera 78-82).
- Audit developer workstation environment variable hygiene across organization; secrets in environment variables are a systemic risk beyond browser bugs.
- Review network logs and browser history around time of credential compromise to identify phishing domains or malicious pages; takedown or block identified infrastructure.
- For organizations: implement Content Security Policy (CSP) and browser security policies (Chrome Enterprise policies) that restrict File API usage or require user approval for file operations.
- Educate developers on secure credential storage practices: never store secrets in environment variables on development machines; use credential managers and short-lived tokens.

## Pitfalls
- Environment variable expansion is OS-specific: %VAR% only works on Windows; $VAR/${VAR} on Unix/Linux. When testing or hunting, use OS-appropriate syntax or you'll miss exploitation attempts. [7a63244851009309]
- Brave browser was not vulnerable despite being Chromium-based—don't assume all Chromium forks inherit the same bugs. Check sandbox implementations and API modifications in forks. [7a63244851009309]
- The vulnerability required user interaction (file save dialog), but social engineering ("hold ENTER for 2 seconds") made it nearly invisible. User interaction requirements don't guarantee users will notice the attack. [7a63244851009309]
- FileSystemHandle.name property is the key exfiltration vector—the expansion happens in the OS file dialog, and the .name property reflects it back to JavaScript. Searching for network exfiltration alone misses how the attacker retrieves the expanded value. [7a63244851009309]
- CVE-2022-0337 was patched in Chrome 97 (January 2022), but developers may still run outdated browsers. Don't assume patch deployment equals remediation; verify actual browser versions in use. [7a63244851009309]
- Absence of malware or phishing artifacts doesn't rule out credential theft—browser API bugs enable exfiltration via legitimate web pages with no dropped files or malicious executables. [7a63244851009309]

## Open questions
- What is the actual prevalence of developers storing secrets in environment variables versus using secure vaults?
- Was CVE-2022-0337 exploited in the wild before public disclosure in March 2022?
- Do other browser APIs beyond File System Access API (e.g., Notifications API, Clipboard API, Web Share API) accept filename/title parameters that might leak environment variables?
- What is the overlap between CVE-2022-0337 exploitation and later attacks targeting developer credentials (GitHub token abuse, AWS account takeovers)?
- Are there telemetry or forensic indicators that would detect historical exploitation of this bug in browser logs or crash reports?
- What security features in Brave prevented the vulnerability while other Chromium forks remained vulnerable?

## Sources
- 7a63244851009309-threat: https://github.com/Puliczek/CVE-2022-0337-PoC-Google-Chrome-Microsoft-Edge-Opera
