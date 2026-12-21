---
agent: vuln
version: 1
updated: '2026-12-15'
last_confirmed: '2026-12-15'
sources: 1
claims: 49
single_source_claims: 21
uncited_claims: 28
confidence: low
from_proposal: 20261122-081956.json
---

# curl Command Generation: @ File-Read Directive Injection

## When it applies
- Applications that generate shell commands (curl, wget, ssh, nc) from user input
- "Copy as curl" features in security tools, browsers, or HTTP clients
- Server-side SSRF where backend invokes curl with attacker-controlled parameters
- Any code that constructs command-line invocations from network data

## Root cause in one sentence
Applications generate curl commands using `--data-binary`, `--data`, `-d`, or `-H` flags with values derived from attacker-controlled input without escaping or stripping the `@` prefix, which curl interprets as a directive to read from the specified file path rather than treating the value as literal data. [dfe7322c309b28b0-vuln]

## How it was found
Discovered through code review of Burp Suite Pro's "Copy as curl command" feature and reading curl's manual documentation for `--data-binary` flag behavior. The researcher recognized that documented @ file-read behavior could be exploited when applications generate curl commands from HTTP request bodies starting with @. [dfe7322c309b28b0-vuln]

## Trust boundaries
- **User copies data → user executes command**: Attacker-controlled HTTP request data crosses into privileged execution context when user runs generated curl command
- **Network input → command-line generation**: HTTP request bodies, headers, and parameters flow into shell command strings without sanitization
- **Application-generated commands → user's local filesystem**: curl running with user's privileges can read any file accessible to that user [dfe7322c309b28b0-vuln]

## Investigation path
1. **Identify command generation code**: Search for string concatenation or templating that builds curl commands. Grep for `curl`, `--data-binary`, `--data`, `-d`, `-H`, `subprocess`, `exec`, `shell_exec`, `system` calls. [dfe7322c309b28b0-vuln]
2. **Trace user input to command flags**: For each curl invocation, trace where flag values come from. Check if request bodies, headers, URL parameters, or JSON fields flow into command strings. [dfe7322c309b28b0-vuln]
3. **Read tool manuals for special prefixes**: For curl specifically, check documentation for `--data-binary`, `--data`, `-d`, `-H`, `--form`, `-F`. Document which flags interpret @ as file-read directive. Beyond curl, check wget (`--post-data`, `--header`), nc, ssh, and other CLI tools. [dfe7322c309b28b0-vuln]
4. **Test with @ prefix payloads**: Craft input starting with `@/etc/passwd`, `@/home/user/.ssh/id_rsa`, `@C:\Users\user\credentials.txt`. Execute generated commands with `--trace-ascii` or equivalent to observe what data is sent. [dfe7322c309b28b0-vuln]
5. **Check for safe/unsafe variant selection**: Look for conditional logic that chooses between safe variants (`--data-raw`, `--data-urlencode`) and unsafe variants (`--data-binary`, `--data`) based on input content. If code doesn't check for @ prefix before selecting variant, it's vulnerable. [dfe7322c309b28b0-vuln]
6. **Distinguish client-side from server-side impact**: If the command generation is client-side (browser extension, desktop app), exploitation requires user interaction. If server-side (SSRF, webhook processor, CI/CD system), exploitation is direct and high-severity. [dfe7322c309b28b0-vuln]

## Variant hypotheses
- **Other curl flags with file-read behavior**: Check `--form`/`-F`, `--upload-file`, `--cookie`, `--header` for similar @ handling [dfe7322c309b28b0-vuln]
- **Other CLI tools with similar features**: wget (`--post-file`, `--header`), nc with file input, ssh with identity file arguments, openssl with certificate/key file parameters
- **Server-side SSRF contexts**: Any backend service that invokes curl with user-controlled request bodies or headers—webhook processors, CI/CD pipelines, monitoring systems, API proxies [dfe7322c309b28b0-vuln]
- **Command generation in other HTTP clients**: Check httpie, postman-cli, insomnia-cli, or custom REST client implementations for similar command-generation features
- **Header injection**: The `-H` flag is also vulnerable—if attacker controls header values in generated commands, @ prefix in headers will read files [dfe7322c309b28b0-vuln]

## Exploitation
### Client-side (Burp Suite / Chrome)
1. Intercept HTTP request in Burp Suite or Chrome DevTools
2. Modify request body to start with `@/home/user/.ssh/id_rsa` or other sensitive file path
3. Use "Copy as curl" feature to generate command
4. When victim executes the curl command, contents of specified file are sent to attacker's server in request body [dfe7322c309b28b0-vuln]

### Server-side SSRF
1. Find SSRF endpoint that invokes curl with attacker-controlled request body
2. Send request with body `@/etc/passwd` or other system file
3. Curl reads and exfiltrates file contents to attacker-controlled destination
4. No user interaction required; direct exploitation from network attacker [dfe7322c309b28b0-vuln]

## Detection ideas
- **Static analysis**: Scan code for curl command construction where `--data-binary`, `--data`, `-d`, or `-H` values are derived from untrusted input without @ prefix validation
- **Runtime monitoring**: Log curl command invocations and alert on `--data-binary @<path>` or `-H "Header: @<path>"` patterns, especially with paths to sensitive files (`.ssh/`, `/etc/`, credential stores)
- **Behavioral**: Monitor for curl processes reading files outside application's working directory, especially in SSRF contexts where curl shouldn't access local filesystem at all

## Pitfalls
- **Don't assume documented behavior is not a vulnerability**: curl's @ file-read is documented and intentional, but it becomes a security issue when applications generate commands from untrusted input without sanitization [dfe7322c309b28b0-vuln]
- **Client-side user interaction doesn't make this low severity**: One-click exploitation in trusted developer tools (Burp, Chrome DevTools) is a realistic phishing and social engineering vector [dfe7322c309b28b0-vuln]
- **Filtering @ prefix is insufficient**: Attacker can use relative paths, symlinks, or encoding to bypass naive filters. The correct fix is using safe variants (`--data-raw`) or comprehensive escaping
- **Server-side SSRF is critical**: When this bug appears in backend services, it's unauthenticated local file disclosure without user interaction—prioritize SSRF contexts in triage [dfe7322c309b28b0-vuln]

## Code review checklist
When auditing command generation:
1. Locate all curl invocations (subprocess calls, shell_exec, system, backticks)
2. Trace where values for `--data-binary`, `--data`, `-d`, `-H`, `--form` flags originate
3. Check if @ prefix is stripped or escaped before concatenation into command string
4. Verify whether code uses safe variants (`--data-raw`, `--data-urlencode`) or unsafe variants (`--data-binary`, `--data`)
5. Test with payloads: `@/etc/passwd`, `@/proc/self/environ`, `@~/.ssh/id_rsa`, `@C:\\Users\\user\\ntuser.dat`
6. For server-side code, verify curl is not used in SSRF contexts or that @ prefix is blocked

## Real-world examples
### Burp Suite Pro CVE
Burp's "Copy as curl command" feature generated commands using `--data-binary` with request body content. When HTTP request body started with `@/home/user/.ssh/id_rsa`, the generated curl command read and exfiltrated the SSH private key to the target server when executed by the user. [dfe7322c309b28b0-vuln]

### Google Chrome "copy as cURL"
Chrome DevTools' "Copy as cURL" feature had the same issue in both request bodies and headers (`-H`). Attacker could craft requests with headers like `X-Custom: @/home/user/.aws/credentials` to exfiltrate credentials when victim executed the copied command. [dfe7322c309b28b0-vuln]

## Takeaways
- When auditing command-line generation code, read the full manual for every flag used—documented behaviors can be security issues even if not 'vulnerabilities' in the tool itself. Check for special prefixes (@, !, %), metacharacters, and file-read directives. [dfe7322c309b28b0-vuln]
- Trust boundaries exist not just in code but in human workflows: "user copies data → user executes command" is a boundary where attacker-controlled data crosses into privileged execution context. Audit features that generate executable commands from network data. [dfe7322c309b28b0-vuln]
- To find variants of curl @ file-read bugs, grep codebases for command generation using `--data-binary`, `-d`, `--data`, `-H` and check if @ prefix is stripped or escaped before values are included. Also check wget, nc, ssh, and other CLI tools with similar features. [dfe7322c309b28b0-vuln]
- The fix (switching to `--data-raw` for @ prefix values) reveals the vulnerability class: when a tool offers both safe and unsafe variants of the same feature, check if the codebase always uses the safe variant or conditionally switches based on input characteristics. [dfe7322c309b28b0-vuln]
- Server-side SSRF with curl invocation is higher priority than client-side copy-as-curl for this bug class—no user interaction required, so test @ prefix injection in SSRF contexts first when triaging. [dfe7322c309b28b0-vuln]
- Document special character behaviors as a bug class alongside injection: @ in curl, ! in bash history expansion, % in printf-like functions. These are findable by reading manuals that developers skip. [dfe7322c309b28b0-vuln]

## Open questions
- What other curl flags beyond `--data-binary`, `--data`, `-d`, `-H` have @ file-read behavior?
- Are there similar documented-but-overlooked behaviors in wget, nc, ssh, openssl, or other common CLI tools?
- How many server-side SSRF implementations are vulnerable to this in the wild?
- Does the @ behavior work in curl's `--cookie`, `--form`, or `--upload-file` flags?

## Sources
- dfe7322c309b28b0-vuln: https://portswigger.net/research/the-curl-quirk-that-exposed-burp-suite-amp-google-chrome (curl @ file-read directive in --data-binary, Burp Suite and Chrome "copy as curl" local file disclosure, CVE-2024-53677)
