---
agent: vuln
version: 1
updated: '2026-11-04'
last_confirmed: '2026-11-04'
sources: 1
claims: 26
single_source_claims: 16
uncited_claims: 10
confidence: low
from_proposal: 20261104-141214.json
---

# Bash Arithmetic Command Injection

## When it applies
- Scripts that process untrusted network input (version strings, user IDs, numeric parameters) in bash arithmetic contexts
- Version comparison logic that uses `(( ... ))`, `let`, or `$(( ... ))` with user-supplied strings
- WebSocket handlers, CGI scripts, or shell-based APIs that validate numeric input

## Root cause in one sentence
Bash arithmetic contexts evaluate command substitutions like `$(cmd)` even when the input appears numeric, because arithmetic evaluation happens **before** the shell determines whether the expression is purely numeric.

## How it was found
CVE-2026-1731 was discovered through analysis of incomplete remediation for CVE-2024-12356 in BeyondTrust's thin-scc-wrapper script. Both vulnerabilities exploited insufficient validation of the `remoteVersion` parameter during WebSocket handshakes. [76f7b8b593e4517a]

## Trust boundaries
- **Network input → shell arithmetic**: Any parameter from HTTP/WebSocket requests that reaches bash arithmetic evaluation without strict type validation
- **Numeric coherence checks → arithmetic evaluation**: Checks that validate 'numeric appearance' (e.g., contains digits) but don't prevent bash from interpreting arithmetic operators or command substitutions

## Investigation path
1. **Identify bash arithmetic contexts in scripts handling network input**: Grep for patterns like `(( *variable`, `let.*variable`, or `$((` in scripts processing HTTP parameters, WebSocket messages, or user-supplied data. [76f7b8b593e4517a]
2. **Trace untrusted input to arithmetic evaluation**: For each arithmetic context, backtrack to the source of the variable. Check if it comes from request parameters, environment variables, or file content controlled by attackers. [76f7b8b593e4517a]
3. **Check input validation**: Verify whether validation uses strict regex anchors like `^[0-9]+$` or merely checks for 'numeric coherence' (contains digits, no obvious shell metacharacters). Bash will evaluate `a[$(cmd)]0` as arithmetic even though it looks partially numeric. [76f7b8b593e4517a]
4. **Test with command substitution payloads**: Try inputs like `a[$(cmd)]0`, `$(cmd)`, `$(($(cmd)))`, and `0$(cmd)0`. These exploit the fact that bash evaluates the command substitution during arithmetic parsing before deciding if the expression is valid. [76f7b8b593e4517a]
5. **Check for incomplete remediation patterns**: If a previous CVE patched the same code path, compare the old and new validation logic. Numeric coherence checks (blacklisting some characters, checking for digits) often fail to prevent all arithmetic evaluation. [76f7b8b593e4517a]
6. **Reproduce against a running target**: Stand up the vulnerable service, craft a WebSocket handshake or HTTP request with the malicious payload, and confirm command execution. Check for DNS callbacks, HTTP requests, or file writes. [76f7b8b593e4517a]

## Variant hypotheses
- **Other parameters in the same handler**: If `remoteVersion` was vulnerable, check all other parameters processed during the same WebSocket handshake or HTTP handler (e.g., `clientVersion`, `userId`, `sessionId`). [76f7b8b593e4517a]
- **Sibling scripts in the same product**: Search for similar version comparison logic in other components of the same software. BeyondTrust had multiple remote support tools sharing code patterns. [76f7b8b593e4517a]
- **Other remote access/privileged access management platforms**: Check competitors and similar products (Citrix, TeamViewer, LogMeIn, CyberArk, etc.) for bash-based version validation in WebSocket or API endpoints. [76f7b8b593e4517a]
- **Incomplete remediation in prior CVEs**: When a vendor patches one bash injection CVE, audit the entire script for other arithmetic contexts or similar input handling. CVE-2026-1731 was incomplete remediation of CVE-2024-12356. [76f7b8b593e4517a]

## Exploitability
Pre-authentication RCE in CVE-2026-1731 was demonstrated in the wild with webshell deployment, backdoor installation, and data exfiltration. The vulnerability requires only network access to the WebSocket endpoint. [76f7b8b593e4517a]

## Detection ideas
- **Monitor for malformed version strings in logs**: Alert on `remoteVersion` or similar parameters containing `$(`, backticks, or arithmetic operators in WebSocket/HTTP request logs. [76f7b8b593e4517a]
- **Detect post-exploitation artifacts**: Watch for shell processes spawned by web server users (www-data, apache, nginx) executing commands like nslookup with hex-encoded subdomains, curl/wget downloads, or Python/bash dropper scripts. [76f7b8b593e4517a]
- **Webshell indicators**: One-line PHP eval webshells with POST parameter handlers, China Chopper/AntSword patterns, and password-protected upload scripts in web roots. [76f7b8b593e4517a]

## Pitfalls
- **Relying on blacklists or partial validation**: Checking for absence of `;`, `|`, or `&` does not prevent arithmetic injection. Bash arithmetic contexts have their own syntax. [76f7b8b593e4517a]
- **Assuming 'looks numeric' is safe**: Strings like `a[$(cmd)]0` pass many numeric coherence checks but still execute commands in arithmetic evaluation. [76f7b8b593e4517a]
- **Trusting vendor patches without verification**: Incomplete remediation is common for bash injection bugs. Always verify that fixes constrain the INPUT TYPE (regex `^[0-9]+$`) rather than just blacklisting characters. [76f7b8b593e4517a]

## Code review checklist
When reviewing bash scripts for arithmetic injection:
1. Locate all `(( ))`, `let`, and `$(( ))` expressions
2. For each, identify the source of every variable inside
3. If any variable comes from untrusted input, verify it matches `^[0-9]+$` **before** reaching the arithmetic context
4. Check that validation does not use substring matching or partial checks
5. Look for prior CVEs in the same file—incomplete remediation is a strong signal

## Sources
- 76f7b8b593e4517a-vuln: https://unit42.paloaltonetworks.com/beyondtrust-cve-2026-1731/ (CVE-2026-1731: bash arithmetic command injection in BeyondTrust thin-scc-wrapper, pre-auth RCE, incomplete remediation of CVE-2024-12356, exploited by Silk Typhoon/APT27/UNC5221)