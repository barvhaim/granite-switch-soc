---
agent: vuln
version: 2
updated: '2026-12-15'
last_confirmed: '2026-12-15'
sources: 2
claims: 39
single_source_claims: 23
uncited_claims: 11
confidence: medium
from_proposal: 20261128-075455.json
---

# NTLM Relay Attacks: Coercion and Relay Targets

## When it applies
- Windows enterprise environments using NTLM authentication
- Services accepting NTLM over HTTP/HTTPS without Extended Protection for Authentication (EPA)
- Code that handles UNC paths, embedded links, or automatic authentication triggers
- Exchange Server, Active Directory Certificate Services (AD CS), LDAP, and other privileged services
- File-handling code in Office applications (Outlook, Word, Excel) that may trigger automatic network connections

## Root cause pattern
NTLM relay vulnerabilities exist at trust boundaries where authentication can be forwarded without channel binding. The two-stage attack combines:
1. **Coercion primitive**: Forces victim to authenticate to attacker-controlled endpoint (UNC paths in Office documents, Outlook emails, WPAD, WebDAV redirects)
2. **Relay target**: Vulnerable service accepts NTLM authentication without verifying the client intended to authenticate to that specific server (missing EPA/channel binding)

The coercion bug and the relay target are separate vulnerabilities; fixing either stage breaks the chain. [e11bbbf6a392d8c0]

## Investigation path
1. **Identify coercion primitives**: Trace any file path handling that might trigger SMB/HTTP authentication automatically. Common sources: UNC path references in document parsers, email clients, file:// links, automatic proxy discovery (WPAD), WebDAV redirects. [e11bbbf6a392d8c0, e6db21ab66f4d43e-vuln]
2. **Check file-handling code in Office/Outlook for automatic network connections**: Audit document parsers, file property handlers, and embedded link processing. Look for code paths that resolve UNC paths or initiate network connections during file opening or parsing, especially before full user interaction. [e6db21ab66f4d43e-vuln]
3. **Distinguish Preview Pane from full file open**: If Preview Pane is not a vector, the vulnerability requires full file opening/processing. This limits but doesn't eliminate exploitation scope. [e6db21ab66f4d43e-vuln]
4. **Check relay targets**: Identify services that accept NTLM authentication over HTTP/HTTPS. Look for authentication handlers that trust NTLM credentials without verifying the intended destination. [e11bbbf6a392d8c0]
5. **Verify EPA/channel binding**: For each NTLM-accepting service over TLS, check if Extended Protection for Authentication is enabled and enforced. Look for EPA validation code or channel binding token verification. Services without EPA are relay targets. [e11bbbf6a392d8c0]
6. **Test EPA mode**: If EPA exists, verify whether it uses 'Always' mode or 'Enabled - When Supported'. The latter allows fallback to unprotected authentication with legacy clients, weakening protection. [e11bbbf6a392d8c0]
7. **Map privileged operations**: For confirmed relay targets, identify what privileged operations can be performed after successful authentication (certificate issuance in AD CS, mailbox access in Exchange, directory modification in LDAP). [e11bbbf6a392d8c0]

## Historical exploitation examples
- **CVE-2023-23397**: Outlook UNC path in email properties → coerces authentication → relayed to Exchange Server [e11bbbf6a392d8c0]
- **CVE-2026-124194**: Outlook spoofing vulnerability, opening specially crafted malicious file causes silent connection to attacker-controlled location, leaking NTLM v2 hash. Exploited in the wild. Preview Pane is not a vector. [e6db21ab66f4d43e-vuln]
- **CVE-2021-36942**: LSARPC coercion → relayed to AD CS → certificate issuance for privilege escalation [e11bbbf6a392d8c0]
- **ADV190023**: WPAD poisoning → coerced authentication → relayed to LDAP for domain privilege escalation [e11bbbf6a392d8c0]

## Variant hypotheses
- Look for any code that handles file paths, URLs, or resource locations that might trigger automatic authentication: document parsers, email clients, file browsers, backup tools, monitoring software [e11bbbf6a392d8c0, e6db21ab66f4d43e-vuln]
- When reviewing file-handling code in Office/Outlook, check for automatic network connections triggered by file parsing, especially UNC paths or WebDAV that cause NTLM authentication without user interaction. [e6db21ab66f4d43e-vuln]
- Check which Windows services accept NTLM over HTTP/HTTPS but don't have EPA enabled by default: these are relay target candidates [e11bbbf6a392d8c0]
- When a coercion CVE is disclosed (like CVE-2023-23397 or CVE-2026-124194), test whether it can be relayed to other services beyond the one mentioned in the advisory [e11bbbf6a392d8c0, e6db21ab66f4d43e-vuln]

## Detection ideas
- Monitor for NTLM authentication to external or unexpected IP addresses from internal clients
- Alert on rapid NTLM authentication followed by high-privilege operations (certificate requests, mailbox access)
- Track authentication patterns where the same credentials are used to authenticate to multiple services in quick succession
- Flag NTLM over HTTP/HTTPS to services that should have EPA enabled
- Correlate file-open events (especially in Outlook) to immediate network connections within a 5-minute window. Join EmailEvents with DeviceNetworkEvents on this timing to detect coercion attempts. [e6db21ab66f4d43e-vuln]
- Monitor EventID 4648 (explicit credential logon) to catch NTLM authentication from Outlook. This Windows security log event provides a different vantage point than network telemetry alone and confirms credential material left the endpoint. [e6db21ab66f4d43e-vuln]

## Pitfalls
- Don't treat coercion bugs and relay targets as the same vulnerability - they're separate issues in different components. When analyzing CVEs, separate the coercion bug from the relay target vulnerability. [e11bbbf6a392d8c0]
- 'Enabled - When Supported' EPA mode provides incomplete protection because it falls back to unprotected authentication for clients that don't support EPA. For complete mitigation assessment, verify whether a service uses 'Always' mode. [e11bbbf6a392d8c0]
- Manual EPA enablement has limited adoption due to compatibility concerns. Measuring deployment of manual mitigations often overstates real-world protection. [e11bbbf6a392d8c0]
- The absence of Preview Pane as a vector indicates the vulnerability requires full file opening/processing; this limits but doesn't eliminate exploitation scope—users still open files. [e6db21ab66f4d43e-vuln]

## Takeaways
- NTLM relay vulnerabilities exist at trust boundaries where authentication can be forwarded without channel binding; to find relay targets, identify services that accept NTLM authentication but don't verify the client intended to authenticate to that specific server [e11bbbf6a392d8c0]
- The two-stage relay attack pattern (coercion primitive + vulnerable target) means fixing either stage breaks the chain; when analyzing CVEs like CVE-2023-23397 or CVE-2026-124194, separate the coercion bug from the relay target vulnerability [e11bbbf6a392d8c0, e6db21ab66f4d43e-vuln]
- Extended Protection for Authentication (EPA) and channel binding are the primary mitigations for relay attacks because they bind authentication to the TLS channel, preventing forwarding; check for missing EPA in any service that accepts NTLM over HTTP/HTTPS [e11bbbf6a392d8c0]
- UNC path references in document parsers and email clients are high-value coercion primitives; when auditing Office integration code, trace any file path handling that might trigger SMB/HTTP authentication [e11bbbf6a392d8c0, e6db21ab66f4d43e-vuln]
- To find relay-vulnerable services, look for authentication handlers that trust NTLM credentials without verifying the intended destination; check if services validate channel binding tokens or EPA claims [e11bbbf6a392d8c0]
- The 'Enabled - When Supported' EPA mode allows backward compatibility but weakens protection; for complete mitigation assessment, verify whether a service uses 'Always' mode or falls back to unprotected authentication [e11bbbf6a392d8c0]
- When reviewing file-handling code in Office/Outlook, check for automatic network connections triggered by file parsing, especially UNC paths or WebDAV that cause NTLM authentication without user interaction. [e6db21ab66f4d43e-vuln]

## Sources
- e11bbbf6a392d8c0: https://www.microsoft.com/en-us/msrc/blog/2024/12/mitigating-ntlm-relay-attacks-by-default (Microsoft MSRC: EPA enabled by default in Exchange 2019 CU14, Windows Server 2025 AD CS and LDAP, NTLM relay mitigation roadmap)
- e6db21ab66f4d43e-vuln: https://www.rapid7.com/blog/post/em-patch-tuesday-november-2026 (CVE-2026-124194: Outlook NTLM hash leak zero-day, exploited in the wild, requires full file open)
