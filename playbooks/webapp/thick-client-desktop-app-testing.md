---
agent: webapp
version: 3
updated: '2026-12-15'
last_confirmed: '2026-12-15'
sources: 2
claims: 75
single_source_claims: 26
uncited_claims: 49
confidence: low
from_proposal: 20261203-084737.json
---

# Thick-client desktop application testing

Desktop and thick-client applications often implement authentication, credential storage, and update mechanisms locally, creating opportunities for bypass and compromise that differ from pure web apps. This playbook covers testing patterns specific to installed software that connects to backend services, including integration connectors and plugins that bridge services.

## When this applies

- Desktop applications that authenticate users against a backend service
- Software with built-in update mechanisms
- Thick clients that store credentials locally for convenience
- Enterprise or government desktop software handling sensitive data
- Integration connectors and plugins that bridge services (SMS gateways, OpenOTP, authentication providers) [2b22b4c7e280fddc-webapp]

## Triage signals

- Application downloads updates or libraries during startup or on schedule
- Credentials are "remembered" between sessions without SSO
- Authentication flow involves client-side request assembly before server call
- Configuration files in application directory contain encoded or encrypted data
- Network traffic shows both HTTP and HTTPS connections
- Integration connectors or plugins that handle authentication or sensitive message content [2b22b4c7e280fddc-webapp]

## Investigation path

### 1. Insecure update mechanism

**Goal:** Determine if updates can be replaced via MITM.

1. **Identify update check behaviour**
   - Run the application through a local proxy (Burp, OWASP ZAP, Fiddler)
   - Monitor all outbound requests during startup and scheduled update checks
   - Look for HTTP (not HTTPS) requests fetching executables, DLLs, JARs, or archives [afd254a75e449763-webapp]

2. **Test file replacement**
   - Position yourself as MITM (ARP spoofing on local network, or modify host's proxy/DNS)
   - Serve a benign test file (e.g., text file with known content) when the application requests an update
   - Check if the application accepts and writes the replacement without signature validation [afd254a75e449763-webapp]

3. **Check signature validation**
   - If updates are fetched over HTTPS, attempt to replace the downloaded file on disk before installation
   - Confirm whether cryptographic signatures are verified; test with modified files

**Impact proof:** Demonstrate arbitrary code execution by replacing a library or update binary.

### 2. Weak credential storage

**Goal:** Recover plaintext credentials from local storage.

1. **Locate credential storage**
   - Search application directory and user AppData/Application Support folders for config files (`.conf`, `.ini`, `.xml`, `.json`, `.db`, `.sqlite`)
   - Grep for keywords: `password`, `pass`, `token`, `auth`, `credential`, `secret` [afd254a75e449763-webapp]

2. **Analyze encoding scheme**
   - Check if values are Base64, hex-encoded, XOR with static key, or custom reversible transform
   - Test decoding with common schemes; examine application code (decompile if necessary) to find the encoding function [afd254a75e449763-webapp]

3. **Verify credential reuse**
   - Decode the stored value and confirm it matches the user's actual password
   - Test if the same encoding key/algorithm is shared across all installations

**Impact proof:** Show plaintext password recovery from a stolen config file.

### 3. Client-side authentication bypass

**Goal:** Authenticate as another user without their password.

1. **Capture authentication flow**
   - Proxy a legitimate login and inspect all requests/responses
   - Identify which parameters carry user identity (username, user ID, role, tenant ID) [afd254a75e449763-webapp]

2. **Modify client-side identity assertions**
   - Replay the authentication request with a different username or user ID
   - Check if the server accepts the modified identity without re-verifying credentials [afd254a75e449763-webapp]
   - Test modifying role or privilege fields if present

3. **Bypass the login form entirely**
   - If the client assembles a session token or proof locally, craft one without going through the login UI
   - Test if the application skips server-side validation when the client presents a "valid" structure

**Impact proof:** Log in as an arbitrary user (real username from public documentation or error messages) and access their data.

### 4. TLS certificate validation and credential exposure in connectors

**Goal:** Test if integration connectors validate TLS certificates and handle credentials securely.

1. **Analyze TLS/certificate validation implementation** → Proxy connector traffic through self-signed certificate *(via Burp Suite, mitmproxy, or similar)* → If connection succeeds without error, certificate validation is missing (CWE-295) [2b22b4c7e280fddc-webapp]
2. **Inspect how connection credentials and SMS content are transmitted** → Capture HTTP requests made by connector *(via network traffic interception or source code review)* → Check if credentials and message content are in URL parameters vs request body [2b22b4c7e280fddc-webapp]
3. **Demonstrate MITM exploit scenario** → Set up proof-of-concept MITM to show credential/content interception *(via attacker-controlled network position)* → Combine missing TLS validation with credential exposure in URLs for high-impact demonstration [2b22b4c7e280fddc-webapp]

**Impact proof:** Show credential interception via MITM and credential exposure in proxy logs, load balancer logs, and browser history.

## Detection ideas (for defenders)

- Monitor for HTTP connections to update servers; alert on unsigned or HTTP-fetched binaries
- Hash and baseline legitimate update files; detect modifications post-download
- Server-side: log authentication requests and alert when user ID in token mismatches user ID in request body
- Server-side: enforce that all authentication decisions happen server-side; never trust client-supplied role or user claims without signature
- Detect multiple logins from the same desktop instance with different user IDs in short succession
- Alert on successful TLS connections through self-signed certificates from integration connectors [2b22b4c7e280fddc-webapp]
- Monitor for sensitive credentials appearing in URL parameters in proxy logs and load balancer access logs [2b22b4c7e280fddc-webapp]

## Pitfalls

- **Testing scope:** Desktop software may be in scope, but MITM attacks on a public network or ISP may violate program rules. Confirm you can test update mechanisms on a network you control.
- **Code signing bypass:** Even if updates are signed, check if the application actually validates the signature. Presence of a signature ≠ enforcement.
- **Partial server-side checks:** Some applications validate authentication server-side but trust client-supplied role or tenant ID. Test both.
- **Credential storage encryption vs. encoding:** "Encrypted" config files often use static keys embedded in the binary, making them effectively encoded. Don't assume encryption is strong without reversing the key derivation.
- **TLS validation testing:** Test with self-signed certs from scope-approved network positions only; testing on production traffic may violate terms [2b22b4c7e280fddc-webapp]
- **Double-vulnerability reporting:** When finding both missing TLS validation and credential exposure, document both as they compound severity [2b22b4c7e280fddc-webapp]

## Checklist

- [ ] Proxy all application traffic during startup, login, and update checks
- [ ] Identify any HTTP requests for executables, libraries, or updates
- [ ] Test MITM file replacement and check for signature validation
- [ ] Locate and extract credential storage; test common encoding schemes
- [ ] Capture authentication requests and replay with modified user identity fields
- [ ] Test if role or privilege claims in client requests are validated server-side
- [ ] Decompile or reverse the application if source is unavailable to understand crypto and auth logic
- [ ] Test integration connectors for TLS certificate validation by proxying through self-signed cert [2b22b4c7e280fddc-webapp]
- [ ] Inspect all connector HTTP requests for credentials in URL parameters [2b22b4c7e280fddc-webapp]
- [ ] Check proxy logs, load balancer logs, and browser history for credential exposure evidence [2b22b4c7e280fddc-webapp]

## Real-world examples

- **Płatnik (Polish Social Insurance software):** HTTP-based updates allowed MITM file replacement (CVE-2026-110970); weak password encoding in config files (CVE-2026-110971); client-side authentication bypass via parameter modification (CVE-2026-110972) [afd254a75e449763-webapp]
- **SMSEagle RCDevs OpenOTP SMS integration connector (versions 1.0-1.1):** Failed to validate TLS certificates and transmitted connection credentials plus message content as URL parameters, allowing MITM credential interception. Fixed in version 1.1 (CVE-2026-127118). [2b22b4c7e280fddc-webapp]

## Takeaways

- When testing integration connectors or plugins, check TLS certificate validation by proxying through a self-signed cert—absence indicates CWE-295 [2b22b4c7e280fddc-webapp]
- Inspect all HTTP requests from integration software for credentials in URL parameters; these are logged by proxies, load balancers, and appear in browser history—escalate as credential exposure [2b22b4c7e280fddc-webapp]
- Look for double-vulnerability patterns in connectors: weak transport security often pairs with poor credential handling, increasing severity [2b22b4c7e280fddc-webapp]
- Test SMS/OTP integration endpoints for credential exposure—these often handle sensitive MFA data and may transmit credentials insecurely [2b22b4c7e280fddc-webapp]
- When reviewing third-party connector code, prioritize checking how HTTP clients are initialized (certificate validation settings) and how authentication is performed (parameter placement) [2b22b4c7e280fddc-webapp]
- When you find credentials in URL parameters, expand your impact proof by checking proxy logs, load balancer logs, and browser history as concrete data sources where the credentials are written—gives you multiple exploitation paths [2b22b4c7e280fddc-webapp]

## Sources

- afd254a75e449763-webapp: https://cert.pl/en/posts/2026/10/CVE-2026-110970/
- [2b22b4c7e280fddc-webapp](https://cert.pl/en/posts/2026/11/CVE-2026-127118/)