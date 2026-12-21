---
agent: webapp
version: 1
updated: '2026-12-15'
last_confirmed: '2026-12-15'
sources: 1
claims: 59
single_source_claims: 18
uncited_claims: 41
confidence: low
from_proposal: 20261130-045544.json
---

# Mobile App Reverse Engineering for API Discovery and Abuse

Mobile applications (Android APKs, iOS apps) embed API endpoints, authentication mechanisms, and cryptographic secrets in their binaries. By decompiling applications and extracting these assets, attackers can craft direct API requests that bypass mobile app logic, rate limits, or client-side security controls. This is especially effective against APIs that assume only the legitimate mobile app will call them.

## When this applies

- Web services with companion mobile applications (iOS, Android)
- APIs that are documented as "mobile-only" or not in public API documentation
- Flutter-based mobile applications (using Dart compiled to native code)
- Applications that use client-side request signing (HMAC, RSA signatures) with keys embedded in app
- Mobile apps with API endpoints that have different authorization logic than web APIs
- Services where mobile app versions have privileged API access

## Triage signals

- Target has Android APK available on Google Play or APK download sites
- Application uses Flutter framework (check "About" page or app metadata)
- API responses vary between mobile and web clients
- Network traffic from mobile app shows different endpoints than web application
- Mobile app requires specific headers, signatures, or tokens not visible in web app
- Documentation mentions "mobile API" or "mobile-only features"

## Investigation path

### Extract API endpoints from Android APK

1. **Download APK file** → Obtain from Google Play Store, APKPure, or similar sources *(via APK download sites or gplaycli tool)* → Save .apk file locally
2. **Decompile with jadx** → Run jadx or jadx-gui on APK *(via `jadx -d output/ app.apk`)* → Extracts Java source from DEX bytecode [5094f172737faa17-webapp]
3. **Search for API patterns** → Grep decompiled source for URLs, hostnames, endpoints *(via `grep -r "https://" output/`)* → Look for base URLs, endpoint paths, API versioning
4. **Check for Flutter native libraries** → Look for libapp.so or libflutter.so in APK lib/ directory *(via APK file structure examination)* → Flutter apps compile Dart to native code requiring different analysis [5094f172737faa17-webapp]
5. **Extract strings from Flutter native libraries** → Use Blutter tool on libapp.so *(via `blutter libapp.so output/`)* → Generates strings_libapp.txt with all embedded strings including URLs, keys, and config [5094f172737faa17-webapp]

### Extract authentication and signing mechanisms

1. **Identify request signing** → Analyze decompiled code for HMAC, RSA, or signature generation *(via code review of auth modules)* → Look for functions that generate Authorization headers or sign request bodies [5094f172737faa17-webapp]
2. **Extract embedded secrets** → Search for hardcoded keys, certificates, tokens *(via grep for "secret", "key", "token", base64 strings)* → Check strings_libapp.txt for Flutter apps [5094f172737faa17-webapp]
3. **Locate signing key** → Static analysis of native libraries or decompiled Java *(via IDA Pro, Ghidra, or manual code review)* → RSA private keys and HMAC secrets may be embedded as byte arrays or base64 strings [5094f172737faa17-webapp]
4. **Test key extraction** → If keys found, attempt to generate valid signatures *(via implementing signing logic in script)* → Use key to sign test requests and verify API accepts them

### Craft direct API requests

1. **Document API surface** → Build list of endpoints, required headers, parameters *(via combining jadx output, strings, and network captures)* → Create API request templates
2. **Test without mobile app** → Send requests using curl, Python requests, or Burp Repeater *(via HTTP client with extracted auth mechanisms)* → Confirm API accepts requests crafted without the actual mobile app [5094f172737faa17-webapp]
3. **Test authorization differences** → Compare response between mobile-authenticated request and web-authenticated request *(via same endpoint, different auth tokens)* → Mobile APIs often have weaker authorization checks [5094f172737faa17-webapp]
4. **Enumerate API-specific functionality** → Test mobile-only endpoints for IDOR, BFLA, or mass enumeration *(via parameter manipulation and fuzzing)* → Mobile APIs may lack pagination, filtering, or access control present in web APIs

## Common vulnerable patterns

- **Embedded signing secrets**: RSA private keys, HMAC secrets, or API tokens hardcoded in app binary enabling request forgery [5094f172737faa17-webapp]
- **Mobile-only APIs without authorization**: Endpoints accessible via mobile client that lack proper user-to-resource authorization checks [5094f172737faa17-webapp]
- **Weak mobile authentication**: Mobile API tokens that don't expire, can be reused, or lack proper scoping
- **Client-side security assumptions**: Rate limiting, input validation, or business logic only enforced in mobile app, not API backend

## Proof of impact

- **Credential extraction**: Show RSA private keys, HMAC secrets, or API tokens extracted from app enabling request forgery
- **Unauthorized API access**: Demonstrate calling mobile-only APIs without the legitimate app
- **Mass enumeration**: Show ability to enumerate users, resources, or data at scale via mobile API
- **IDOR/BFLA**: Prove access to other users' data via mobile API endpoints with weak authorization
- **Rate limit bypass**: Document bypassing web app rate limits by calling mobile APIs directly

## Detection ideas

**For defenders:**

```heuristic
Monitor for API requests to mobile-only endpoints originating from non-mobile User-Agent strings or IP addresses not associated with mobile carriers. Flag API requests using valid authentication but with anomalous patterns (high volume, sequential parameter enumeration, accessing resources across multiple user accounts).
```

```heuristic
Detect reverse engineering activity: monitor for automated requests downloading multiple APK files from app stores or CDNs; execution of tools like jadx, Blutter, apktool, dex2jar on servers; creation of directories matching patterns like *_extract/, apk_extract/, with associated files like strings_*.txt.
```

```heuristic
Alert on requests to mobile APIs where request signatures are valid but request metadata (User-Agent, device fingerprint, app version) doesn't match expected mobile client patterns.
```

**For testing:**

1. Download target APK and run jadx to decompile
2. If Flutter app, extract libapp.so and run Blutter to get strings_libapp.txt
3. Grep for API URLs, hostnames, and authentication headers
4. Search for "secret", "key", "sign", "hmac", "rsa" to find signing mechanisms
5. Implement signing logic in script and test crafting requests
6. Enumerate mobile-only endpoints and test for authorization issues

## Pitfalls

- Some apps use certificate pinning, requiring additional bypassing (Frida, root/jailbreak)
- Native code obfuscation may hide secrets; focus on strings extracted by Blutter for Flutter apps
- API tokens may be short-lived or device-bound; test immediately after extraction
- Some mobile APIs have additional device fingerprinting that's hard to replicate
- Programs may consider API access via extracted credentials as intended functionality; prove unauthorized data access
- Testing at scale may trigger fraud detection; document minimal proof-of-concept

## Related techniques

- iOS binary analysis with class-dump, Frida, Hopper
- Certificate pinning bypass
- Dynamic instrumentation with Frida
- SSRF via mobile API webhook parameters
- GraphQL introspection via mobile client

## Real-world cases

- **Japanese Organization Attacks (JPCERT/CC Report)**: Attackers reverse-engineered Android APK files using jadx and Blutter to extract API endpoints and secrets. They identified Flutter apps, used Blutter on libapp.so to extract strings_libapp.txt containing URLs and authentication mechanisms, then crafted Python scripts to test APIs for SSRF vulnerabilities. Attack servers contained apk_extract/ directories and strings_libapp.txt files. Multiple Japanese organizations were compromised via mobile API vulnerabilities discovered through this methodology. [5094f172737faa17-webapp]

## Takeaways

- When testing web services with mobile apps, download the Android APK and use jadx to decompile; immediately grep decompiled output for API URLs, hostnames, and authentication headers to discover mobile-only endpoints [5094f172737faa17-webapp]
- For Flutter applications, extract libapp.so from the APK and run Blutter to generate strings_libapp.txt; this file contains all embedded strings including API endpoints, keys, and configuration that survive Dart compilation to native code [5094f172737faa17-webapp]
- After extracting API endpoints from mobile apps, test them directly with curl or Burp without the actual app; mobile APIs often have weaker authorization checks because developers assume only the legitimate app will call them [5094f172737faa17-webapp]
- Search extracted code and strings for "secret", "key", "sign", "hmac", "rsa", "private"; mobile apps frequently embed signing secrets that enable request forgery and authentication bypass [5094f172737faa17-webapp]
- Mobile-only APIs are high-value targets for IDOR and BFLA testing; they may lack the authorization, rate limiting, and input validation present in web APIs [5094f172737faa17-webapp]
- When you find mobile API secrets on attacker infrastructure (apk_extract/ directories, strings_libapp.txt files, Blutter/jadx binaries), this indicates systematic API discovery operations and can link separate compromises [5094f172737faa17-webapp]
- For bug bounties, document the specific secrets or authentication mechanisms extracted, demonstrate crafting valid API requests outside the app, and show unauthorized data access; just finding endpoints is usually insufficient [5094f172737faa17-webapp]

## Sources

- [5094f172737faa17-webapp](https://blogs.jpcert.or.jp/en/2026/10/web_api_attacks.html) - JPCERT/CC investigation of attacks using mobile app reverse engineering for API discovery
