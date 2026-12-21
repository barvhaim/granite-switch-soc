---
agent: cloud
version: 1
updated: '2026-12-15'
last_confirmed: '2026-12-15'
sources: 7
claims: 33
single_source_claims: 26
uncited_claims: 2
confidence: medium
from_proposal: 20261206-033659.json
---

# Cloud/SaaS platform authorization and isolation bypass patterns

## When it applies
- Assessing or investigating a cloud/PaaS/SaaS platform where access appears legitimate but should have been denied: a gateway-protected API, a supposedly internal service, a resource-creation API, a code sandbox, a user-content domain.
- Mostly drawn from Google VRP write-ups (researcher findings, fixed). Use these as bug classes to test and hunt, not as live threats. Each pattern comes from a single source unless noted.

## Pattern 1: Gateway-injected auth headers that clients can duplicate
- ESPv1 (nginx-based Cloud Endpoints proxy) adds `X-Endpoint-API-UserInfo` (base64 JSON claims) after validating the token, but stripped only the first incoming copy. A second, forged copy reached the backend. PHP/Symfony uses the last copy, so the attacker got full auth bypass with forged id/issuer/email/audiences. [ef0166cbb336fe90-cloud]
- Whether it's exploitable depends on the backend's header parsing: Go `Header.Get()` takes the first value, PHP/Symfony the last, Python/Ruby may concatenate. Test which copy wins in the victim stack. [ef0166cbb336fe90-cloud]
- Hunt: incoming requests that already carry the gateway's header (legitimate clients never send it); more than one copy is high signal. Compare the gateway's view of identity with the identity in backend app logs. [ef0166cbb336fe90-cloud]
- Generalise: for any reverse proxy that does header-based auth (nginx, Envoy filters, API gateways), check that every occurrence is stripped. Single-pass removal is the bug. ESPv2 is not affected; inventory remaining ESPv1. [ef0166cbb336fe90-cloud]

## Pattern 2: "Internal" services that accept any account from the identity provider
- chrome-internal.googlesource.com accepted personal @gmail.com sign-in instead of only @google.com. That exposed internal repos and, via the naming convention `<project>-review.googlesource.com`, the Gerrit instance (project groups, mailing lists, employee names, photos and emails). [daf41933bcca4c88-cloud]
- Path: subdomain enumeration (assetfinder) → host with "internal" in its name → PERMISSION_DENIED page with an optional sign-in → personal account works → sibling hostnames from naming conventions → script to clone every repo and branch across the namespace → grep for passwords, API keys, corp domains, RFC1918 ranges, `storage.googleapis.com` URLs and terraform → staging/prod creds and GKE infra config. [daf41933bcca4c88-cloud]
- Follow-on: GCS object URLs from those repos downloaded without authentication. Check bucket IAM/legacy ACLs and GCS Data Access logs for `storage.objects.get` by `allUsers`/`allAuthenticatedUsers` or external principals. [daf41933bcca4c88-cloud]
- Hunt: sign-ins to internal-labelled hosts by consumer-domain accounts; bulk clone from one account/IP (>10 repos in <1 hour vs a typical 1-3 per session). [daf41933bcca4c88-cloud]
- When you find one misconfigured internal service, enumerate its siblings with a script; the exposures cluster. [daf41933bcca4c88-cloud]

## Pattern 3: Check in one call, act in another (client-validated parameters)
- Firebase Dynamic Links console flow: `/v1/checkValidDomainForProject` (validate) then `/v1/createDomainForProject` (create). Changing `domainUriPrefix` from `page.link` to `app.goo.gl` in the create call was accepted, giving custom subdomains on a Google-reserved namespace (phishing value). Fixed 2018. [44b04a92e8b01dbc-cloud]
- Method: run the UI flow with DevTools/proxy, record the exact endpoint and parameter names, then replay the action call with privileged namespace/tier values the UI never offers. [44b04a92e8b01dbc-cloud]
- Hunt: resource-creation calls whose namespace/prefix parameter is outside the project's allowlist; creation succeeding where the validation call returned an error or was never made. [44b04a92e8b01dbc-cloud]

## Pattern 4: Transform-then-execute sandboxes (parser differential)
- App Engine Java (2013) rewrote uploaded bytecode with ASM to insert security wrappers. ASM accepted literal NUL bytes (invalid MUTF-8) but re-serialised them as 2-byte MUTF-8, so a 32,768-byte string grew to 65,536 bytes and overflowed the 2-byte length field to 0. The JVM then parsed the rest of the string as class structure: ASM saw a harmless class, the JVM ran an unwrapped ClassLoader with `defineClass` and an AllPermission ProtectionDomain. Result: sandbox escape and RCE on Google servers. [fa23aa184436fde3-cloud]
- When auditing PaaS/FaaS sandboxes, identify the transformer library, look for unchecked length fields and encoding normalisation in its serializer, and craft malformed-but-parseable input. Check alternate paths to privileged primitives (reflection, method handles), not only direct calls. [fa23aa184436fde3-cloud]
- Defense to recommend/check: run the transformer on its own output and reject if the result differs (Google's fix, plus an upstream ASM patch). [fa23aa184436fde3-cloud]

## Pattern 5: Isolation by secret subdomain
- Colab output frames on random `*.googleusercontent.com` subdomains had no CSP `frame-ancestors`. The subdomain leaked via plaintext DNS on a local network, so an attacker could iframe `outputframe.html` and send a `sandboxed_iframe_evaluation` postMessage to reach `parent.opener` (Colab session objects/documents). [7a4cf327335ebdc3-cloud]
- Check: is isolation dependent on subdomain secrecy? Audit every side channel that leaks the subdomain (DNS, CDN logs, Referer, telemetry, history sync). Check for `frame-ancestors` on user-content domains and for postMessage handlers that evaluate code or expose opener references. DoH/DoT largely mitigated this for Chrome users. [7a4cf327335ebdc3-cloud]

## Pattern 6: Dependency confusion on developer workstations
- A public PyPI package named after a Google-internal package (name found in employees' and ex-employees' public requirements.txt / pip freeze output) ran setup.py callbacks from 50+ employee workstations/cloudtops. First download came about 2 weeks after upload, then roughly 1/day. CI was apparently not affected, workstations were. Installs resumed after the fix. [11d005aa96298ca0-cloud]
- Root cause: `pip --extra-index-url` checks public and private indexes and prefers the higher version; use `--index-url` to a private mirror. [11d005aa96298ca0-cloud]
- Hunt: process command lines with `--extra-index-url`; network connections from python running `setup.py` or with a pip parent to public non-corporate hosts; internal package names resolved from public PyPI; new public packages that match internal naming. Tell workstations from CI apart by hostname pattern and install cadence. [11d005aa96298ca0-cloud]
- The gap between package registration and first install is the detection window. [11d005aa96298ca0-cloud]

## Pattern 7: Server-side sensitivity classification gaps
- Google Assistant did not tag location-history queries ("What restaurants have I visited?") as personal, so locked phones and Home devices with Personal Results off answered them. The first fix missed Nest Audio. "Allow Bluetooth requests with device locked" was on by default and not controlled by the main personalization page. [b76580790369f76f-cloud]
- Lesson for any multi-surface cloud service: the auth decision may hinge on a server-side data label, not a client setting. Compare against known-sensitive queries, and re-test every surface after a fix ships. [b76580790369f76f-cloud]

## Investigation path (generic)
1. Map where the trust decision is made (gateway, IdP domain restriction, validation endpoint, transformer, subdomain, data label) and where it is acted on. [ef0166cbb336fe90-cloud, 44b04a92e8b01dbc-cloud, fa23aa184436fde3-cloud]
2. Test the gap: duplicate headers, out-of-domain account, replay the action call with altered params, malformed input to the transformer, embed from another origin. [ef0166cbb336fe90-cloud, daf41933bcca4c88-cloud, 44b04a92e8b01dbc-cloud, fa23aa184436fde3-cloud, 7a4cf327335ebdc3-cloud]
3. For incident response, pull logs on both sides of the boundary (proxy vs backend, IdP vs app, validate vs create) and look for mismatches. [ef0166cbb336fe90-cloud, 44b04a92e8b01dbc-cloud]
4. Once one instance is found, enumerate siblings at scale. [daf41933bcca4c88-cloud]
5. After a fix, re-test all surfaces and variants. [b76580790369f76f-cloud, 11d005aa96298ca0-cloud]

## Pitfalls
- Hosting on Google/Cloudflare/AWS doesn't make content or access benign; several of these gave attacker-controlled assets on trusted namespaces. [44b04a92e8b01dbc-cloud]
- "Private" GCS buckets may still serve objects by direct URL if ACLs are wrong; GCS Data Access logs are needed to see the reads. [daf41933bcca4c88-cloud]
- Vendor fixes can be partial or later reversed (dependency confusion was re-classified as intended behaviour). Keep your own control in place. [11d005aa96298ca0-cloud, b76580790369f76f-cloud]

## Sources
- ef0166cbb336fe90-cloud: https://seclists.org/fulldisclosure/2021/Sep/51
- daf41933bcca4c88-cloud: https://medium.com/@lukeberner/cloning-internal-google-repos-for-fun-and-info-bf2c83d0ae00
- 44b04a92e8b01dbc-cloud: https://websecblog.com/vulns/bypassing-firebase-authorization-to-create-custom-goo-gl-subdomains/
- fa23aa184436fde3-cloud: https://blog.polybdenum.com/2021/05/05/how-i-hacked-google-app-engine-anatomy-of-a-java-bytecode-exploit.html
- 7a4cf327335ebdc3-cloud: https://ndevtk.github.io/writeups/2023/06/23/outputframes/
- 11d005aa96298ca0-cloud: https://giraffesecurity.dev/posts/google-remote-code-execution/
- b76580790369f76f-cloud: https://feed.bugs.xdavidhu.me/bugs/0012
