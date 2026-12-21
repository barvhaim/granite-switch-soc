---
agent: vuln
version: 1
updated: '2026-11-04'
last_confirmed: '2026-11-04'
sources: 3
claims: 14
single_source_claims: 9
uncited_claims: 4
confidence: medium
from_proposal: 20261103-160524.json
---

# Mobile apps: hardcoded backend credentials → backend data exposure

## When it applies
- You are assessing a mobile app's backend exposure, or a report says a researcher got into a backend using a secret pulled from a shipped app (CWE-798).

## Investigation path
1. Get the APK and verify its integrity, e.g. against the store index hash. Decode it with Apktool 3.0.2 or later into a fresh directory using `-o`. Use jadx for readable Java/Kotlin. [5cdac8fe37f0974f-vuln] [9382d407381c1dc1-vuln]
2. Search beyond the source code: strings.xml, BuildConfig, assets/*.json, *.properties, and native libraries. Search for:
   - JDBC/DB URIs with inline credentials (jdbc:, mongodb://, postgres://, mysql://, redis://).
   - Keys named like password/pwd/db_pass/connectionString/api_key.
   - base64 blobs. [9382d407381c1dc1-vuln]
   AI assistants can speed this up. In the Applebee's case one helped a researcher who was not a specialist find the credential. [9382d407381c1dc1-vuln]
3. Scope the impact by what the credential's role can do: which tables, and read or write. A hardcoded database credential is a backend exposure, not just a client-side bug. [9382d407381c1dc1-vuln]
4. Verify against the running target with a controlled test record: create a dummy account, then check you can retrieve it. This is how TechCrunch confirmed the exposure. [9382d407381c1dc1-vuln]
5. Check whether the secret is reused across other apps or systems from the same brand. Request access logs covering the full exposure window. [9382d407381c1dc1-vuln]
6. For dynamic testing, repackage the app with `--debuggable` or `--net-sec-conf` (use `-f`), zipalign with `-P 16` before signing, then sign with apksigner. A re-signed app cannot be installed as an update over the original. [5cdac8fe37f0974f-vuln]

## Detection ideas
- Scan builds in CI (YARA/regex) for embedded DB connection strings and credential keys before release. [9382d407381c1dc1-vuln]
- More broadly, service-account secrets in repos, configs, backups and logs are a common way into an attack chain. Map each hit to a live account and rotate it. [c0f7bb248783de51-vuln]

## Pitfalls
- Organisations without a VDP or security.txt delay disclosure, and the press may end up as the reporting channel. Record the timeline. [9382d407381c1dc1-vuln]
- "No evidence of unauthorized access" from the vendor may not cover the whole exposure window. [9382d407381c1dc1-vuln]

## Sources
- 9382d407381c1dc1-vuln: https://www.malwarebytes.com/blog/news/2026/11/applebees-customer-data-exposed-by-password-left-in-app
- 5cdac8fe37f0974f-vuln: https://www.darknet.org.uk/2026/11/apktool-decompile-edit-rebuild-android-apk/
- c0f7bb248783de51-vuln: https://www.infosecurity-magazine.com/news/armadin-severe-exposures-missed/
