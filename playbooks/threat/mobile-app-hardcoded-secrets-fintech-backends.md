---
agent: threat
version: 1
updated: '2026-12-15'
last_confirmed: '2026-12-15'
sources: 1
claims: 16
single_source_claims: 11
uncited_claims: 5
confidence: low
from_proposal: 20261206-083624.json
---

# Hardcoded backend secrets in fintech/accounting mobile apps (Flutter .env pattern)

## When it applies
- You are handed an APK from a financial, accounting or banking-adjacent vendor and asked whether it is "malicious". [2337a8c524d24641]
- Investigating abuse of OTP, bank-statement, OCR or LLM endpoints with no account compromise behind it, where leaked app keys may be the source. [2337a8c524d24641]

## Decision rule first (5 minutes)
- **Before treating an APK as malware, establish whether it is the vendor's legitimate app:** package name, signing certificate, store listing, and backend domains owned by the vendor. In the TallyIra case (com.tally.heytally v1.0.14) the APK was the real Tally Solutions app. The finding was exposed production secrets, not malware. If it is legitimate, switch to the secrets-exposure path below. [2337a8c524d24641]

## Investigation path
1. `apktool d <apk>`, then unzip. Read `assets/flutter_assets/.env` first. flutter_dotenv-style packages ship config as cleartext assets instead of compiling it in with --dart-define. [2337a8c524d24641]
2. Run grep -r for `API_KEY|SECRET|PASSWORD|TOKEN` across assets. Read `res/values/strings.xml` for Firebase/Google keys and the project ID. A project ID with "dev" in a production build points to CI/CD drift. [2337a8c524d24641]
3. Map the full backend surface from base URLs in the same .env. TallyIra exposed four subsystems keyed the same way: conversational LLM, document OCR (plus an HMAC signing secret), bank-statement processing, and consent/quota. [2337a8c524d24641]
4. **Only within authorised scope**, test liveness with a harmless status or health call using the extracted static `x-api-key`. [2337a8c524d24641]
5. Assess fraud-relevant flaws:
   - Quota endpoints that accept any serial or user ID without checking ownership (IDOR).
   - OTP-generation endpoints that send an SMS for any registered ID pair. These enable SMS pumping and social-engineering pretexts.
   - Structured error codes (e.g. an "Invalid Serial" code) that reveal which identifiers are valid.
   [2337a8c524d24641]
6. Put a number on exposure: per-request LLM/OCR cost × reachable endpoints × install base (cloud specialist note). [2337a8c524d24641]

## Detection ideas
- Static triage: an APK (ZIP) containing `assets/flutter_assets/.env` with key- or secret-like assignments. A reconstructed YARA rule is in the card. [2337a8c524d24641]
- Backend logs: after disclosure, spikes of InvokeModel or execute-api calls from unfamiliar cloud ASNs; one source probing serial/ID parameters sequentially and getting mixed error codes (enumeration). [2337a8c524d24641]

## Pitfalls
- Static keys shipped to every client cannot be "rotated away" while old app versions remain installed. Confirm server-side revocation and per-user auth, not just a new build. [2337a8c524d24641]
- Keep the extracted key values in the expiring IOC store; never in notes or playbooks.

## Sources
- 2337a8c524d24641-threat: https://infosecwriteups.com/tally-iras-hardcoded-production-secrets-a64721f81c81?source=rss----7b722bfd1b8d---4
