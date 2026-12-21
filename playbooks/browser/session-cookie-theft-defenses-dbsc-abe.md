---
agent: browser
version: 1
updated: '2026-12-15'
last_confirmed: '2026-12-15'
sources: 1
claims: 5
single_source_claims: 5
uncited_claims: 0
confidence: low
from_proposal: 20261206-035452.json
---

# Session cookie/token theft defenses: App-Bound Encryption, DBSC, DPoP

> Reference for reasoning about which defense layer blocked (or failed to block) an infostealer session-theft attempt.

## When this applies
- Triaging infostealer logs/samples that claim browser session cookies, or assessing whether stolen cookies retain reuse value on a given platform. [05d712189c612534-browser]

## The two-layer model
- **App-Bound Encryption (ABE)** = extraction prevention (Chrome; makes on-disk cookie extraction harder). **Device Bound Session Credentials (DBSC)** = reuse prevention: binds the session to a device-specific private key in the TPM; the key signs the cookie and is never retrievable by user, platform, or malware. They are complementary layers of the same theft chain. DBSC requires Chrome on macOS/Windows + TPM. Vercel is layering DBSC on top of ABE and adding DPoP (proof-of-possession) for CLI token binding. [05d712189c612534-browser]

## Triage logic
- If cookies appear in the log but FAIL on reuse → DBSC blocked reuse. If they never appear in the log → ABE blocked extraction. This two-stage test tells you which layer succeeded. [05d712189c612534-browser]
- Cross-reference theft timestamp against the platform's (gradual) DBSC rollout timeline and the victim's browser/OS/TPM capability to judge reuse value. Gradual rollout (OAuth edge cases) creates a mixed victim population — campaigns may shift targeting to non-TPM users / older Chrome. [05d712189c612534-browser]

## Open questions / abuse angles to watch
- OAuth edge cases driving gradual rollout; session restore after TPM reset / device migration (fallback paths attackers could abuse); whether any key escrow/recovery exists; telemetry to detect reuse attempts on unauthorized devices. [05d712189c612534-browser]

## Sources
- 05d712189c612534-browser: https://www.bleepingcomputer.com/news/security/vercel-rolls-out-new-protection-against-stolen-session-cookie-attacks/
