---
agent: browser
version: 1
updated: '2026-12-15'
last_confirmed: '2026-12-15'
sources: 2
claims: 21
single_source_claims: 9
uncited_claims: 0
confidence: medium
from_proposal: 20261206-035452.json
---

# Crypto address-swapping extensions, detection cliffs & blockchain C2 (Needlestealer)

> First-hand analyst playbook (my-case). Covers a MitB family that refactored to evade signatures. The general lessons apply to any extension family whose passive signatures suddenly go silent.

## When this applies
- A known inject/extension family's passive signatures stop firing (a 'detection cliff'), and you need to tell evasion from infrastructure change. [b3401579bfe4a1f8-browser, 72bd1f0a38cddf21-browser]
- A fake Chrome 'Google Notes'/'Google Docs Office' extension swaps cryptocurrency addresses in clipboard/DOM/fetch/WebSocket/XHR and resolves its C2 via a blockchain smart contract. [b3401579bfe4a1f8-browser, 72bd1f0a38cddf21-browser]

## Triage signals
- Passive hits on an ATS inject endpoint (`/api/v2/inject/preset/exchanges/config`) drop to zero overnight. The cliff (Oct 9-10 2026) was the operator disabling server-side ATS, NOT an evasion technique — v1 needed the server to push the inject. [b3401579bfe4a1f8-browser]
- A new variant ran in parallel BEFORE the cliff: a JS global sentinel `window.__CRYPTO_INTERCEPTOR__` and patch marker `patch.window.String.prototype.runned` were visible in telemetry even though page-visible C2 calls disappeared. [72bd1f0a38cddf21-browser, b3401579bfe4a1f8-browser]
- XHR hook structure becomes an empty marker (`__b:true`) = shift from direct XHR to service-worker + WebSocket hooks. [72bd1f0a38cddf21-browser]

## Investigation path (ordered)
1. **On a cliff, first ask: did the operator change architecture, not just evade?** Query telemetry for alternative client-side artefacts — new JS window keys and patch markers — across collectors you don't normally use (the sentinel lived in the `patch` collector, not the `js` collector). Here 80-81 sessions on `__CRYPTO_INTERCEPTOR__` across JP/US/EU confirmed active infections invisible to the old ATS signature. [b3401579bfe4a1f8-browser, 72bd1f0a38cddf21-browser]
2. **Use the sentinel as a passive key, matched on presence not value** (`js.key:"__CRYPTO_INTERCEPTOR__" AND NOT js.value:*`) — it's a double-execution guard, so it's boolean. [b3401579bfe4a1f8-browser]
3. **Map victim IPs to new geography.** The refactor expanded from crypto exchanges to Mexican (Citibanamex, Banco del Bajío), French (Credit Agricole), JP (PayPay/Japan Net Bank), CA (BMO) and US (PNC) banks — correlate IP geo clusters with new bank targets to date the regional pivot. [72bd1f0a38cddf21-browser, b3401579bfe4a1f8-browser]
4. **Resolve blockchain-based C2.** The cfg uses a BSC(Testnet) smart contract (method 0x3bc5de30 via eth_call to a Binance RPC) that ABI-decodes to the live C2 domain. Query the contract method directly via RPC to confirm the current domain; this defeats domain-string signatures, so pivot detection to the contract address, method sig, and RPC endpoint strings in `domain-resolver.js`. [b3401579bfe4a1f8-browser, 72bd1f0a38cddf21-browser]
5. **Carve the installer binary — don't trust the manifest.** The dropper (Go, installs via Chrome Preferences tampering) carries BOTH an MV3 service-worker.js and a legacy MV2 background.js. The MV2 module held four capabilities absent from the service worker: HistoryManager (steals 100 history items → /upload), RedirectChecker (polls /extension/<hwid>/redirect every 10s for push commands), DownloadHandler (silently swaps downloads), InjectScriptHandler (runs arbitrary JS in MAIN world via chrome.scripting). [b3401579bfe4a1f8-browser]
6. **Extract fallback wallets from the patterns file.** 21 crypto types with operator-controlled fallback addresses (BTC P2PKH/P2SH/P2WPKH/P2TR, EVM, Solana, TRON, TON, etc.) persist even when C2 is down and enable victim/fund correlation across variants; one Solana address also surfaced as a Trusteer session fragment — a cross-telemetry pivot. [b3401579bfe4a1f8-browser]
7. **Read the document_start blacklist as a target map in reverse.** A 106-entry blacklist (config/settings.js) gates injection; it also includes ~106 blockchain explorers the malware blocks so victims can't verify swapped addresses. [b3401579bfe4a1f8-browser, 72bd1f0a38cddf21-browser]
8. **Cluster infra.** Pivot C2 domain on co-registration (7 sibling domains registered seconds apart on Apr 29) and ASN (Omegatech NL, Ava Host MD); operator runs direct-IP C2 on port 3000 with no HTTPS — prioritise netflow for :3000. Track API-key formats (alk_* vs UUID) across VT installer samples as variant/campaign fingerprints; the live C2 is CF-fronted and returns 403/404 to non-allowlisted callers. Historical C2 chain: wpstationcloud.com → kileant.com → embersandbites.com → solid-manage.com. [72bd1f0a38cddf21-browser, b3401579bfe4a1f8-browser]

## Detection ideas
- Passive: boolean sentinel key `__CRYPTO_INTERCEPTOR__`; `patch.window.String.prototype.runned`; performance-collector entries for the resolved C2 domain. [b3401579bfe4a1f8-browser, 72bd1f0a38cddf21-browser]
- YARA (extension/JS): the sentinel + execution guard + clipboard/fetch/WebSocket hooks together; the BSC contract address + method sig + RPC host + eth_call; the fallback wallet constants; extension name 'Google Notes'/'Google Docs Office' with interceptor.js. [b3401579bfe4a1f8-browser, 72bd1f0a38cddf21-browser]
- Sigma: dropper writing to Chrome\\User Data\\Default\\Preferences, and extension files interceptor.js/cfg.json in Extensions dirs with 'Google Notes'. [b3401579bfe4a1f8-browser, 72bd1f0a38cddf21-browser]
- Network: C2 paths /api/v2/*, /extension/<hwid>/redirect, /scripts/get, /upload; direct-IP :3000 POSTs carrying alk_ keys. [b3401579bfe4a1f8-browser, 72bd1f0a38cddf21-browser]

## Pitfalls
- A silent signature is not proof of takedown or evasion — check whether server-side ATS was simply switched off while a client-side variant runs. [b3401579bfe4a1f8-browser]
- Domain-string signatures are worthless against blockchain-resolved C2; go to the contract. [b3401579bfe4a1f8-browser]
- Reading only the MV3 manifest hides MV2 capabilities shipped in the installer — always carve the binary when both architectures are present. [b3401579bfe4a1f8-browser]
- A co-occurring unknown domain in every session (e.g. images-home.com firing a beacon on PayPay Bank sessions) may be a separate tracker/co-infection — pivot on it independently rather than assuming it's the same family. [b3401579bfe4a1f8-browser]

## Sources
- 72bd1f0a38cddf21-browser: case:Web-Injects/Needlestealer/new_variant/NEW_VARIANT_ANALYSIS.md (my-case)
- b3401579bfe4a1f8-browser: case:Web-Injects/Needlestealer/new_intel.md (my-case)
