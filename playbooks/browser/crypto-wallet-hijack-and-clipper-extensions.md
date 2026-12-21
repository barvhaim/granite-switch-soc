---
agent: browser
version: 1
updated: '2026-12-15'
last_confirmed: '2026-12-15'
sources: 3
claims: 22
single_source_claims: 19
uncited_claims: 0
confidence: medium
from_proposal: 20261205-171355.json
---

# Crypto-wallet hijack and address-swapper extensions

## When this applies
- A malicious extension, often with a dropper, targets browser wallet extensions (MetaMask, Phantom, OKX, etc.) or crypto-exchange withdrawals. [13a2f704a4fa15e0]
- An extension with clipboard permissions rewrites crypto addresses on the page or in the clipboard. [6998e9789c3f3f6d]

## Triage signals
- A trojanized "AdBlock" requesting `debugger`, `offscreen`, `nativeMessaging` and `externally_connectable` for all extensions, plus a command named for password hooking. [13a2f704a4fa15e0]
- `Runtime.addBinding` / `Runtime.bindingCalled` in background.js. The binding name is the family's fingerprint. [13a2f704a4fa15e0]
- An offscreen script that sends a poll message about every 500 ms. Content scripts cannot run in wallet popups, so the malware polls for unlock screens instead. [13a2f704a4fa15e0]
- A "notes"-style lure ("Google Notes") with a working popup, `clipboardRead/Write`, and an injection at `document_start` in all frames. [6998e9789c3f3f6d]

## Investigation path: dropper + wallet hook + ATS (Needlestealer "embersandbites")
1. **Read the config files before the code.** The dropper config lists the targeted wallet extension IDs and flags such as `harvest_two_factor`, `intercept_original_password`, `self_destruct` and `smart_pin_replaced_extensions`, plus the target browsers. A backup-domain list sits next to it. [13a2f704a4fa15e0]
2. **Reconstruct the dropper chain** from the configs and any briefing HTML in the set: kill the browsers → copy vaults from `User Data\<profile>\Local Extension Settings\<walletId>` → delete the real wallets → install the fake extension → recompute the Secure Preferences HMAC-SHA256 so the tampering is not detected → relaunch the browser under a watchdog that polls about every 1.5 s. [13a2f704a4fa15e0]
3. **background.js:** find where the debugger attaches to the wallet context, the binding callback that parses `password` and `walletType`, and the POST to a `/decrypt`-style endpoint. One wallet-specific detail: OKX vault decryption fetched a CPU name from a `/processor` endpoint, so OKX-targeted samples show CPU-enumeration requests. [13a2f704a4fa15e0]
4. **Exchange ATS config:** for each exchange you get the withdrawal API path, a balance DOM selector and `address_field` / `amount_field` / `network_field` mappings, plus an `addresses` block per chain. If the addresses are empty, it is staging (or the sample was sanitised); hunt for later versions with the addresses filled in. [13a2f704a4fa15e0]
5. **Infrastructure:** hardcoded `x-api-key` values and backup domains. Query the C2's `/backup-domains/active` path to list the live domain pool. Search VT, URLhaus and paste sites for the API key to find sibling campaigns. [13a2f704a4fa15e0, 6998e9789c3f3f6d]

## Investigation path: address swapper (Needlestealer new variant)
1. **Config and patterns:** pull out the address regex set (20 formats: BTC P2PKH/P2SH/P2WPKH/P2TR, EVM, SOL, TRON, XRP, TON, Cosmos...) and the hardcoded fallback addresses. [6998e9789c3f3f6d]
2. **Blacklist array:** pull out the full list. 150+ domains (block explorers, honeypot/token-scam checkers, revoke and approval tools, wallet-security vendors) are skipped so the victim does not notice. Use the list as intelligence on who the operator wants to avoid. [6998e9789c3f3f6d]
3. **Trace the swap flow:** content script (loads config, checks the blacklist) → injects the page-world interceptor → interceptor finds an address and posts it with `window.postMessage` → content script → `chrome.runtime.sendMessage` → service worker asks C2 for a replacement address (`method=send&address=`), with a 30-minute TTL and an LRU cache → swapped address returned. [6998e9789c3f3f6d]
4. **Smart-contract C2 resolution:** find the `eth_call` to a BSC testnet RPC with a contract address and method selector. Decode the returned EVM string (offset, then length, then UTF-8). Then read the contract's history on the explorer to get the timeline of domain changes and the deployer wallet. [6998e9789c3f3f6d]
5. **Side channels:** history exfiltration (last 100 entries uploaded as a multipart file with an extensionId), backup-domain refresh every 10 s, and a bot ID taken from an `{HWID}` placeholder or from ipify. The placeholder suggests a builder. [6998e9789c3f3f6d]

## Detection ideas
- YARA: the debugger-binding trio (`Runtime.addBinding`, `Runtime.bindingCalled`, the binding name) plus decrypt/processor paths. ATS config keys `address_field` / `amount_field` / `network_field` together with exchange withdrawal paths. [13a2f704a4fa15e0]
- EDR: a browser process is killed and then files are copied from `Local Extension Settings\<walletId>`; writes to `Preferences` / `Secure Preferences` by a non-browser process; a browser relaunched with debug flags by a watchdog parent. [13a2f704a4fa15e0]
- Heuristic: an extension with clipboard permissions, a regex set covering 10+ chains, `eth_call` traffic to a public RPC from the browser, and a blacklist of explorers. [6998e9789c3f3f6d]
- Proxy: requests to `/backup-domains/active`, and browser-originated `eth_call` POSTs to testnet RPC hosts. [6998e9789c3f3f6d, 13a2f704a4fa15e0]

## Pitfalls
- "Needlestealer" is an analyst folder label covering an audio-tap extension, a wallet stealer and an address swapper. Shared conventions (x-api-key, `/backup-domains/active`, `/api/v2`) suggest one operator for the last two, but do not assume code lineage for the audio sample. [13a2f704a4fa15e0, 6998e9789c3f3f6d, c6cdb488962d3a20]
- Empty operator wallets can mean staging OR sanitisation before a leak. Record both possibilities. [13a2f704a4fa15e0]

## Sources
- 13a2f704a4fa15e0: case:Web-Injects/Needlestealer/embersandbites
- 6998e9789c3f3f6d: case:Web-Injects/Needlestealer/new_variant
- c6cdb488962d3a20: case:Web-Injects/Needlestealer/unpacked
