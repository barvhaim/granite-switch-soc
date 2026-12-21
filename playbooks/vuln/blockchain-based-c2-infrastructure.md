---
agent: vuln
version: 1
updated: '2026-12-15'
last_confirmed: '2026-12-15'
sources: 1
claims: 38
single_source_claims: 12
uncited_claims: 26
confidence: low
from_proposal: 20261204-082118.json
---

# Blockchain-Based C2 Infrastructure Discovery and Analysis

## When it applies
- Investigating malware with network resilience and no obvious C2 domains/IPs
- Analyzing Go/Rust binaries with blockchain API calls (Solana, Ethereum, Bitcoin)
- Reverse engineering RATs where C2 configuration updates without payload redeployment
- Hunting for covert channels in cryptocurrency transaction metadata

## Root cause pattern
Malware embeds blockchain queries (JSON-RPC calls) to discover C2 infrastructure by reading transaction memos, smart contract storage, or other on-chain data. The actor posts encrypted C2 URLs or configuration to the blockchain, and malware queries the chain to retrieve them. This provides C2 resilience without DNS/IP rotation or domain registration trails. [13f5a89a45441074-vuln]

Common pattern: malware queries blockchain for recent transactions from actor-controlled wallet → filters transaction memos/data by specific format (length, encoding, prefix) → decrypts embedded C2 URL → connects to C2. [13f5a89a45441074-vuln]

## Investigation path
1. **Identify blockchain API calls in binary**: Grep for `getSignatures`, `getTransaction`, `eth_call`, `bitcoin-cli`, or HTTP requests to blockchain RPC endpoints (solana.com, infura.io, alchemy.com). Common in Go/Rust malware. [13f5a89a45441074-vuln]
2. **Extract wallet addresses and query parameters**: Reverse-engineer the binary to find which blockchain addresses are queried, what transaction fields are read (memo, data, logs), and what filters are applied (character length, encoding format). [13f5a89a45441074-vuln]
3. **Reproduce blockchain queries**: Use blockchain explorers or RPC APIs to query the same addresses/transactions the malware queries. For Solana: `getSignatures` for recent transactions, then `getTransaction` with `jsonParsed` encoding to read memos. [13f5a89a45441074-vuln]
4. **Identify filtering logic**: The malware must distinguish actor-controlled data from normal blockchain activity. Look for:
   - Fixed-length data fields (e.g., exactly 43 characters for Base58-encoded AES-256 encrypted URLs) [13f5a89a45441074-vuln]
   - Specific encoding schemes (Base64, Base58, hex)
   - Magic bytes or prefixes in decoded data
   - Encryption algorithm and key derivation (AES-256, XOR, hardcoded keys)
5. **Extract and decrypt embedded C2 data**: If you find candidate transaction data matching the filter, attempt decryption using keys/algorithms from the binary. For Overlord RAT: Base58 decode 43-char memo → AES-256 decrypt → WebSocket URL. [13f5a89a45441074-vuln]
6. **Enumerate historical C2 infrastructure**: Query blockchain history for all past transactions from the actor's wallet to build a timeline of C2 infrastructure changes. This reveals operational patterns and may expose active C2 not yet seen in network telemetry. [13f5a89a45441074-vuln]
7. **Monitor for new blockchain posts**: Set up alerts for new transactions from actor-controlled wallets. This provides early warning when actors rotate C2 infrastructure. [13f5a89a45441074-vuln]

## Variant hypotheses
- **Other blockchain platforms**: Ethereum smart contract storage, Bitcoin OP_RETURN data, Monero payment IDs, NFT metadata, IPFS content addressed via blockchain [13f5a89a45441074-vuln]
- **Different data-embedding mechanisms**:
  - Solana: Memo Program, account data, instruction parameters
  - Ethereum: smart contract events, storage slots, transaction input data
  - Bitcoin: OP_RETURN, Ordinals inscriptions
- **Multiple blockchains for redundancy**: Malware may query several chains and use the first successful result
- **Blockchain + traditional C2 fallback**: Some families query blockchain first, then fall back to hardcoded domains if blockchain query fails

## Real-world examples
### Overlord RAT (UAT-12643)
Solana-based C2: queries `getSignatures` for actor wallet → `getTransaction` with `jsonParsed` → filters for exactly 43-character memo data → Base58 decode → AES-256 decrypt → WebSocket URL. Actor can update C2 by posting new transaction with encrypted URL in memo field. [13f5a89a45441074-vuln]

### Prior Lazarus and UNK_DeadDrop campaigns
Same Solana memo-based approach used in March 2026 (Lazarus) and June 2026 (UNK_DeadDrop). UAT-12643 implements identical 43-character Base58-encoded AES-256 encrypted memo pattern. [13f5a89a45441074-vuln]

## Detection ideas
- **Network detection**: Alert on blockchain RPC API calls from non-browser processes, especially `getSignatures`, `getTransaction`, `eth_call` from executables in temp directories or with suspicious names (RuntimeBroker.exe, svchost.exe in wrong paths)
- **Behavioral detection**: Flag processes querying blockchain APIs that then immediately open network connections to IPs/domains not previously seen
- **Binary characteristics**: Go/Rust binaries with embedded blockchain RPC endpoints but no obvious cryptocurrency wallet UI/functionality
- **Transaction monitoring**: Monitor known-malicious wallets for new transactions; alert security teams when new C2 configuration is posted

## Pitfalls
- **Blockchain queries look legitimate**: Requests to public RPC endpoints (solana.com, infura.io) are not inherently suspicious. Must correlate with other behavioral indicators (process name, parent process, subsequent network activity).
- **Encryption keys may be obfuscated**: Don't assume hardcoded keys are plaintext. Check for XOR, base64, or derived from hardware IDs, file hashes, or other system properties.
- **Historical data persists**: Unlike DNS takedowns, blockchain data is immutable. Actor-posted C2 configuration remains readable indefinitely, allowing retrospective analysis but preventing removal.
- **False positives from crypto apps**: Legitimate cryptocurrency wallets, exchanges, and blockchain explorers query the same APIs. Context (process reputation, digital signature, installation path) is critical.

## Takeaways
- To find blockchain C2 variants, search for JSON-RPC `getSignatures`/`getTransaction` calls in Go/Rust binaries; check for fixed-length data field filtering (e.g., 43-char Base58) in transaction memo parsing - the fixed-length filter is what distinguishes C2 discovery from general blockchain queries [13f5a89a45441074-vuln]
- Blockchain-based C2 enables infrastructure resilience without DNS/IP rotation because actors update on-chain data, not payload configuration; to investigate, extract wallet addresses from binary, query blockchain history, decrypt embedded data using keys from binary [13f5a89a45441074-vuln]
- When code-auditing for blockchain C2, the discriminator is the filter applied to transaction data: exact character length, specific encoding, magic bytes, or encryption format - these patterns separate actor-controlled data from normal blockchain activity [13f5a89a45441074-vuln]
- Monitor actor-controlled blockchain wallets for new transactions to get early warning of C2 rotation; unlike DNS monitoring, blockchain queries are retrospective (all history is public and immutable) and predictive (new posts signal infrastructure changes before they're used) [13f5a89a45441074-vuln]

## Open questions
- How do actors fund blockchain wallets without exposing payment trails (cryptocurrency exchanges with KYC, mixing services)?
- What is the latency between actor posting new C2 configuration to blockchain and malware discovering it?
- Do any families implement blockchain C2 fallback (try blockchain first, then hardcoded domains)?
- Are there blockchain C2 implementations that use smart contracts for more complex logic (allowlists, rate limiting, staged rollout)?

## Sources
- 13f5a89a45441074-vuln: https://blog.talosintelligence.com/uat-12643-suspected-north-korea-aligned-actor-blends-blockchain-resilience-with-targeted-infostealing/ (UAT-12643 Overlord RAT Solana C2, 43-char Base58 AES-256 encrypted WebSocket URLs in transaction memos)