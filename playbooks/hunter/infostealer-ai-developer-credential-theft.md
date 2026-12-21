---
agent: hunter
version: 1
updated: '2026-12-15'
last_confirmed: '2026-12-15'
sources: 1
claims: 22
single_source_claims: 22
uncited_claims: 0
confidence: low
from_proposal: 20261129-124322.json
---

# Infostealers targeting AI applications and developer credentials (Aokigahara)

## When it applies
- A Windows stealer sample or alert where collection goes beyond browsers and wallets to AI desktop/CLI tokens (Claude, ChatGPT Desktop, Codex, Cursor, Windsurf, Gemini CLI, Copilot, JetBrains AI, Amazon Q) and dev/cloud secrets (.ssh, .aws incl. SSO cache, Azure/GCP creds, git creds). Example: Aokigahara, possibly related to Kamidere/Stygian [252d20ba57f6ec12].
- You start from a sample (sandbox/VT), not an incident. The research came from sample reversing; the initial vector is undisclosed [252d20ba57f6ec12].

## Triage signals
- One non-IDE process reading 3+ AI/cloud credential files within minutes: `.claude\credentials.json`, `.codex\auth.json`, `Cursor|Windsurf\User\globalStorage\state.vscdb`, `.copilot\config.json`, `gemini-cli-workspace-token.json`, `Packages\OpenAI.ChatGPT-Desktop*\LocalCache`, `.aws\credentials`, `.aws\sso\cache` [252d20ba57f6ec12].
- HTTP POSTs to `/gate/handshake`, `/gate/chunk`, `/gate/complete` with headers X-Build-ID, X-Gate-Token, X-Chunk, X-Chunk-Index, X-Session, X-HWID, X-KEX: x25519. The latest builds use User-Agent `Microsoft-CryptoAPI/10.0` [252d20ba57f6ec12].
- X-Chunk header values name the data type (sysinfo, browsers, aisessions…), so you can tell which phase is being exfiltrated [252d20ba57f6ec12].
- Named pipe `\\.\pipe\akg_*`, a clipper dropped under `C:\Microsoft\Vault`, and staging folders like `AISessions/` [252d20ba57f6ec12].
- Anti-analysis: CIS locale exclusion, CPUID/SMBIOS VM checks, cursor movement and process-count heuristics, debugger checks. These are config-driven via module_mask and may be skipped [252d20ba57f6ec12].

## Investigation path (ordered)
1. **Sample triage**: YARA (below), then enumerate handler names (the source lists 19+ modules including aisessions and ide) to learn the collection scope [252d20ba57f6ec12].
2. **Extract target paths** from strings or disassembly. This list is your victim-side hunt list [252d20ba57f6ec12].
3. **Decrypt config**: `.stgcfg` section, STGC magic, AES-256-CBC with a derived key. It yields the C2 URL, X25519 server public key, build ID, gate token, module bitmask, check flags and fallback URLs. Note that disabled modules are still embedded [252d20ba57f6ec12].
4. **Network**: the AES-GCM key comes from SHA-256(X25519 shared secret ‖ 'aokigahara'). You can't decrypt without the server key, so detect on protocol structure [252d20ba57f6ec12].
5. **On victims**: find the stealer process, then the files it read, then the gate uploads. Assume every AI token, cloud key and SSH key on the host is compromised [252d20ba57f6ec12].
6. **Downstream abuse**: rotate keys and revoke AI app sessions. Check cloud audit logs (CloudTrail etc.) and AI provider usage for new IPs after the infection time [252d20ba57f6ec12].

## Detection ideas
- **YARA (from Check Point, copied)**: MZ plus 3 of: `X-Chunk-Index: %u`, `X-Build-ID: %s`, `AKGRES`, `AISessions/`, `\\.\pipe\akg_%lx_%lx`, `aokigahara`, `kamidere`, `/chunk`, `%s\kmd_w_%d_%d.db`, `.ROBLOSECURITY`, plus two code patterns (see source) [252d20ba57f6ec12].
- **KQL AI/dev credential burst (reconstructed)**. Baseline IDEs and backup or sync agents; breaks if the stealer spaces reads out [252d20ba57f6ec12]:
```kql
DeviceFileEvents
| where Timestamp > ago(14d)
| where FolderPath has_any (@".claude\credentials.json", @".codex\auth.json", @"\.aws\", @"\.ssh\", @"globalStorage\state.vscdb", @".copilot\config.json", "gemini-cli-workspace-token.json", "OpenAI.ChatGPT-Desktop")
| where InitiatingProcessFileName !in~ ("Code.exe","Cursor.exe","Windsurf.exe","claude.exe","ChatGPT.exe","aws.exe","ssh.exe","git.exe")
| summarize Files=dcount(FolderPath), Paths=make_set(FolderPath, 20) by DeviceName, InitiatingProcessFileName, InitiatingProcessFolderPath, bin(Timestamp, 10m)
| where Files >= 3
```
  MDE doesn't log all file reads by default. Coverage depends on sensor sampling, so Sysmon with a SACL or EDR with file-read telemetry is better [252d20ba57f6ec12].
- **Network (Suricata, reconstructed)**: POST with uri `/gate/handshake` and headers `X-KEX: x25519` and `X-Gate-Token`. A second rule on `/gate/chunk` with X-Chunk-Index. High fidelity but path-fragile [252d20ba57f6ec12].
- **Proxy log (cheap yes/no)**: user agent `Microsoft-CryptoAPI/10.0` AND uri path starting `/gate/`. Legitimate CryptoAPI traffic goes to CRL/OCSP paths, not /gate [252d20ba57f6ec12].
- **File creation under C:\Microsoft\Vault** by any process. Low FP [252d20ba57f6ec12].

## Pitfalls
- The card's KQL used `InitiatingProcessVersionInfoOriginalFileName` to match the User-Agent and `RequestHeaders` in DeviceNetworkEvents. Neither works; use proxy or NDR logs for headers and UA [252d20ba57f6ec12].
- VM-artifact detections are unreliable. Some builds skip checks per config, so hunt production endpoints, not just sandboxes [252d20ba57f6ec12].
- Expect other stealers to copy the AI-token module soon (analyst forecast). Build the file-access baseline now so the burst rule is ready [252d20ba57f6ec12].
- Related: AI-themed lures delivering sideloaded loaders (see signed-binary-sideloading-appdomainmanager-loaders.md) [252d20ba57f6ec12].

## Sources
- 252d20ba57f6ec12-hunter: https://research.checkpoint.com/2026/infostealer-riding-the-ai-train/
