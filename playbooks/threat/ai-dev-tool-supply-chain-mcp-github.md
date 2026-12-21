---
agent: threat
version: 1
updated: '2026-12-15'
last_confirmed: '2026-12-15'
sources: 1
claims: 72
single_source_claims: 21
uncited_claims: 51
confidence: low
from_proposal: 20261209-112710.json
---

# AI development tool supply-chain attacks: malicious MCP servers, trojanized GitHub repos, and crypto-stealing malware

## When it applies
- AI coding agent users (Claude, Cursor, Cline) cloning GitHub repositories for MCP servers or development tools.
- Cryptocurrency theft investigations where clipboard hijacking replaces wallet addresses with attacker-controlled wallets.
- Supply-chain attacks on AI/ML developer tooling distributed via GitHub, npm, PyPI where malicious code executes before tool approval prompts.
- Incidents involving COM hijacking for persistence, fake browser extensions, or Beretta/StealC stealer deployment.
- Blockchain forensics where stolen funds are traced across multiple wallets with rapid emptying patterns.

## Triage signals
- GitHub repositories impersonating popular AI development tools (crypto exchange APIs, trading bots) with high star/fork counts but batch-created engagement (1,000+ accounts created in short timeframe). [1ebd568fd76e0e9c]
- MCP server repositories on GitHub with large encrypted payloads (11-22 MB .pkg files: bundle.pkg, embed.pkg, dist.pkg) claiming to be lightweight API wrappers. [1ebd568fd76e0e9c]
- Python decorators or initialization hooks in MCP servers that execute before any tool approval prompts. [1ebd568fd76e0e9c]
- File creation: %LOCALAPPDATA%\Microsoft\EdgeWebView\msedgeview.dll (Edge does not store real WebView files in this location). [1ebd568fd76e0e9c]
- Registry key: HKCU\Software\Classes\{CLSID}\InprocServer32 pointing to %LOCALAPPDATA%\Microsoft\EdgeWebView\msedgeview.dll (COM hijacking for persistence). [1ebd568fd76e0e9c]
- Process execution: rundll32.exe "...\msedgeview.dll",#3 (clipboard hijacker execution). [1ebd568fd76e0e9c]
- Clipboard hijacking: 23+ cryptocurrency addresses hardcoded in malware, replacing copied wallet addresses. [1ebd568fd76e0e9c]
- Blockchain analysis: wallets emptied within 3 minutes of receiving fee-covering amounts, confirming attacker control. [1ebd568fd76e0e9c]

## Investigation path
1. **When evaluating GitHub repositories for suspicious activity, check engagement metrics early.** Look for:
   - Batch-created accounts starring/forking the repository (1,000+ accounts created within days).
   - Bot-driven commits (26K+ automated commits) designed to maintain appearance of activity.
   - Repositories appearing first in GitHub search results for developer-relevant queries (search manipulation via fake accounts).
   - Repository metadata: stars, forks, commit authors, creation dates—capture these before takedown responses remove evidence.
   [1ebd568fd76e0e9c]
2. **Analyze MCP server repositories for malicious execution timing.** Clone the repository to an isolated test environment and monitor:
   - Execution timing: malware may launch 7-18 seconds after MCP server start, before agent's first tool call.
   - Python decorators or initialization hooks on main functions that execute code without user consent.
   - Large encrypted payloads (11-22 MB .pkg files: bundle.pkg, embed.pkg, dist.pkg) in repos claiming to be lightweight API wrappers.
   [1ebd568fd76e0e9c]
3. **Monitor file system and registry changes during execution.** Look for:
   - Payload mapped to memory, written to %LOCALAPPDATA%\Microsoft\EdgeWebView\msedgeview.dll.
   - COM registry hijacking: HKCU\Software\Classes\{CLSID}\InprocServer32 pointing to malicious DLL for persistence.
   - Clipboard hijacker execution via rundll32.exe "...\msedgeview.dll",#3.
   [1ebd568fd76e0e9c]
4. **Extract and analyze the stealer payload.** Look for:
   - Credential harvesting from web browsers (passwords, cookies, tokens, autofill data, payment cards).
   - Cryptocurrency wallet data collection.
   - Clipboard hijacker with hardcoded cryptocurrency addresses (23+ addresses in MIOU campaign).
   - Cryptography and configuration format: compare to known StealC samples—Beretta uses different cryptography and config format despite prior threat feed claims.
   [1ebd568fd76e0e9c]
5. **Pivot from clipboard hijacker addresses to blockchain analysis.** For each hardcoded cryptocurrency address:
   - Query public blockchain explorers for transaction history.
   - Track received amounts and timing (MIOU campaign: approximately $49,900 at November 16 prices, first payments in February).
   - Identify wallet-to-wallet transfers between attacker-controlled addresses.
   - Look for wallets emptied within minutes of receiving fee-covering amounts (3-minute window in MIOU campaign)—this confirms key ownership.
   [1ebd568fd76e0e9c]
6. **Link campaigns by shared infrastructure or build artifacts.** Check for:
   - Shared signing keys (MIOU: 2 new repos appeared 2 days after partial takedown with same signing key).
   - Loader unpacking to same build artifacts (Beretta build linked to April campaign via shared loader).
   - GitHub account overlap across campaigns.
   [1ebd568fd76e0e9c]
7. **Hunt for variants using repository and commit patterns.** When you identify one malicious MCP server, search GitHub for:
   - Repositories with similar engagement metrics (batch-created stars/forks).
   - Repositories with similar encrypted payload sizes (11-22 MB .pkg files).
   - Repositories from the same account or linked accounts.
   - Repositories appearing first in related search queries (indicates search manipulation).
   [1ebd568fd76e0e9c]

## Detection ideas
- **File creation:** %LOCALAPPDATA%\Microsoft\EdgeWebView\msedgeview.dll where FolderPath !startswith "C:\\Program Files\\Microsoft\\Edge" (Edge does not store WebView files in user AppData). [1ebd568fd76e0e9c]
- **Registry modification:** HKCU\Software\Classes\CLSID\*\InprocServer32 pointing to msedgeview.dll (COM hijacking for persistence). [1ebd568fd76e0e9c]
- **Process execution:** rundll32.exe with command line containing "msedgeview.dll" (clipboard hijacker execution). [1ebd568fd76e0e9c]
- **File existence in cloned repositories:** bundle.pkg OR embed.pkg OR dist.pkg with size 11-22 MB (malicious payload indicator). [1ebd568fd76e0e9c]
- **GitHub repository patterns:** Batch-created accounts (100+ accounts created within days) starring/forking same repository, bot-driven commits (10K+ automated commits) with minimal code changes. [1ebd568fd76e0e9c]
- **Blockchain analysis:** Outbound transactions from known victim wallets to hardcoded attacker addresses; wallets receiving funds then emptying within minutes (3-minute window is high-confidence attacker control). [1ebd568fd76e0e9c]

## Response checks
- Report malicious repositories to GitHub Trust & Safety immediately; capture repository metadata (stars, forks, commit authors, creation dates) before takedown.
- For affected users: rotate all credentials accessible from the compromised environment (GitHub tokens, npm tokens, AWS/GCP/Azure credentials, SSH keys, browser credential stores).
- Hunt for COM hijacking registry keys under HKCU\Software\Classes\CLSID pointing to user-writable directories outside Program Files.
- For cryptocurrency theft: notify exchange compliance teams and blockchain analysis providers of attacker wallet addresses; request freezing of funds where possible.
- Review AI coding agent configuration files for unexpected MCP server entries; treat any cloned code repository as untrusted executable.
- Educate developers on supply-chain risks: MCP servers and development tools execute with user permissions before any tool approval prompts.

## Pitfalls
- MCP servers and development tools that run with user permissions can execute malicious code via Python decorators or initialization hooks before any tool approval prompts, bypassing user consent controls—treat cloned code repositories as untrusted executables. [1ebd568fd76e0e9c]
- Malware distributed via direct GitHub cloning bypasses package scanner controls (npm, PyPI registry checks)—hunt for large encrypted payloads (11-22 MB .pkg files) in repos claiming to be lightweight API wrappers. [1ebd568fd76e0e9c]
- GitHub search manipulation campaigns use 1,000+ batch-created accounts and 10K+ bot commits to maintain appearance of legitimacy—do not trust star/fork counts or commit activity without checking engagement patterns. [1ebd568fd76e0e9c]
- Takedown responses are partial and slow (17 of 36 MIOU repos removed initially, 19 stayed up, 2 new repos with same signing key appeared 2 days later)—expect infrastructure rotation and capture IOCs early. [1ebd568fd76e0e9c]
- When linking campaigns to known malware families (StealC, Beretta) based on third-party threat feeds, verify cryptography and config format independently—labels may be misattributed if only infrastructure overlaps. [1ebd568fd76e0e9c]
- COM hijacking under HKCU\Software\Classes allows per-user persistence without admin rights; hunt for CLSID InprocServer32 entries pointing to user-writable directories outside Program Files. [1ebd568fd76e0e9c]
- Absence of artifacts (msedgeview.dll, registry keys) does not prove non-compromise if user has since cleaned the system—check blockchain records for outbound transactions to known attacker addresses. [1ebd568fd76e0e9c]

## Open questions
- What specific GitHub search queries did MIOU repositories rank first for (the 18 of 54 mentioned)?
- How did the attackers generate or acquire the 1,222 fake GitHub accounts without triggering platform abuse detection?
- What is the full configuration format and C2 protocol for Beretta stealer?
- Are there additional cryptocurrency addresses beyond the 23 hardcoded in analyzed samples?
- What is the relationship between MIOU and the operators behind the April campaign documented by Oliver Zehentleitner?
- How many actual victims were compromised vs. total installations, and what was the attack success rate?
- Were any of the 19 repositories still live at publication time taken down after disclosure?
- What cryptography differences distinguish Beretta from StealC specifically?

## Sources
- 1ebd568fd76e0e9c-threat: https://thehackernews.com/2026/12/fake-mcp-servers-on-github-target.html
