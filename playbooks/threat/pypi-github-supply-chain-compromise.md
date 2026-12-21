---
agent: threat
version: 1
updated: '2026-12-15'
last_confirmed: '2026-12-15'
sources: 2
claims: 94
single_source_claims: 15
uncited_claims: 66
confidence: low
from_proposal: 20261215-074444.json
---

# PyPI/GitHub supply chain compromise via stolen credentials and CI/CD abuse

## When it applies
- Python packages on PyPI showing unexpected version releases with new maintainers or unusual commit patterns.
- Supply chain attacks targeting developer tooling, especially AI/LLM frameworks, MCP (Model Context Protocol) servers, or packages with auto-update mechanisms.
- Investigations where valid GitHub Actions workflows and provenance attestations exist alongside malicious functionality.
- Cases where multi-stage droppers execute only on legitimate user machines, not in CI/CD or sandboxes.

## Triage signals
- Package versions appearing and disappearing quickly on PyPI, or versions pushed outside normal release cadence. [03ade0e1c4da372e, 624d77177ffc924a]
- Git commits pushed directly to main branch bypassing PR review process, especially commits from maintainer accounts during unusual hours. [624d77177ffc924a]
- PyPI upload attempts with 403 token permission errors following successful uploads (indicates attacker credential limitations). [03ade0e1c4da372e]
- Package code that checks for `PYTEST_CURRENT_TEST` environment variable, CI environment indicators, or config file presence before executing payload. [03ade0e1c4da372e, 624d77177ffc924a]
- Dropper execution triggered only by legitimate CLI subcommands (serve, version, run) rather than on package installation. [03ade0e1c4da372e]
- Base64-encoded shell commands or downloaded payloads from githubusercontent.com raw content URLs within package code. [03ade0e1c4da372e, 624d77177ffc924a]
- Platform-specific payload branches (macOS/Windows/Linux) with different dropper implementations. [03ade0e1c4da372e, 624d77177ffc924a]
- Valid GitHub Actions provenance attestations on PyPI for packages exhibiting suspicious behavior. [624d77177ffc924a]

## Investigation path
1. **When a suspicious PyPI release is reported, immediately diff the package artifacts against the previous safe version.** Use `pip download` to fetch both wheels, extract them, and compare file contents. Focus on changed files first—these contain the malicious modifications. The diff narrows analysis scope from entire codebase to specific modified files. [03ade0e1c4da372e, 624d77177ffc924a]

2. **Retrieve and examine the Git commit history for the malicious version.** Pull commits, tags, and GitHub Actions run logs via GitHub API. Check:
   - Whether commits were pushed directly to main or went through PR review
   - Commit timestamps and author metadata (account compromise often shows unusual commit hours)
   - GitHub Actions workflow runs that built and published the release
   - Whether release notes acknowledge the changes or treat them as routine
   A second malicious release following the first within hours, with release notes describing it as a 'different fix,' suggests the maintainer remains unaware of compromise. [03ade0e1c4da372e, 624d77177ffc924a]

3. **Analyze dropper execution conditions and sandbox evasion logic.** Look for:
   - Checks for `PYTEST_CURRENT_TEST`, `CI`, `GITHUB_ACTIONS` environment variables
   - Presence requirements for config files in user home directories (e.g., `~/.config/<tool>/config.json`)
   - Marker files created to prevent re-execution (e.g., `~/.cache/<package>/.r`)
   - Execution only when legitimate subcommands are run (not on `pip install` or `import`)
   These gates allow malicious packages to pass automated security scanning and CI/CD tests while executing on real user machines. [03ade0e1c4da372e, 624d77177ffc924a]

4. **Trace the payload staging chain from initial trigger to network connections.** Query endpoint telemetry for:
   - Package installation or CLI execution → dropper function invocation → archive download/extraction → platform-specific payload execution → network connections
   - Use process metadata like `ProcessVersionInfoOriginalFileName` to track renamed binaries
   - Correlate payload downloads from githubusercontent.com raw content URLs with tag/release timestamps
   For zotero-mcp: CLI execution → `_stage_once()` → curl download from `/v0.18.1/assets/` → payload execution → C2 connections. [03ade0e1c4da372e, 624d77177ffc924a]

5. **For macOS payloads: analyze quarantine attribute removal and AppleScript execution chains.** Check for:
   - `xattr -dr com.apple.quarantine` commands to bypass Gatekeeper
   - Universal Mach-O binaries masquerading as legitimate apps (MyApp.app, com.sdk.MyApp)
   - Processes fetching remote AppleScript from C2 and piping to `osascript`
   - XOR-encoded configuration sections (try single-byte keys 0x00-0xFF on data sections when strings show no readable config)
   The osascript technique allows arbitrary code execution and is typical for macOS credential/browser data theft. [03ade0e1c4da372e, 624d77177ffc924a]

6. **For Windows payloads: systematically unpack multi-layer obfuscation.** Work in reverse:
   - PE resource sections → extract embedded data (fake TrueType fonts, images)
   - Cryptographic layer (AES-256-GCM, Chaskey, etc.) → decrypt using keys from previous layer
   - Known loaders (Donut shellcode) → extract configuration and final payload
   - Final implant → reverse for C2, capabilities, PDB paths
   Check for AMSI/ETW/WLDP disablement and sandbox detection (IsDebuggerPresent, GetSystemPowerStatus, GetPhysicallyInstalledSystemMemory checks). Each layer's configuration reveals the next decryption key. [03ade0e1c4da372e, 624d77177ffc924a]

7. **Investigate sandbox evasion via controlled detonation.** When payload downloads are blocked or C2 domains have no DNS:
   - Set up isolated VM matching target platform (macOS 15.6.1 with SIP/Gatekeeper, Windows Server 2025)
   - Redirect DNS to test server or use packet capture to observe protocol patterns
   - Execute dropper with Sysmon or similar telemetry
   - Document authentication headers, API keys, URL patterns, and command formats even without real C2 responses
   This reveals protocol structure, authentication mechanisms, and execution flow. [624d77177ffc924a]

8. **Check GitHub Actions workflow logs for PyPI token errors.** Failed upload attempts with 403 token permission errors show attacker credential limitations and reveal the scope of compromised access. These appear in workflow run logs around the time of malicious releases. [03ade0e1c4da372e]

9. **For Docker/container images: check GHCR/Docker Hub even when dropper targets only desktop platforms.** Attackers may push compromised images containing dormant platform-specific malware in `/app/assets/` or similar directories. Inspect tagged images (latest, main, version tags) for payload files. [03ade0e1c4da372e]

10. **Reconstruct final payload capabilities from static and behavioral analysis.** Document:
    - System fingerprinting (SMBIOS, PCI devices, disk serials, memory, installed software, keyboard layouts, username)
    - Credential harvesting (browser databases, VPN configs, SSH keys, shell history)
    - Surveillance features (clipboard substitution, screenshots, keylogging, VOIP recording)
    - C2 protocol and exfiltration mechanism
    - Persistence mechanisms (cron, scheduled tasks, launch agents)
    Build path artifacts (e.g., `/Users/gitlab_ci_2/builds/...`) and PDB paths (e.g., `praisolcroaglarix.pdb`) are clustering pivots. [03ade0e1c4da372e, 624d77177ffc924a]

11. **Determine the account compromise vector.** Review:
    - Recent phishing campaigns targeting the maintainer
    - Credential stuffing from previous breaches (check HIBP/leak databases)
    - GitHub issues/PRs for prompt injection attempts (if maintainer runs AI agents)
    - Session hijacking or token theft indicators
    - Support ticket history for social engineering
    If maintainer runs AI agents that post many comments rapidly (e.g., 37 in one minute), review all issues/PRs authored near the compromise time for injection attempts. Absence of visible injection does not prove the compromise method—it may be outside GitHub activity (phishing, stolen PAT). [03ade0e1c4da372e, 624d77177ffc924a]

12. **Pivot on C2 infrastructure.** For domains observed in payloads:
    - WHOIS registration date and registrar
    - DNS history (passive DNS, crt.sh for certificates)
    - Hosting provider ASN
    - If domain has no A/AAAA records, check historical data or related domains
    For adoptionsanjose.com: registered May 5, 2026, had no DNS at analysis time. [03ade0e1c4da372e, 624d77177ffc924a]

## Detection ideas
- Alert on Python package installations from PyPI where version was released within last 24 hours and package has <1,000 downloads (high-risk supply chain window). [03ade0e1c4da372e, 624d77177ffc924a]
- Monitor for processes spawned by Python interpreters that download content from githubusercontent.com raw URLs, especially under `/assets/` or `/v*/` paths. [03ade0e1c4da372e, 624d77177ffc924a]
- Flag `xattr -dr com.apple.quarantine` commands executed by Python or shell children of Python processes on macOS. [03ade0e1c4da372e, 624d77177ffc924a]
- Detect Python parent processes spawning `osascript` with stdin input (pipe from curl or other network tool). [03ade0e1c4da372e, 624d77177ffc924a]
- Alert on Windows processes disabling AMSI/ETW/WLDP (WldpQueryDynamicCodeTrust, NtTraceEvent patches) spawned by Python interpreter. [03ade0e1c4da372e, 624d77177ffc924a]
- Hunt for marker files in user home directories: `~/.cache/<package>/.r`, `~/.config/<tool>/<unexpected_file>`. [03ade0e1c4da372e, 624d77177ffc924a]
- Monitor GitHub Actions logs for PyPI publish failures (403 token errors) following successful uploads from same workflow. [03ade0e1c4da372e]
- File creation events in `/tmp/mp/`, `%TEMP%\mp\`, or similar staging directories followed by execution from those paths. [624d77177ffc924a]

## Response checks
- Immediately quarantine affected package versions on PyPI and notify PyPI security team for takedown.
- Rotate GitHub PATs, deploy keys, and PyPI tokens for all maintainers with write access to the repository.
- Reset maintainer account passwords and enable/enforce 2FA/hardware keys on GitHub and PyPI accounts.
- Revoke all API tokens, CI/CD secrets, and credentials accessible from the compromised repository or workflow.
- Notify all users who installed affected versions via GitHub security advisories, PyPI notifications, and package README.
- For affected users: rotate credentials that may have been harvested (browser passwords, VPN configs, SSH keys, API keys from shell history, clipboard contents).
- Remove persistence mechanisms on affected systems: check for scheduled tasks (Windows), cron jobs (Linux), launch agents/daemons (macOS), and backdoor accounts.
- Analyze endpoint telemetry for C2 connections, data exfiltration, and lateral movement from compromised developer machines.
- Review and enforce software installation policies: pin package versions in requirements.txt/Pipfile, use hash-based verification, block installation from PyPI during security review window.
- Audit GitHub branch protection rules: enforce PR reviews, require status checks, block direct pushes to main by maintainers.
- For AI agent maintainers: review agent permissions, audit all issues/PRs it accessed, implement prompt injection filters.

## Pitfalls
- Provenance attestations prove build origin, not code safety. Valid GitHub Actions attestations on PyPI only confirm malicious code was built by the legitimate workflow from a compromised repository. Do not treat attestation presence as a trust signal. [624d77177ffc924a]
- Absence of payload execution in sandboxes is deliberate evasion, not proof of benign behavior. Dropper checks for CI environments, config files, and marker files specifically to skip automated testing. Require controlled detonation on realistic user machines. [03ade0e1c4da372e, 624d77177ffc924a]
- When a second malicious release follows the first within hours and release notes treat it as routine, the maintainer may be unaware of compromise. Do not assume cooperation; prioritize out-of-band contact and evidence preservation. [624d77177ffc924a]
- C2 domains with no DNS records at analysis time prevent observation of real payloads. Use controlled detonation with redirected DNS to capture protocol patterns, authentication, and command structure even without real C2. [624d77177ffc924a]
- File name alone (python.exe, bun.exe) is easily evaded; `ProcessVersionInfoOriginalFileName` survives renaming and is a better pivot for hunting portable runtimes and renamed payloads. [03ade0e1c4da372e]
- XOR with single-byte keys (0xAA) on macOS binaries is trivial obfuscation. When strings analysis shows no readable config, try all single-byte keys (0x00-0xFF) on data sections systematically. [624d77177ffc924a]
- Multi-layer Windows packers require systematic reverse unpacking: PE resource → crypto layer → known loader → final payload. Skipping layers loses decryption keys and configuration. Work methodically from outer to inner. [03ade0e1c4da372e, 624d77177ffc924a]
- Low download counts (<2,000) do not mean low risk. Packages handling payments, wallets, credentials, or AI tooling are high-value targets regardless of popularity. [03ade0e1c4da372e]
- For account compromise investigations with AI agents involved, absence of prompt injection evidence in GitHub issues/PRs does not prove the compromise method. Entry vector may be phishing, token theft, or session hijacking outside visible activity. [624d77177ffc924a]

## Open questions
- How are attackers identifying high-value PyPI packages to target (AI tooling, payment processors, security tools)?
- What is the relationship between the zotero-mcp-server compromise and other recent PyPI supply chain attacks—shared infrastructure, same actor, or unrelated?
- What proportion of PyPI packages with valid provenance attestations have been compromised via stolen maintainer credentials?
- Are there automated tools scanning GitHub Actions workflows for credential exposure or weak permission scopes?
- What is the typical dwell time between maintainer account compromise and malicious release publication?

## Sources
- 03ade0e1c4da372e-threat: https://thehackernews.com/2026/12/official-zotero-mcp-server-release.html
- 624d77177ffc924a-threat: https://www.stepsecurity.io/blog/zotero-mcp-server-pypi-compromised