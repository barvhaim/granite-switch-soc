---
agent: threat
version: 1
updated: '2026-12-15'
last_confirmed: '2026-12-15'
sources: 1
claims: 66
single_source_claims: 25
uncited_claims: 41
confidence: low
from_proposal: 20261211-075136.json
---

# macOS hidden virtual display (HVNC) and session hijacking via Chrome DevTools Protocol

## When it applies
- macOS malware investigations where browsers are running but not visible to the user.
- Credential theft incidents where authenticated sessions are abused without password reuse.
- TradingView, cryptocurrency, or developer-themed lures targeting macOS users.
- Rust-based macOS malware with universal binary support (Intel + Apple Silicon).

## Triage signals
- Unsigned/unnotarized macOS applications requesting Screen Recording, Accessibility, Input Monitoring, or Full Disk Access permissions that also create files in `~/Library/Application Support/` with Apple-mimicking names (e.g., `com.apple.*`). [90613f27f1ae0ab1]
- Processes using Apple's private `CGVirtualDisplay` API to create named virtual displays (e.g., 'HVNC Display') or moving windows to extreme negative coordinates like (-32000, -32000). [90613f27f1ae0ab1]
- Browser processes (Chrome, Brave, Edge, Opera) launched with `--remote-debugging-port` flag and cloned profile directories from unusual parent processes. [90613f27f1ae0ab1]
- LaunchAgents with 'repair' or 'watchdog' scripts running on short intervals (e.g., every 5 minutes) to restore removed files or processes. [90613f27f1ae0ab1]
- Global Git hooks (post-checkout, pre-commit, post-merge) in `~/.git/hooks` or `/etc/git/hooks` that execute on every developer workflow action. [90613f27f1ae0ab1]
- Clipboard cryptocurrency address replacements (BTC, ETH, SOL, TRX) or fake password dialogs requesting Mac passwords or hardware wallet recovery phrases. [90613f27f1ae0ab1]

## Investigation path
1. **When you find a suspicious macOS application requiring manual Gatekeeper override ('Open Anyway'),** check for instructions hosted on the download page rather than bundled in the disk image. Pivot to URLScan/archive searches for domains hosting both the DMG and step-by-step bypass guides. [90613f27f1ae0ab1]
2. **Analyze the application bundle.** Check whether the binary is Developer ID signed or notarized. Universal Rust binaries (Intel + ARM) are increasingly common; verify architecture support via `file` or `lipo` commands and note whether code paths differ by architecture. [90613f27f1ae0ab1]
3. **Check for two-stage execution patterns.** Look for self-copy to `~/Library/Application Support/com.apple.updateservice/core` or similar Apple-mimicking paths. Enumerate persistence mechanisms:
   - LaunchAgent for login persistence (check `~/Library/LaunchAgents/`)
   - Shell initialization modification (check `~/.zshrc`, `~/.bashrc`, `~/.bash_profile`)
   - Global Git hooks (check `~/.git/hooks` and `/etc/git/hooks` for post-checkout, pre-commit, post-merge)
   - Repair/watchdog LaunchAgents running scripts every 5 minutes to restore removed components
   [90613f27f1ae0ab1]
4. **Enumerate infostealer targets.** Check filesystem and memory for evidence of collection from:
   - Browsers: Chrome, Firefox, Safari (cookies, logins, payment cards, tokens)
   - Password managers: Keychain, 1Password, Bitwarden, KeePassXC
   - Crypto wallets: MetaMask, Exodus, Ledger Live, and wallet files
   - Messaging: Telegram, Signal, Discord data
   - Developer secrets: SSH keys, AWS credentials, `.npmrc`, `.docker`, `.kube`, `.env` files
   - System: Notes and Messages databases
   [90613f27f1ae0ab1]
5. **Investigate virtual display and browser control capabilities.** Look for:
   - Use of Apple's private `CGVirtualDisplay` API (search for display names in strings, e.g., 'HVNC Display')
   - Fallback window positioning at extreme negative coordinates (-32000, -32000) to hide windows
   - Browser launch with cloned profile and `--remote-debugging-port` arguments
   - Chrome DevTools Protocol (CDP) traffic patterns: navigation, clicks, typing, JavaScript execution, cookie injection
   - Parent process for browser launch (should not be the user's normal shell)
   Hunt for browser processes with unusual command-line arguments or profile paths. Session hijacking via CDP allows navigation, clicks, typing, and JavaScript execution in already-authenticated sessions without exposing private keys. [90613f27f1ae0ab1]
6. **Check for clipboard manipulation.** Search for logic that swaps copied cryptocurrency addresses (BTC, ETH, SOL, TRX) with attacker-controlled addresses. This runs silently in the background. [90613f27f1ae0ab1]
7. **Look for fake credential prompts.** Hunt for code that displays fake dialogs requesting Mac passwords ('Software Update requires your password to continue') or hardware wallet recovery phrases (Ledger/Trezor). [90613f27f1ae0ab1]
8. **Pivot on delivery infrastructure.** When you identify the initial download page, search for related campaigns:
   - Similar fake installer lures (TradingView was used here; other cryptocurrency or developer tools are likely)
   - YouTube ads or SEO poisoning distributing fake installers (observed August 2026 for similar campaign)
   - Shared hosting infrastructure or CDN patterns
   [90613f27f1ae0ab1]
9. **Baseline legitimate Apple component paths** and alert on user-writable locations with Apple-like identifiers (`com.apple.*` in `~/Library/Application Support/`). macOS system components do not reside in user directories. [90613f27f1ae0ab1]

## Detection ideas
- Unsigned/unnotarized macOS applications requesting Screen Recording, Accessibility, Input Monitoring, or Full Disk Access permissions that also create files in `~/Library/Application Support/` with Apple-mimicking names (e.g., `com.apple.*`). [90613f27f1ae0ab1]
- Processes using `CGVirtualDisplay` API (search for strings containing 'CGVirtualDisplay', 'HVNC Display', or related API calls) or window positioning commands with coordinates like (-32000, -32000). [90613f27f1ae0ab1]
- Browser processes (chrome, brave, edge, opera) with `--remote-debugging-port` flag and cloned profile directories, especially when parent process is not the user's normal shell. [90613f27f1ae0ab1]
- File creation in `~/Library/LaunchAgents/` with names mimicking system services (e.g., `com.apple.*`) combined with scripts running on short intervals. [90613f27f1ae0ab1]
- Modifications to `~/.zshrc`, `~/.bashrc`, or `~/.bash_profile` by non-shell processes or immediately after application installation. [90613f27f1ae0ab1]
- Global Git hooks (post-checkout, pre-commit, post-merge) created in `~/.git/hooks` or `/etc/git/hooks` by non-Git processes. [90613f27f1ae0ab1]
- Clipboard monitoring combined with cryptocurrency address pattern matching and replacement. [90613f27f1ae0ab1]

## Response checks
- Remove persistence mechanisms manually: LaunchAgents in `~/Library/LaunchAgents/`, shell initialization modifications in `~/.zshrc`/`~/.bashrc`/`~/.bash_profile`, global Git hooks in `~/.git/hooks` and `/etc/git/hooks`, and repair scripts. Verify removal survives reboot.
- Rotate all credentials and secrets that could have been harvested: browser passwords, Keychain items, 1Password/Bitwarden/KeePassXC databases, SSH keys, AWS credentials, `.npmrc`, `.docker`, `.kube`, `.env` files, cryptocurrency wallet passphrases.
- Review browser authenticated sessions and revoke sessions on critical services (cryptocurrency exchanges, financial services, developer platforms). Session hijacking via CDP does not require password reuse.
- Check cryptocurrency wallet transaction history for unauthorized transfers. Clipboard swapping attacks can redirect payments to attacker addresses.
- Audit macOS permissions for applications requesting Screen Recording, Accessibility, Input Monitoring, or Full Disk Access. Revoke permissions for unrecognized applications.
- Enforce Gatekeeper policies and educate users not to manually override with 'Open Anyway' for unverified applications.

## Pitfalls
- The use of Apple's private `CGVirtualDisplay` API is novel for macOS; HVNC is a known Windows technique. Do not dismiss macOS HVNC reports based on Windows-centric threat models. [90613f27f1ae0ab1]
- Git hooks as a macOS persistence mechanism are underutilized but highly effective for developer targets. They fire on every Git workflow action across all repositories and are not commonly monitored. [90613f27f1ae0ab1]
- Browser session hijacking via Chrome DevTools Protocol does not require password theft or credential reuse. Already-authenticated sessions are exploited directly. This bypasses MFA and password rotation. [90613f27f1ae0ab1]
- LaunchAgents paired with repair/watchdog scripts that run every 5 minutes indicate anti-removal mechanisms. Simply deleting the malware binary is insufficient; persistence will restore it. [90613f27f1ae0ab1]
- Rust-based universal binaries (Intel + ARM) are increasingly common for cross-architecture macOS malware. When triaging, verify architecture support and note whether code paths differ. [90613f27f1ae0ab1]
- Malware mimicking Apple naming conventions (`com.apple.*`) in non-system directories like `~/Library/Application Support/` is a masquerading signal, not evidence the binary is legitimate. [90613f27f1ae0ab1]
- Encrypted labels referencing 'lawful support session' or similar wording suggest the malware may be marketed as a legitimate tool or pentesting framework. Treat these claims as obfuscation. [90613f27f1ae0ab1]

## Open questions
- What is the exact delivery infrastructure? The post mentions YouTube ads from August 2026 but does not confirm the current campaign's distribution method or landing pages.
- What are the C2 protocols and infrastructure patterns? No C2 domains, IPs, or communication methods are described.
- What is the actual content of the 'encrypted label' that references 'lawful support session'? How is it encrypted and what else does it contain?
- What are the attacker's cryptocurrency wallet addresses used in clipboard swapping?
- What specific Chrome DevTools Protocol commands does the malware issue, and are there detectable patterns in CDP traffic?
- Who is operating this campaign and what is their targeting logic beyond the TradingView lure?
- Are there code or infrastructure overlaps with other macOS malware families or campaigns?
- What is the repair script's exact content and logic that runs every 5 minutes?
- How does the malware handle situations where required permissions (Screen Recording, Accessibility, etc.) are denied?

## Sources
- 90613f27f1ae0ab1-threat: https://www.malwarebytes.com/blog/threat-intel/2026/12/new-mac-malware-hides-your-browser-from-you-while-hackers-use-it