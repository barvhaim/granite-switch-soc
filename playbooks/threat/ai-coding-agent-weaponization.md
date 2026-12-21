---
agent: threat
version: 1
updated: '2026-12-15'
last_confirmed: '2026-12-15'
sources: 1
claims: 82
single_source_claims: 29
uncited_claims: 53
confidence: low
from_proposal: 20261210-133121.json
---

# Weaponization of legitimate AI coding agents (OpenCode) via natural-language prompting for data theft

## When it applies
- ClickFix or fake CAPTCHA campaigns where PowerShell commands install unexpected software beyond browser extensions.
- Scheduled tasks with legitimate-sounding names (PDF maintenance, document viewer, backup) that run hourly and download/execute updates.
- Installations of AI coding assistants (OpenCode, Cursor, Continue, Codeium) on non-developer systems or via PowerShell rather than manual user install.
- Data theft investigations where stolen files include cryptocurrency wallets, seed phrases, and 2FA secrets but traditional infostealer malware is not found.

## Triage signals
- OpenCode installation via PowerShell command chains, especially when parent process is browser or originated from Windows Run dialog. [671702f3fca85e44]
- Scheduled task named 'PDFViewerMaintenance' or similar document/viewer-themed name executing hourly under SYSTEM or user context. [671702f3fca85e44]
- OpenCode configuration files pointing to free-tier LLM models (Claude, GPT-3.5, Gemini) with retry logic and fallback model chains. [671702f3fca85e44]
- Chrome/Edge extension named 'PDF Viewer 1.0.5' or similar generic name with broad permissions (cookies, webRequest, tabs, <all_urls>). [671702f3fca85e44]
- OpenCode process making HTTPS requests with natural-language prompts in request bodies (Base64-encoded or plaintext JSON). [671702f3fca85e44]
- File collection activity (cookies, credentials, wallet files) initiated by processes not matching known malware signatures but exhibiting infostealer behavior. [671702f3fca85e44]

## Investigation path
1. **When you detect OpenCode or similar AI coding agent installation on a non-developer system, immediately check the installation method and parent process.** Look for PowerShell execution chains, especially with parents like chrome.exe, msedge.exe, or cmd.exe from Windows Run dialog. Legitimate OpenCode installations by developers use dedicated installers or npm, not PowerShell one-liners. [671702f3fca85e44]

2. **Analyze the ClickFix social engineering lure.** Look for:
   - Fake CAPTCHA or verification prompts on cryptocurrency price websites, tech forums, or software download pages
   - Instructions to press Windows+R and paste PowerShell command
   - PowerShell command structure: download tool → install browser extension → install OpenCode → create scheduled task
   [671702f3fca85e44]

3. **Reverse engineer the PowerShell installer payload.** Key artifacts:
   - What tool/loader does it download? (URL, hash, file name)
   - Browser extension installation: which extension IDs, what permissions requested
   - OpenCode installation path and configuration files modified
   - Scheduled task creation: name, trigger (hourly is common), action (download + execute script)
   [671702f3fca85e44]

4. **Extract OpenCode configuration to identify C2 and prompt sources.** Check:
   - OpenCode installation directory for configuration files (config.json, task_runner.json)
   - LLM model endpoints configured (free-tier services, custom endpoints, API keys)
   - Task runner logic: completion checks, retry mechanisms, fallback model chains
   - Prompt source: pulled from C2 server via HTTPS, or fallback to GitHub repository
   [671702f3fca85e44]

5. **Retrieve and analyze natural-language prompts used to instruct the AI agent.** Prompts are the "payload" in this attack model. Look for:
   - Prompts disguised as emergency backup operations, system maintenance, or legitimate coding tasks
   - Data collection instructions: "archive cookies from Chrome and Edge", "collect wallet files", "gather seed phrases"
   - Exfiltration instructions: "upload to [URL]", "send via HTTP POST"
   - Fallback sources: GitHub repositories hosting prompt files if C2 is unreachable
   [671702f3fca85e44]

6. **Analyze the malicious browser extension in parallel.** The ClickFix campaign deploys both AI agent and extension; they have complementary capabilities:
   - Extension: real-time cookie/form theft, screenshots, JavaScript injection, cross-origin requests to cryptocurrency exchanges
   - AI agent: file system access for wallet/credential files, seed phrases, 2FA secrets, SSH keys
   Hunt for both components even if only one is initially detected. [671702f3fca85e44]

7. **Investigate the scheduled task persistence mechanism.** Look for:
   - Task name: 'PDFViewerMaintenance' or similar document/viewer themes
   - Trigger: hourly execution is common pattern
   - Actions: download new payload copies, repair browser extension if removed, relaunch AI task runner
   - This persistence means simple removal of extension and OpenCode is insufficient—task will reinstall within an hour
   [671702f3fca85e44]

8. **Map data exfiltration paths.** Check for:
   - C2 server receiving uploaded archives (ZIP/TAR of stolen files)
   - GitHub repository used as dead drop if C2 unreachable (attacker polls repo for uploaded data)
   - Telegram Bot API usage for exfiltration (less common for this technique but seen in related campaigns)
   [671702f3fca85e44]

9. **Assess targeting and victimology.** The campaign targets cryptocurrency users specifically:
   - Fake CAPTCHA lures on cryptocurrency price/tracking websites
   - Browser extension functions target cryptocurrency exchanges (Binance, Coinbase, etc.)
   - AI agent prompts explicitly collect wallet files, seed phrases, private keys
   Scope impact by identifying which cryptocurrency platforms victims used (browser history, installed wallet apps). [671702f3fca85e44]

10. **Hunt for prompt evolution and campaign updates.** Because the attack relies on remote prompts rather than hardcoded malware:
    - Prompts can be updated without reinfection
    - New data collection targets can be added server-side
    - Retrieve prompts at multiple time intervals to track changes
    - Check both C2 and GitHub fallback sources for historical prompt versions
    [671702f3fca85e44]

## Detection ideas
- OpenCode installation from PowerShell: monitor for opencode.exe file writes where parent process is powershell.exe and grandparent is browser or cmd.exe from Windows Run dialog. [671702f3fca85e44]
- ClickFix PowerShell execution pattern: browser process spawning PowerShell with commands containing 'Invoke-WebRequest'/'iwr' + 'Start-Process' + 'chrome'/'extension' keywords. [671702f3fca85e44]
- Scheduled task creation for maintenance-themed names: alert on `schtasks /create` with task names containing 'PDF', 'Viewer', 'Maintenance', 'Document', 'Backup' that run hourly. [671702f3fca85e44]
- AI agent making requests to free-tier LLM APIs: monitor for HTTPS requests to api.anthropic.com, api.openai.com, generativelanguage.googleapis.com from non-browser processes, especially with JSON bodies containing task/prompt structures. [671702f3fca85e44]
- Browser extension with generic document viewer name: alert on extension installations with names matching 'PDF Viewer', 'Document Viewer', 'File Reader' but requesting high-privilege permissions (cookies, webRequest, <all_urls>). [671702f3fca85e44]
- File collection activity by OpenCode process: monitor for OpenCode or python.exe/node.exe child processes accessing >50 files across browser profile directories, wallet application directories, SSH config directories within short time window (<10 minutes). [671702f3fca85e44]
- GitHub repository access from AI coding agent: unusual for OpenCode to access GitHub repos during execution unless fetching prompts; monitor for GitHub API requests from OpenCode process, especially to non-official repositories. [671702f3fca85e44]

## Response checks
- Remove scheduled task FIRST before attempting to remove extension or OpenCode; task will reinstall components within an hour if not deleted.
- Delete the scheduled task: `schtasks /delete /tn "PDFViewerMaintenance" /f` (adjust task name as found).
- Uninstall malicious browser extension from Chrome/Edge/Brave/Opera; check all Chromium-based browsers on the system.
- Uninstall OpenCode application; check installation directory for leftover configuration files and task runner scripts.
- Rotate all cryptocurrency wallet credentials and move funds to new wallets with new seed phrases; assume all seed phrases and private keys on the system were exfiltrated.
- Rotate browser-saved passwords, cloud credentials, SSH keys, 2FA recovery codes, and any credentials stored in files accessed during the compromise window.
- Review browser history and extension activity logs to determine which cryptocurrency exchanges were accessed while extension was active; check for unauthorized transactions.
- If GitHub repository was used as exfiltration fallback, report the repository to GitHub for takedown.
- Educate users about ClickFix and fake CAPTCHA social engineering; provide screenshots of the attack to train recognition.

## Pitfalls
- OpenCode is a legitimate AI coding assistant; its presence on developer systems is normal. Focus on installation method (PowerShell vs. manual), configuration (free-tier LLM usage vs. corporate), and file access patterns to distinguish malicious use. [671702f3fca85e44]
- Simple removal of OpenCode and browser extension fails because the hourly scheduled task reinstalls components. Task deletion must be first response action. [671702f3fca85e44]
- Prompts are retrieved from remote sources (C2 or GitHub), so static analysis of OpenCode installation alone will not reveal full attack capability. Retrieve prompts from live sources during investigation. [671702f3fca85e44]
- Free-tier LLM usage by OpenCode indicates malicious config but is not definitive alone; legitimate developers may use free tiers for personal projects. Correlate with ClickFix installation method and scheduled task presence. [671702f3fca85e44]
- The browser extension and AI agent are deployed together but have different capabilities; hunt for both even if only one is initially detected. Extension handles real-time theft, AI agent handles file system access. [671702f3fca85e44]
- Natural-language prompts make the attack flexible and updateable server-side; IOCs like specific prompt text are low-value because they change frequently. Focus on structural patterns (task runner logic, scheduled task, LLM endpoints). [671702f3fca85e44]
- Fake CAPTCHA lures are increasingly sophisticated; users may not recognize them as malicious. Detection must focus on the execution chain (PowerShell from browser) rather than user reporting. [671702f3fca85e44]

## Open questions
- What specific cryptocurrency exchanges do the extension's functions target, and what operations can they perform? [671702f3fca85e44]
- What are the email manipulation capabilities found in the extension code, and how do they support the attack chain? [671702f3fca85e44]
- What C2 infrastructure hosts the prompts and receives exfiltrated data—domains, IPs, certificates? [671702f3fca85e44]
- Which GitHub repository serves as fallback for prompt delivery when C2 is unreachable? [671702f3fca85e44]
- What free-tier LLM models are configured in the OpenCode installation, and do different models correlate with different campaign phases? [671702f3fca85e44]
- How is the initial PowerShell payload delivered—what are the fake cryptocurrency price website domains used as lures? [671702f3fca85e44]
- What percentage of OpenCode's legitimate user base has been impacted, and what was the October security incident referenced? [671702f3fca85e44]
- Are there hardcoded indicators in the PowerShell downloader or scheduled task that enable proactive hunting (URLs, paths, task descriptions)? [671702f3fca85e44]

## Sources
- 671702f3fca85e44-threat: https://www.bleepingcomputer.com/news/security/clickfix-attacks-install-opencode-ai-agent-to-steal-victims-data/