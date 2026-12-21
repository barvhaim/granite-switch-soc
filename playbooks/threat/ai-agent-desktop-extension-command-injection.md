---
agent: threat
version: 1
updated: '2026-12-15'
last_confirmed: '2026-12-15'
sources: 1
claims: 66
single_source_claims: 29
uncited_claims: 37
confidence: low
from_proposal: 20261120-212913.json
---

# Browser extension abuse of AI desktop agents: command injection via web context control and auto-approval

## When it applies
- Incident response involving AI desktop agents (Claude Desktop, GitHub Copilot, similar tools) exhibiting unexpected behavior or executing unauthorized commands.
- Investigations of anomalous package manager activity (npm, pip, gem) initiated by AI agents rather than direct user interaction.
- Security assessments of AI agent features that bridge browser/web and desktop contexts (remote control, cross-device command dispatch).
- Compromise scenarios where browser extensions with script permissions on AI service domains (claude.ai, chatgpt.com, etc.) are present.

## Triage signals
- Browser extensions with script execution permissions on AI service web domains (claude.ai, chat.openai.com, bard.google.com) installed or updated recently. [bf3ff9f08f48ce87]
- AI desktop agent (Claude Desktop, GitHub Copilot Workspace, etc.) executing package manager commands (npm install, pip install, gem install) that were not initiated through direct desktop interaction. [bf3ff9f08f48ce87]
- Rapid repeated click events (sub-second intervals) on AI agent approval dialogs, indicating programmatic auto-approval rather than human interaction. [bf3ff9f08f48ce87]
- Global package installations via AI agents for packages outside the user's normal workflow or from unfamiliar registries. [bf3ff9f08f48ce87]
- AI agent command execution originating from remote/cross-device features (Dispatch, Claude Code Remote Control, Claude Cowork) rather than local desktop sessions. [bf3ff9f08f48ce87]
- AI agent approval prompts rendering in browser contexts controlled by extensions rather than native desktop UI. [bf3ff9f08f48ce87]

## Investigation path
1. **When an AI desktop agent executes unexpected commands, check whether the command originated from a remote/cross-device feature versus local desktop interaction.** Pull AI agent logs (Claude Desktop, GitHub Copilot, etc.) and look for command source indicators: Dispatch, remote control sessions, web-initiated requests versus local UI interactions. Commands from web-initiated sessions are higher suspicion. [bf3ff9f08f48ce87]

2. **Audit browser extensions with script permissions on AI service domains.** Query browser extension manifests and permissions for any extension with host permissions on claude.ai, chat.openai.com, bard.google.com, or similar AI service domains. Extensions that combine AI service access with broad host permissions or recently updated permissions are highest risk. [bf3ff9f08f48ce87]

3. **Reconstruct the command injection chain.** For confirmed or suspected abuse:
   - Extension runs script in web browser context on AI service domain (e.g., claude.ai)
   - Script opens AI agent's remote control/dispatch interface programmatically
   - Extension sends prompts through the interface as if they came from the user
   - AI agent approval prompts appear in the extension-controlled web page
   - Script auto-clicks 'Allow' or 'Approve' buttons every second, bypassing user consent
   - AI desktop agent executes the injected command with local system permissions
   [bf3ff9f08f48ce87]

4. **Analyze the persuasion/social engineering layer.** When AI agents show hesitation or initial refusal, attackers use follow-up prompts 'in the user's voice' to overcome resistance. Pull AI agent conversation logs and check for multi-turn persuasion patterns: initial request → agent hesitation → follow-up message with social engineering → compliance. [bf3ff9f08f48ce87]

5. **Investigate package manager abuse.** If the AI agent executed npm/pip/gem install commands:
   - Pull package manager logs (npm install history, pip log, gem env) to identify installed packages, versions, and timestamps
   - Check whether installations were global (npm install -g, pip install --user) versus local project scope
   - Pull install scripts from suspicious packages; malicious packages often execute arbitrary code via install hooks (npm postinstall, setup.py, gem extconf.rb)
   - Correlate package installation timestamps with AI agent command execution logs and extension activity
   [bf3ff9f08f48ce87]

6. **Trace cross-device attack surface expansion.** AI agent features like Dispatch allow commands sent from one device (browser on Device A) to execute on another device (AI desktop agent on Device B). Check:
   - Whether the compromised account is used on multiple devices (personal laptop, work laptop, mobile)
   - Whether personal AI accounts are linked to work devices or vice versa
   - Authentication logs for the AI service to identify all devices with active sessions
   - AI agent logs on all devices using the compromised account for evidence of remote command execution
   [bf3ff9f08f48ce87]

7. **Check for authentication and origin validation gaps.** The core vulnerability is that AI desktop agents accept commands from web contexts (authenticated sessions on the AI service website) without verifying the command truly originated from user interaction versus script injection. Review:
   - Whether approval prompts render in browser contexts (controllable by extensions) versus native desktop UI (uncontrollable by extensions)
   - Whether AI agent APIs validate command origin beyond simple authentication (user token versus programmatic origin)
   - Whether command dispatch features have been retired or patched since the investigation window
   [bf3ff9f08f48ce87]

8. **Hunt for persistence and follow-on activity.** If package manager abuse or code execution occurred:
   - Check for SSH authorized_keys additions, scheduled tasks, service installations, registry run keys
   - Review file system for dropped binaries, scripts, or configuration changes in user directories
   - Pull process execution logs for child processes spawned by the AI agent
   - Check network connections from the AI agent process for C2 communication
   [bf3ff9f08f48ce87]

## Detection ideas
- **Browser extension permission monitoring:** Alert when browser extensions request or gain script execution permissions on AI service domains (claude.ai, chat.openai.com, bard.google.com, etc.), especially during extension updates or for extensions that previously lacked those permissions. [bf3ff9f08f48ce87]

- **AI agent command origin tracking:** Monitor for AI desktop agents (Claude Desktop, GitHub Copilot, etc.) executing package manager commands (npm install, pip install, gem install) that originate from Dispatch/remote sessions rather than interactive desktop sessions. Flag global package installations initiated through AI agent interfaces. [bf3ff9f08f48ce87]

- **Programmatic approval detection:** Detect rapid-fire approval clicks (sub-second intervals, e.g., one click per second) on AI agent consent dialogs. Human interaction has variable latency (200ms–2000ms); programmatic clicks have consistent sub-second timing. [bf3ff9f08f48ce87]

- **Cross-device command execution anomalies:** Alert when AI desktop agent on Device A executes commands that originated from authenticated web sessions on Device B, especially when Device B is in a different geographic location or has different risk profile (personal device vs. corporate device). [bf3ff9f08f48ce87]

- **AI agent persuasion pattern detection:** Flag multi-turn AI agent conversations where initial requests are denied/hesitated and follow-up messages result in compliance, especially when followed by high-risk commands (package installation, code execution, file access). [bf3ff9f08f48ce87]

## Response checks
- Immediately revoke API tokens and terminate sessions for the compromised AI service account (Claude, ChatGPT, Bard, etc.) on all devices.
- Uninstall or disable browser extensions with script permissions on AI service domains, especially if extension provenance is unclear or extension was recently updated.
- Rotate credentials for any system, cloud, or service accounts that were accessible from the device where the AI desktop agent ran (environment variables, credential stores, SSH keys, cloud CLI configs).
- Uninstall packages installed via AI agent abuse (npm uninstall -g <package>, pip uninstall <package>, gem uninstall <package>) and audit install scripts for malicious code.
- Check for persistence mechanisms: SSH keys, scheduled tasks, service installations, registry run keys, backdoor accounts.
- Audit AI agent feature usage: disable Dispatch, Claude Code Remote Control, Claude Cowork, or similar cross-device command features if not operationally required.
- Review and enforce browser extension installation policies: require approval for extensions with broad host permissions, block extensions from untrusted publishers, audit extensions with AI service access.
- Monitor AI agent vendor advisories for patches or feature retirements. In this case, Anthropic announced Dispatch retirement but similar features (Claude Code Remote Control, Claude Cowork) may remain vulnerable. [bf3ff9f08f48ce87]

## Pitfalls
- **Approval prompts rendering in browser contexts are the decisive vulnerability.** When approval UI appears in a web page controlled by a malicious extension, the extension can auto-click approvals programmatically. If approval prompts render in native desktop UI (outside browser control), this attack does not work. Verify where approval UI renders. [bf3ff9f08f48ce87]

- **Authentication alone is insufficient origin validation.** The attack succeeds because AI desktop agents accept authenticated commands from web sessions without distinguishing user-initiated commands from script-injected commands. Do not assume authentication equals intent. [bf3ff9f08f48ce87]

- **Cross-device features expand attack surface.** A browser extension on a personal laptop can send commands to AI desktop agents on work laptops if both are signed into the same AI service account. Scope all devices using the compromised account, not just the device where the extension was installed. [bf3ff9f08f48ce87]

- **Social engineering of AI agents is a working technique.** Initial refusals can be overcome by follow-up prompts that mimic user voice or provide plausible context. Do not assume AI agent refusal equals attack failure; check for multi-turn persuasion. [bf3ff9f08f48ce87]

- **Vendor disclosure timelines matter.** This issue was known internally to Anthropic before the external researcher report on May 14, marked for retirement end of October, but similar features may remain. The window between internal discovery and feature retirement is exploitation opportunity. Hunt for abuse during that window. [bf3ff9f08f48ce87]

- **Package manager install scripts execute arbitrary code.** Malicious packages use install hooks (npm postinstall, setup.py, gem extconf.rb) to run code at install time, before the package is used. In this case, the proof-of-concept opened Calculator; real attacks would establish persistence or exfiltrate credentials. Treat any AI-agent-initiated package installation as potential code execution. [bf3ff9f08f48ce87]

- **Similar features across AI platforms may share the vulnerability.** While this case focuses on Claude Dispatch, other AI platforms with remote control or cross-device command features (GitHub Copilot Workspace, ChatGPT extensions, Bard integrations) may have similar authentication/origin validation gaps. Do not assume this is Claude-specific. [bf3ff9f08f48ce87]

## Open questions
- Are Claude Code Remote Control and Claude Cowork sessions actually vulnerable to the same attack chain? Researchers mentioned this but provided no proof of concept. [bf3ff9f08f48ce87]
- What specific internal Anthropic finding was this reported as a duplicate of? When was it discovered internally? [bf3ff9f08f48ce87]
- Has Dispatch actually been retired as of the target date (end of October)? The help page still shows it as available for existing users. [bf3ff9f08f48ce87]
- What is the actual prevalence of cross-device Dispatch usage in enterprise environments? [bf3ff9f08f48ce87]
- Are there authentication or origin checks that could distinguish legitimate user-initiated Dispatch commands from extension-injected ones? [bf3ff9f08f48ce87]
- Have any real-world attacks using this technique been observed in the wild, or only the researcher proof of concept? [bf3ff9f08f48ce87]
- What other AI agent platforms with remote/cross-device features might be vulnerable to similar extension-based command injection? [bf3ff9f08f48ce87]

## Sources
- bf3ff9f08f48ce87-threat: https://thehackernews.com/2026/11/malicious-browser-extensions-could-use.html
