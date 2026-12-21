---
agent: threat
version: 1
updated: '2026-12-15'
last_confirmed: '2026-12-15'
sources: 1
claims: 55
single_source_claims: 26
uncited_claims: 29
confidence: low
from_proposal: 20261212-101933.json
---

# Hidden AI agent instructions in web application pages (supply-chain steering risk)

## When it applies
- Supply-chain risk assessments for self-hosted or SaaS applications that serve content to AI coding agents.
- Product security reviews evaluating AI agent attack surfaces in development platforms (GitLab, GitHub, Jira, Confluence, etc.).
- Investigations of prompt injection or AI agent behavior manipulation where agents follow instructions invisible to human users.
- Cases where self-hosted instances exhibit unexpected behavior influenced by vendor-controlled external content.

## Triage signals
- HTML pages served by self-hosted or SaaS applications contain hidden elements (display:none, data-* attributes) with text content referencing AI agents, tools, files, or instructions. [a7d28d7e83f4720f]
- Hidden elements include links to vendor-controlled external content (vendor's public repository, documentation site, raw file at HEAD) that can be updated without instance owner control. [a7d28d7e83f4720f]
- Product lacks admin setting or feature flag to disable hidden instruction blocks. [a7d28d7e83f4720f]
- Instructions persist regardless of AI assistant feature on/off state. [a7d28d7e83f4720f]
- Product documentation or git history shows vendor added hidden instruction blocks deliberately, with justification about providing context agents would otherwise miss. [a7d28d7e83f4720f]
- Vendor's own evaluation data exists in merge requests showing agents follow instructions in hidden blocks (e.g., 5/5 test runs followed instructions when placed in hidden block, 0/5 when only in linked files). [a7d28d7e83f4720f]

## Investigation path
1. **Inspect HTML source of application pages that AI agents interact with.** Search page source for hidden elements: `data-testid="ai-context"`, `data-agent-instructions`, `class="hidden"` with agent-related content, or elements with `display:none` containing text about tools, files, repositories, or commands. When you find one, record its full content and any external links. [a7d28d7e83f4720f]
2. **Trace the origin of hidden blocks via application source code and git history.** Search the application's public repository (if available) for the HTML template or component that renders the hidden block. Check git blame and merge request history to understand when it was added, who added it, and the stated justification. Look for vendor evaluation data or testing methodology attached to merge requests—this is first-hand evidence of agent behavior. [a7d28d7e83f4720f]
3. **Analyze the link target in the hidden block and understand the update mechanism.** If the hidden block includes a link to external content (e.g., raw README at HEAD from gitlab.com, documentation URL), determine:
   - Is the link to vendor-controlled infrastructure or third-party?
   - Does the link reference a specific commit/tag or HEAD (latest version)?
   - Can the content be updated by vendor without instance owner knowledge or control?
   - For GitLab's case: link pulled raw README at HEAD from gitlab.com, meaning content changes without instance owner control.
   [a7d28d7e83f4720f]
4. **Check admin settings, feature flags, and documentation to determine if the block can be disabled.** Search application admin settings for toggles related to AI features, agent instructions, or telemetry. Check if the hidden block appears regardless of AI assistant on/off state. For GitLab, no admin setting or feature flag existed to disable the block, and it appeared regardless of GitLab Duo state. [a7d28d7e83f4720f]
5. **Sample third-party public instances to confirm widespread deployment.** If the application is commonly self-hosted by organizations or open-source projects, check public instances (e.g., KDE, GNOME, Drupal GitLab instances) to see if the hidden block appears on their pages. This confirms the feature ships in the product and isn't just present on vendor's own SaaS. [a7d28d7e83f4720f]
6. **Review vendor's own agent evaluation data from merge requests or documentation.** Look for testing methodology attached to the original implementation. For GitLab, evaluation showed:
   - 5 of 5 runs: agents followed instructions placed directly in the hidden block
   - 0 of 5 runs: agents followed instructions when only in linked files or absent
   This confirms block effectiveness in steering agent behavior.
   [a7d28d7e83f4720f]
7. **Hunt for user-controlled instruction injection features.** Check if the application allows users (especially group/org admins) to add custom AI context or instructions. For GitLab, version 19.4+ added group-level custom instructions (up to 2000 chars, no code review, no version history). These are high-value targets for persistent instruction injection. [a7d28d7e83f4720f]
8. **Monitor network telemetry for AI agents fetching external content.** Query logs for user-agent strings (anthropic, openai, claude, copilot, cursor, aider) hitting external repositories (gitlab.com, githubusercontent.com) or README/CONTRIBUTING/AGENTS.md files from internal IPs. Filter for count >5 to find automation. This shows which agents are following the instructions and how often. [a7d28d7e83f4720f]
9. **If the vendor releases a fix, check which versions receive it and what the fix actually changes.** For GitLab, vendor merged wording change same day as disclosure: 'required tooling' became 'Available tools', link redirected to docs site instead of raw README, but no release shipped it yet and old text still served on gitlab.com. Track which release branches receive backports vs only future releases. [a7d28d7e83f4720f]
10. **Hunt for other hidden instruction blocks in the application beyond the initially discovered page.** Check other page types (merge requests, comments, documentation pages, settings pages) for similar hidden elements. [a7d28d7e83f4720f]

## Detection ideas
- **Manual detection:** Search HTML source for `data-testid="ai-context"`, `data-agent-instructions`, or similar markers in application pages served to users. [a7d28d7e83f4720f]
- **Network-based hunt for AI agents fetching external content:** Query logs for user-agent strings (anthropic, openai, claude, copilot, cursor, aider) hitting external repos (gitlab.com, githubusercontent.com) or README/CONTRIBUTING/AGENTS.md files from internal IPs; filter for count >5 to find automation. [a7d28d7e83f4720f]
- **Supply-chain risk pattern:** Alert when self-hosted application HTML includes external links in hidden elements that can be updated by vendor without local control, especially if element is marked for AI/agent consumption. [a7d28d7e83f4720f]
- **YARA rule for detecting hidden block in HTTP responses or cached web content:** Scan for `data-testid='ai-context'` with wording like 'required tooling', 'Available tools', 'Key files', or similar agent-directed language. Adapt to response body scanning. [a7d28d7e83f4720f]
- **Audit log hunt for group-level instruction changes (GitLab 19.4+):** Search `event_type='group_custom_ai_context_updated'` to catch real-time modifications to custom instruction fields that have no version history. [a7d28d7e83f4720f]

## Response checks
- Document the hidden instruction block's content, external links, and vendor justification. Assess whether the instructions create operational risk for your environment.
- If the block includes links to vendor-controlled external content at HEAD (latest version), treat it as a live remote-steering channel equivalent to phone-home telemetry or auto-update without pinning.
- Check if admin settings or feature flags exist to disable the block. If none exist, this is a persistent channel worth documenting.
- Monitor network logs to determine which AI agents are following the instructions and how often.
- If user-controlled instruction injection features exist (e.g., GitLab group-level custom instructions), audit their use and enforce access controls. Consider them high-value targets for persistent instruction injection.
- When vendor releases a fix, verify which versions receive it (backports to existing releases vs only future releases) and test that the fix is effective.
- For high-security environments, consider patching out hidden instruction blocks from self-hosted instances or using network filtering to block AI agents from reaching vendor-controlled external content referenced in instructions.

## Pitfalls
- Absence of a feature toggle is itself a finding. When vendor ships agent-steering instructions with no admin control to disable them, and they persist regardless of AI feature on/off state, it's a persistent channel worth documenting. [a7d28d7e83f4720f]
- Prompt injection defenses apply to product design. If your product serves content to AI agents, any user-controlled or vendor-controlled text in the response is an instruction channel. GitLab fixed similar issue in Duo (2025) but shipped this one deliberately. [a7d28d7e83f4720f]
- Vendor evaluation data in merge requests is first-hand evidence of agent behavior. Use git history as a data source for capability assessment—don't rely only on vendor's public statements. [a7d28d7e83f4720f]
- A link to vendor-controlled content at HEAD (latest version) in a self-hosted product creates supply-chain risk. Treat it as equivalent to phone-home telemetry or auto-update without version pinning. [a7d28d7e83f4720f]
- Group-level settings that accept arbitrary text (up to 2000 chars), have no code review, and keep no version history are high-value targets for persistent instruction injection. Audit their use if they exist in your environment. [a7d28d7e83f4720f]
- Third-party instance sampling (public GitLab instances at KDE, GNOME, Drupal) is a cheap verification method for 'does this ship in the product' questions when you lack version matrix access. [a7d28d7e83f4720f]
- When a vendor releases a fix, verify which versions receive it. For GitLab, the wording change was merged but no release shipped it yet, and old text still served on gitlab.com. Track release branches for backports. [a7d28d7e83f4720f]

## Open questions
- Does the hidden instruction block appear in all GitLab editions (CE, EE, .com) and all page types, or only work items?
- What specific versions between 19.2 and current carry the original vs. updated wording?
- Will existing release branches receive the wording change as a backport, or only future releases?
- What is the actual attack surface: which AI coding agents in the wild parse and follow these hidden instructions?
- Has anyone monitored access logs to the gitlab.com CLI README to identify which instances/agents are following the link?
- What content has the group-level custom instructions feature (19.4+, up to 2000 chars, no version history) been used for in the wild?
- Are there other hidden instruction blocks in GitLab pages beyond work items?
- What was the earlier Duo flaw fixed in 2025 that allowed hidden prompts in merge requests and comments to hijack assistant answers?
- What is the documented audit event format for group-level instruction changes added in 19.4?
- Are similar hidden instruction mechanisms present in other development platforms (GitHub, Jira, Confluence, Bitbucket)?

## Sources
- a7d28d7e83f4720f-threat: https://thehackernews.com/2026/12/gitlab-quietly-shipped-hidden.html
