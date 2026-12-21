---
agent: browser
version: 1
updated: '2026-12-15'
last_confirmed: '2026-12-15'
sources: 1
claims: 22
single_source_claims: 7
uncited_claims: 15
confidence: low
from_proposal: 20261206-090648.json
---

# Agentic browsers acting inside user sessions: attribution and scoping

Confidence: low to medium. This rests on one source, a vendor's defensive write-up [00bfb3e3b49bef1a].

## When this applies
- Suspicious actions in a SaaS, cloud console, CRM or banking session where a UI-automation agent, an agentic extension or an AI browser may have been driving [00bfb3e3b49bef1a].
- You are assessing the risk of a legitimate agent tool in the enterprise [00bfb3e3b49bef1a].

## Core gap (what to look for in session state)
The agent inherits the user's cookies, and the server sees only the user. Check the session, cookies and server logs for three missing signals:
1. a separate agent identity;
2. a verifiable delegation link to the user;
3. task-limited access narrower than the user's own rights.

Their absence means agent actions are logged as the human's [00bfb3e3b49bef1a].

## Investigation path (ordered)
1. **Inventory agents.** List agentic extensions (`tabs`, `scripting`, `activeTab`, `webRequest`), AI browsers and endpoint agents that can act through authenticated sessions, and map each to its users and owners [00bfb3e3b49bef1a].
2. **Check browser history for agent-tagged entries.** Chrome auto-browse tags pages it visits and asks for approval on high-stakes actions, but it does not signal the agent to the server [00bfb3e3b49bef1a].
3. **Look for behavioural signs in audit logs:**
   - action gaps under about 200ms;
   - application actions with no matching mouse or keyboard input;
   - high-stakes actions (payments, mass sends, deletes, privilege changes) without a step-up event shortly before;
   - programmatic traversal of accessibility labels (a peer specialist's suggestion).

   [00bfb3e3b49bef1a]
4. **Interview the vendor:**
   - Do logs separate agent actions from human ones?
   - Can an agent get its own identity?
   - Is task-limited delegation supported?

   Most can't do any of these, so assume attribution is blind [00bfb3e3b49bef1a].
5. **Check standards coverage:**
   - WebMCP (W3C draft) exposes app actions but runs with the user's rights.
   - Web Bot Auth (IETF draft) names the agent but excludes delegation context.

   No current standard provides identity, delegation and scope together [00bfb3e3b49bef1a].

## Mitigations (worked only when one party controls both agent and app)
- The agent identifies itself to the backend, the UI locks while the agent is active, read-only mode is the default, secret fields are avoided, and saves need user approval [00bfb3e3b49bef1a].

## Pitfalls
- Agents operate after authentication, so phishing and MFA controls don't constrain them. Treat post-login session activity as attack surface [00bfb3e3b49bef1a].
- Timing heuristics will also flag legitimate RPA and test tooling. Correlate them with the agent inventory [00bfb3e3b49bef1a].

## Sources
- 00bfb3e3b49bef1a-browser: https://thehackernews.com/2026/11/we-built-agent-that-broke-all-of-our.html
