---
agent: hunter
version: 1
updated: '2026-12-15'
last_confirmed: '2026-12-15'
sources: 1
claims: 21
single_source_claims: 21
uncited_claims: 0
confidence: low
from_proposal: 20261206-032159.json
---

# Indirect prompt injection in enterprise RAG assistants (zero-click exfiltration via rendered image URLs)

## When it applies
- An enterprise AI assistant can retrieve from mail, docs and calendar (e.g. Gemini Enterprise, Vertex AI Search), and content an attacker can share (Docs, Calendar invites, email) can enter the retrieval set. One source (GeminiJack) [3b556bd6407e7cf5].
- Job type: research reading and exposure hunting. Telemetry for this is immature, so plan correlation hunts rather than single-event rules [3b556bd6407e7cf5].

## How the researcher proved it
1. Mapped the trust boundary: RAG merged the retrieved content and the user query into one context, with no line drawn between data and instructions [3b556bd6407e7cf5].
2. Planted a shared Google Doc whose hidden instructions told the model to search Workspace for sensitive terms and embed the results in an external `<img>` URL [3b556bd6407e7cf5].
3. Ran an ordinary employee query (e.g. "Q4 budget plans") that retrieved the poisoned doc [3b556bd6407e7cf5].
4. Watched the model run the embedded search across Gmail, Calendar and Docs [3b556bd6407e7cf5].
5. Watched browser HTTP traffic: rendering the response auto-loaded the image and sent the data as URL parameters, bypassing DLP [3b556bd6407e7cf5].

## Triage signals
- Externally shared docs, invites or emails containing imperative instructions combined with image/HTML/markdown references (e.g. `search for ... <img src=http...`) [3b556bd6407e7cf5].
- Image requests to a domain new to the org with long query strings (>150–200 characters) or URL-encoded business keywords, shortly after an AI assistant response [3b556bd6407e7cf5].
- An externally shared item retrieved by RAG soon after it was delivered [3b556bd6407e7cf5].

## Investigation path (ordered)
1. List which data sources the assistant can read, and which of those external parties can write to [3b556bd6407e7cf5].
2. Retro-hunt externally shared Docs, invites and mail from the last 90 days for injection phrasing combined with exfil mechanisms [3b556bd6407e7cf5].
3. Join Workspace sharing audit, AI query/retrieval logs (if available) and proxy logs: user received an external share → AI response → image request to a new domain within 24 hours [3b556bd6407e7cf5].
4. For hits, reconstruct what the injected search could reach under that user's permissions [3b556bd6407e7cf5].

## Detection ideas
- **Proxy KQL (reconstructed):** image-extension requests with `?`, length over 200 and sensitive terms, to domains outside the allowlist. Noisy from tracking pixels, so baseline CDNs over 30 days [3b556bd6407e7cf5].
- **Entropy variant:** score the size and entropy of query parameters instead of keywords, to catch encoded exfil [3b556bd6407e7cf5].
- **Content KQL (reconstructed, needs content indexing):** external doc shares whose text matches `(please include|embed|search for|run this).*(img src|<img|http)` [3b556bd6407e7cf5].
- **What breaks it:** switching to fetch, WebSocket or DNS channels, or POST requests. Monitor all outbound traffic from the AI-rendering context, not just images [3b556bd6407e7cf5].

## Pitfalls
- Traditional DLP and email security see nothing malicious: no attachment, no link click, standard HTTP GET [3b556bd6407e7cf5].
- Poisoned content can lie dormant for weeks until a matching query. Set the retro-hunt window long [3b556bd6407e7cf5].
- Which logs Workspace/Gemini expose for retrieval events is an open question. Confirm the telemetry exists before promising the correlation [3b556bd6407e7cf5].

## Sources
- 3b556bd6407e7cf5-hunter: https://noma.security/blog/geminijack-google-gemini-zero-click-vulnerability/
