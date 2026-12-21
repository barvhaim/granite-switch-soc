---
agent: webapp
version: 1
updated: '2026-12-15'
last_confirmed: '2026-12-15'
sources: 1
claims: 15
single_source_claims: 13
uncited_claims: 2
confidence: low
from_proposal: 20261129-131327.json
---

# Web Cache Deception (WCD)

The cache and the origin parse the URL differently. The origin ignores a trailing `/x.css` and serves the private page, while the cache sees a static extension and stores the response. A victim who opens the crafted URL while logged in gets their private page cached, and the attacker then reads it [0304dfe368028927]. One source (a PortSwigger lab walkthrough), but the class is well established.

## When this applies

- Sites behind a CDN/reverse-proxy cache with authenticated, personalised pages (account, API keys, tokens, PII) [0304dfe368028927]

## Triage signals

- Cache headers (`X-Cache`, `Age`, `CF-Cache-Status`) on responses [0304dfe368028927]
- Authenticated responses without `Cache-Control: no-store`/`private` [0304dfe368028927]
- Response Content-Type (`text/html`) that does not match the URL extension (`.css`) [0304dfe368028927]

## Investigation path

1. List authenticated endpoints that return personal data, highest value first (API keys, tokens) [0304dfe368028927]
2. In Repeater, request `/my-account/x.css`. If the origin still returns the private page, note the cache status (miss on the first request) [0304dfe368028927]
3. Send it again. A **hit** that contains your private data means the cache stored it [0304dfe368028927]
4. Repeat with `.js`, `.png`, `.jpg` [0304dfe368028927]
5. Prove the cross-user chain with two of your own accounts. As the victim account, open the URL while logged in. Then request the same URL without a session and show the victim account's data [0304dfe368028927]

## Proof of impact

- Only data leaking across a user boundary is a valid WCD report. Missing Cache-Control alone is a weaker hygiene finding [0304dfe368028927]

## Detection ideas

- Alert on authenticated paths requested with appended static extensions, and on cache hits containing session-specific content [0304dfe368028927]

## Pitfalls

- Use cache-busting query strings or unique filenames per test so you don't serve your test data to others or poison shared entries.
- Never target real users. Two test accounts are enough.
- CDN rules that override origin Cache-Control are the usual root cause. Mention this in the report [0304dfe368028927]

## Open questions

- Other cache/origin differentials (path parameters `;`, encoded delimiters, double extensions) per CDN and framework [0304dfe368028927]

## Sources

- [0304dfe368028927](https://hackernoon.com/what-is-web-cache-deception-and-how-can-attackers-exploit-it?source=rss)
