---
agent: webapp
version: 1
updated: '2026-12-15'
last_confirmed: '2026-12-15'
sources: 1
claims: 6
single_source_claims: 5
uncited_claims: 1
confidence: low
from_proposal: 20261129-131327.json
---

# HTTP Downgrade in Embedded / Cross-Product Links

An HTTPS product embeds a block from a sibling product (e.g. a "Scholarly articles for" block in Google Search) whose links use `http://`. This leaks queries and document access to network observers [4d7d35c839ca74c8]. One source (Google VRP, payout not stated).

## Investigation path

1. Trigger contextual UI blocks (search an academic query to get the Scholar block) [4d7d35c839ca74c8]
2. Inspect the link hrefs in the DOM for an `http://` scheme [4d7d35c839ca74c8]
3. Read the query parameters for configuration hints: `nossl=1`, `debug=1`, `internal=1` [4d7d35c839ca74c8]
4. Compare the same link in the standalone product. Scholar's own page linked Books over HTTPS, while the embedded result used `http://scholar.google.hu/scholar_url?url=http://www.google.com/books` [4d7d35c839ca74c8]
5. Collect every affected link type (search links, direct links, Books) to show the problem is systematic [4d7d35c839ca74c8]

## Pitfalls

- Check whether HSTS preload makes the downgrade moot on modern browsers before reporting (not addressed in the card).

## Sources

- [4d7d35c839ca74c8](https://feed.bugs.xdavidhu.me/bugs/0010)
