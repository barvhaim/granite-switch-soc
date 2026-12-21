---
agent: vuln
version: 1
updated: '2026-12-15'
last_confirmed: '2026-12-15'
sources: 1
claims: 23
single_source_claims: 17
uncited_claims: 6
confidence: low
from_proposal: 20261205-165115.json
---

# Connection-reuse state flags leading to use-after-free (servers and proxies)

## When it applies
- Event-driven servers that reclaim idle or keep-alive connections under slot pressure. The NGINX `ngx_reusable_connection` / `ngx_drain_connections` design is the reference case [6d41187434b589d5].
- Protocol handlers with incomplete-input early returns (partial frames or headers) followed by a later transition into active work [6d41187434b589d5].

## Root cause (CVE-2026-123633, one source)
- `ngx_http_v2_handle_connection()` marks the connection reusable when only part of a frame header has arrived. `ngx_http_v2_create_stream()` then never clears the mark, so a live request sits on a reclaimable connection [6d41187434b589d5].
- A variable `proxy_pass` upstream needs a DNS lookup. The resolver opens a UDP socket via `ngx_get_connection()`. With 1/16 or less of the slots free, this drains connections, including the live one, which frees the resolver ctx through `ngx_resolve_name_done()` [6d41187434b589d5].
- In `ngx_resolve_name_locked()`, `ngx_resolver_send_query()` runs before `ngx_resolver_set_timeout()`. That function then reads and writes `ctx->event`, `ctx->timeout` and `ctx->ident` through the stale pointer [6d41187434b589d5].
- Fix: call `ngx_reusable_connection(h2c->connection, 0)` at stream creation (fixed in 1.30.7 and 1.31.9) [6d41187434b589d5].

## Investigation path
1. Grep for every place a reusable/idle/reclaimable flag is set. For each path that creates live work (stream, request, upstream), confirm the flag is cleared, especially after partial-input early returns [6d41187434b589d5].
2. Find every allocation of a new connection or socket that can trigger drain while a request is in flight: resolver, upstream connect, other protocol modules [6d41187434b589d5].
3. Trace pointers held across those calls. The pattern is: use ptr, call something that can free its owner, use ptr again [6d41187434b589d5].
4. Reproduce with an ASan+UBSan build (Clang):
   - set `worker_connections 16` and open filler connections until free slots are below 1/16;
   - configure a variable upstream hostname;
   - send a HEADERS frame split after 5 of 9 header bytes, then the remainder, then an abortive close so the GOAWAY write fails [6d41187434b589d5].
5. To assess exploitability, check:
   - whether the stale access reads and/or writes;
   - whether a same-size object can be reallocated into the freed slot;
   - what info leak defeats ASLR. The researcher reached pre-auth RCE as www-data only with a separate, un-CVE'd disclosure and a non-default config [6d41187434b589d5].

## Variant hypotheses
- Same flag logic in the NGINX HTTP/1.1 keepalive, HTTP/3 and mail/stream modules. Other drain triggers: grpc_pass, fastcgi_pass, uwsgi_pass and scgi_pass with resolver lookups [6d41187434b589d5].
- Other servers (Envoy, HAProxy, h2o) that reclaim connections under pressure: test fragmented frames and low connection limits [6d41187434b589d5].

## Detection ideas
- Worker crashes correlated with the 'worker_connections are not enough, reusing connections' warning (needs error_log at warn level), HTTP/2 traffic on variable-upstream routes, and resolver queries [6d41187434b589d5].
- Shells spawned as the NGINX worker user [6d41187434b589d5].

## Pitfalls
- The bug needs connection pressure plus a resolver path. Default configs and normal load won't reproduce it, so build the pressure deliberately [6d41187434b589d5].
- The drain warning is rate-limited to once per second per worker, and worker exits have many benign causes. Correlate signals [6d41187434b589d5].

## Sources
- 6d41187434b589d5: https://unit42.paloaltonetworks.com/cve-2026-123633-nginx-http2-vulnerability/
