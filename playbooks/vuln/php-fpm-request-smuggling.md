---
agent: vuln
version: 1
updated: '2026-12-15'
last_confirmed: '2026-12-15'
sources: 1
claims: 34
single_source_claims: 20
uncited_claims: 14
confidence: low
from_proposal: 20261202-081747.json
---

# PHP-FPM Request Smuggling via Backend Connection Reuse

## When it applies
- Auditing PHP-FPM deployments with reverse proxies (nginx, Apache, HAProxy, Lighttpd, Caddy)
- Investigating request smuggling or desync vulnerabilities in FastCGI protocol implementations
- Reviewing connection pooling and keepalive configurations between web servers and application backends
- Hunting for variants in other FastCGI-based application servers (Python WSGI, Ruby Rack, Node.js)

## Root cause in one sentence
When web servers reuse backend connections to PHP-FPM, incomplete request framing or state reset between requests allows an attacker to smuggle a second malicious request within the first, achieving unauthenticated RCE. [8e443c2964ac6257-vuln]

## How it was found
Discovered through code audit or vulnerability research in PHP-FPM's FastCGI protocol handling, specifically focusing on connection reuse patterns. [8e443c2964ac6257-vuln]

## Trust boundaries
- **HTTP frontend → FastCGI backend**: The web server translates HTTP to FastCGI protocol. If the translation or framing is incomplete, attacker-controlled HTTP can inject FastCGI records.
- **Request N → Request N+1 on reused connection**: Connection pooling assumes complete state reset between requests. If state from request N leaks into request N+1, smuggling is possible.

## Investigation path
1. **Identify backend connection reuse configurations**: Check web server configs for FastCGI connection pooling, keepalive, or connection reuse settings. In nginx, look for `fastcgi_keep_conn on` or `upstream` blocks with `keepalive`. In Apache, check `ProxyPass` with connection pooling. In HAProxy, check `http-reuse`. [8e443c2964ac6257-vuln]
2. **Analyze FastCGI protocol framing**: Trace how the web server constructs FastCGI records (FCGI_BEGIN_REQUEST, FCGI_PARAMS, FCGI_STDIN, FCGI_END_REQUEST). Check if record length fields, request IDs, or state flags can be influenced by attacker-controlled HTTP headers or body. [8e443c2964ac6257-vuln]
3. **Test for request boundary violations**: Send HTTP requests with malformed or oversized headers, chunked encoding, or pipelined requests to a backend with connection reuse enabled. Monitor whether PHP-FPM receives multiple requests or if request data leaks across boundaries. [8e443c2964ac6257-vuln]
4. **Check state reset between requests**: For connection pooling, verify that all per-request state (environment variables, request IDs, CGI params) is completely reset before the next request on the same connection. Look for cached or stale values that persist. [8e443c2964ac6257-vuln]
5. **Reproduce against target configurations**: Stand up test environments with nginx+PHP-FPM, Apache+PHP-FPM, and HAProxy+PHP-FPM with connection reuse enabled. Craft requests that trigger the smuggling condition and confirm that PHP code execution or state pollution occurs. [8e443c2964ac6257-vuln]
6. **Confirm standard configurations are safe**: Verify that default web server configurations (which typically do NOT enable connection reuse to FastCGI backends) are not vulnerable. Document the exact config settings required for exploitation. [8e443c2964ac6257-vuln]

## Variant hypotheses
- **Other FastCGI implementations**: Check Python WSGI servers (uWSGI, Gunicorn), Ruby application servers (Puma, Unicorn), and Node.js FastCGI adapters for similar connection-reuse smuggling bugs. [8e443c2964ac6257-vuln]
- **Other PHP SAPIs**: Test php-cgi, FrankenPHP, and LiteSpeed SAPI for similar protocol-level smuggling issues when used with connection pooling. [8e443c2964ac6257-vuln]
- **Other reverse proxy configurations**: Check other web servers and load balancers (Traefik, Envoy, Varnish) that support FastCGI and connection reuse. [8e443c2964ac6257-vuln]
- **HTTP/2 and HTTP/3 multiplexing**: Check if multiplexed HTTP versions exacerbate request smuggling by allowing concurrent requests over a single backend connection. [8e443c2964ac6257-vuln]

## Exploitability
CVE-2026-129289 is rated critical (CVSS likely 9.0+) and enables unauthenticated remote code execution. Exploitation requires specific non-default configurations where backend connections are reused, making it less widespread than memory corruption bugs but still critical for affected deployments. [8e443c2964ac6257-vuln]

## Detection ideas
- **Monitor for unusual FastCGI traffic patterns**: Alert on FastCGI requests with mismatched request IDs, unexpected FCGI_PARAMS after FCGI_STDIN, or multiple FCGI_BEGIN_REQUEST records in a single connection. [8e443c2964ac6257-vuln]
- **Configuration audits**: Flag web server configurations with FastCGI connection pooling or keepalive enabled. Treat these as higher-risk and prioritize patching. [8e443c2964ac6257-vuln]
- **Correlate HTTP and FastCGI logs**: Look for cases where a single HTTP request from a client results in multiple PHP script executions or where PHP receives requests that don't match frontend logs. [8e443c2964ac6257-vuln]
- **Anomalous PHP execution**: Watch for PHP scripts executing with unexpected CGI environment variables, missing or modified REQUEST_URI, or parameters that don't match the HTTP request. [8e443c2964ac6257-vuln]

## Pitfalls
- **Don't assume all PHP-FPM deployments are vulnerable**: This is a configuration-specific bug. Standard configurations without connection reuse are NOT affected. Always verify the exact config before claiming exploitation is possible. [8e443c2964ac6257-vuln]
- **Request smuggling requires precise framing**: Unlike buffer overflows, smuggling bugs depend on subtle protocol parsing differences. Exploits may be environment-specific (web server version, FastCGI library, PHP-FPM settings). Test thoroughly.
- **Connection pooling is not always visible**: Some web servers enable connection reuse transparently or only under high load. Check both configuration and runtime behavior.

## Takeaways
- When auditing FastCGI or other binary protocol implementations, focus on connection reuse and keepalive code paths. Check if state from one request can leak into the next on the same backend connection. [8e443c2964ac6257-vuln]
- Request smuggling vulnerabilities in application protocols (FastCGI, AJP, SCGI) are findable by analyzing record framing and state reset logic. Look for attacker-controlled length fields, request IDs, or flags that influence protocol parsing. [8e443c2964ac6257-vuln]
- Configuration analysis is critical for assessing impact: a severe protocol bug may only affect non-default configurations. Always document the exact settings required for exploitation. [8e443c2964ac6257-vuln]
- To find variants: enumerate all web servers and proxies that support FastCGI (or similar protocols), check their connection pooling implementations, and test for request boundary violations when connections are reused. [8e443c2964ac6257-vuln]
- Protocol-level smuggling is a trust-boundary violation: the frontend (HTTP) and backend (FastCGI) parsers disagree on request boundaries, allowing an attacker to inject a second request that the frontend doesn't see. [8e443c2964ac6257-vuln]

## Open questions
- What is the exact root cause in PHP-FPM's FastCGI protocol handling—is it in request framing, state reset, or record parsing?
- Which web server configurations are confirmed vulnerable—what specific nginx, Apache, HAProxy settings trigger the bug?
- Are there proof-of-concept exploits demonstrating RCE via this smuggling primitive?
- Does the vulnerability affect PHP-FPM's other protocol modes (Unix socket, TCP socket) equally, or only specific transports?
- What percentage of real-world PHP-FPM deployments use connection reuse configurations?
- Are there similar bugs in other FastCGI-based application servers (Python uWSGI, Ruby Puma)?

## Sources
- 8e443c2964ac6257-vuln: https://www.bleepingcomputer.com/news/security/php-security-updates-fix-18-flaws-including-critical-rce-bugs/ (CVE-2026-129289: PHP-FPM request smuggling via backend connection reuse, unauthenticated RCE, non-default configurations vulnerable)