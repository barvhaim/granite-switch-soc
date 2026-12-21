---
agent: hunter
version: 1
updated: '2026-12-15'
last_confirmed: '2026-12-15'
sources: 1
claims: 34
single_source_claims: 29
uncited_claims: 5
confidence: low
from_proposal: 20261212-131553.json
---

# Next.js and modern JavaScript framework source map exposure (asset discovery and exploitation)

## When it applies
- Asset discovery and exposure hunting on production web applications built with Next.js, Webpack, Vite, or similar bundlers that may have source maps enabled in production [4d77b4455a0ba9d7].
- Vulnerability assessment where black-box testing can be transformed into white-box access by recovering original source code [4d77b4455a0ba9d7].
- Modern SPA applications with predictable chunk naming patterns (/_next/static/, /dist/, /assets/) [4d77b4455a0ba9d7].

## When source maps provide high-value intelligence
- **Backend stack fingerprinting**: Imports from framework-specific modules reveal hidden backend tech (WordPress with WPGraphQL via ~/__generated__/graphql, Contentful, Strapi, headless CMS indicators) [4d77b4455a0ba9d7].
- **API endpoint enumeration**: Unminified code contains exact API route definitions (/api/submitContactForm, /api/submitForm), JSON structures expected by backend, and validation logic [4d77b4455a0ba9d7].
- **Environment variable schemas**: Zod/Joi validation schemas in unminified code reveal complete list of server-side environment variables (REVALIDATE_SECRET_KEY, SENDGRID_API_KEY, AWS_SECRET_ACCESS_KEY, RECAPTCHA_SECRET_KEY) [4d77b4455a0ba9d7].
- **Third-party service integrations**: Type definitions and imports expose which services are integrated (Mapbox tokens, SendGrid, AWS services) [4d77b4455a0ba9d7].
- **Authentication flows**: Original code shows auth logic, session handling, and security controls not visible in minified code [4d77b4455a0ba9d7].

## Investigation path (asset discovery and exploitation)
1. **Target domain with modern SPA** → Passive reconnaissance using subdomain enumeration *(via subfinder, httpx)* → Identify live web applications [4d77b4455a0ba9d7].
2. **HTML source of main application** → Parse HTML and identify framework fingerprint *(via Browser source view)* → Identify Next.js (/_next/static/chunks/), Webpack (__webpack), Vite (/assets/*-[hash].js); extract JavaScript chunk URLs [4d77b4455a0ba9d7].
3. **JavaScript chunk URLs** → Enumerate all JavaScript resources loaded by application *(via HAR file or browser DevTools)* → Build list of .js files to test [4d77b4455a0ba9d7].
4. **For each .js file** → Append .map extension to JavaScript chunk URL *(via Direct HTTP request)* → Check for 200 OK with application/octet-stream or application/json content-type [4d77b4455a0ba9d7].
5. **Source map JSON file** → Extract sourcesContent array using jq *(via jq .sourcesContent)* → Obtain readable, unminified source code [4d77b4455a0ba9d7].
6. **Unminified source code** → Code analysis for imports and type definitions *(via Extracted source code)* → Search for framework-specific imports (__generated__/graphql, ACF references, cloud provider SDKs) to fingerprint hidden backend stack [4d77b4455a0ba9d7].
7. **Unminified API handler code** → Analyze API endpoint implementation *(via Source code for API routes)* → Extract exact JSON structure expected by backend, validation logic, and authentication flows [4d77b4455a0ba9d7].
8. **Server-side validation code** → Extract Zod/Joi schema definitions *(via Unminified environment variable validation code)* → Enumerate complete list of server-side environment variables and third-party integrations [4d77b4455a0ba9d7].

## Detection ideas
- **Query exposed source maps in web proxy/CDN logs (reconstructed)**: Hunt for exposed source maps in production. High false-positive rate if dev/staging environments are included. Baseline: legitimate source maps should only be on internal/dev domains [4d77b4455a0ba9d7].
```query
url LIKE '%.js.map' AND status_code = 200 AND environment = 'production'
```
- **Suricata Next.js source map detection (reconstructed)**: Detects requests for Next.js source maps. Will break if attacker uses different framework or HTTP/2 without clear text. Tune by monitoring for sequential .map requests indicating enumeration [4d77b4455a0ba9d7].
```suricata
alert http any any -> any any (msg:"Potential Source Map Discovery"; flow:established,to_server; content:".js.map"; http_uri; content:"/_next/static/"; http_uri; reference:url,nextjs.org/docs/advanced-features/source-maps; sid:1000001; rev:1;)
```
- **KQL systematic source map enumeration (reconstructed)**: Hunts for systematic source map enumeration in proxy logs. Threshold of >3 requests or >2 IPs indicates reconnaissance rather than accidental developer access. Baseline CI/CD IPs first [4d77b4455a0ba9d7].
```kql
WebProxyLogs
| where Url endswith ".js.map"
| where ResponseCode == 200
| where Url contains "/_next/" or Url contains "/webpack/" or Url contains "/static/"
| summarize Count=count(), UniqueIPs=dcount(ClientIP), FirstSeen=min(TimeGenerated), LastSeen=max(TimeGenerated) by Url, Domain
| where Count > 3 or UniqueIPs > 2
| project TimeWindow=strcat(FirstSeen, " to ", LastSeen), Domain, Url, RequestCount=Count, UniqueRequesters=UniqueIPs
```
- **Heuristic manual source map hunting (reconstructed)**: Manual or automated hunt procedure for source map exposure during asset discovery phase. Can be automated with Burp extension or custom script [4d77b4455a0ba9d7].
```heuristic
1. Enumerate all JavaScript resources loaded by production application (from HAR file or browser DevTools)
2. For each .js file, attempt to request corresponding .map file by appending .map extension
3. For frameworks: Next.js (/_next/static/chunks/*.js.map), Webpack (/dist/*.js.map), Vite (/assets/*.js.map)
4. Parse successful responses as JSON and check for 'sourcesContent' field
5. Flag if sourcesContent contains references to: environment variables (process.env), API keys, internal hostnames, database schemas, authentication logic
```

## Pitfalls
- To hunt for source map exposure: enumerate JavaScript resources on target, append .map to each URL, check for 200 responses with application/octet-stream or application/json content-type. Prioritize frameworks with predictable chunk naming (Next.js /_next/static/, Webpack /dist/, Vite /assets/) [4d77b4455a0ba9d7].
- Source maps contain 'sourcesContent' JSON array with original code. Use 'jq .sourcesContent' to extract readable code. Search for: process.env references, Zod/Joi schemas (reveal backend validation), GraphQL type imports (reveal backend tech), API endpoint definitions, authentication logic [4d77b4455a0ba9d7].
- Framework fingerprinting accelerates source map discovery: /_next/static/chunks/ = Next.js, __webpack = generic Webpack, /assets/*-[hash].js = Vite. Build a library of framework-specific patterns [4d77b4455a0ba9d7].
- Create a baseline of which applications legitimately have source maps (dev/staging acceptable, production usually not). Alert on new production domains returning 200 for .map requests [4d77b4455a0ba9d7].
- Source map hunting is high-value, low-noise, single-data-source (HTTP logs). Perfect for initial triage. Write detection as: status=200 AND url LIKE '%.js.map' AND environment='production' AND count(requests) > threshold [4d77b4455a0ba9d7].
- The most valuable finding isn't the source map itself—it's what it reveals about backend architecture. Look for: headless CMS indicators (WordPress ACF, Contentful, Strapi imports), cloud provider SDKs (AWS, GCP, Azure), validation schemas (what the backend accepts), and authentication flows [4d77b4455a0ba9d7].
- False positive mitigation: exclude known developer/CI IPs, exclude requests with Referer headers pointing to localhost/dev domains, focus on external IPs making multiple sequential .map requests indicating enumeration rather than accidental access [4d77b4455a0ba9d7].
- Look for Zod validation schemas (z.string(), z.object()) specifically in extracted source code—these enumerate exact environment variable structures and reveal third-party integrations [4d77b4455a0ba9d7].
- When analyzing unminified code, prioritize framework-specific imports and type definitions (__generated__/graphql, ACF references) to fingerprint the hidden backend stack. This is a faster pivot than reading all code linearly [4d77b4455a0ba9d7].

## Sources
- 4d77b4455a0ba9d7-hunter: https://infosecwriteups.com/bypassing-the-frontend-obfuscation-how-i-uncovered-a-companys-entire-internal-architecture-da95e27668c9?source=rss----7b722bfd1b8d---4
