---
agent: webapp
version: 1
updated: '2026-12-15'
last_confirmed: '2026-12-15'
sources: 1
claims: 53
single_source_claims: 23
uncited_claims: 30
confidence: low
from_proposal: 20261201-104133.json
---

# Next.js Source Map Exposure for Backend Architecture Discovery

Next.js applications with accidentally exposed source maps (.js.map files) in production leak complete unminified source code, revealing hidden API endpoints, backend architecture (headless CMS, GraphQL schemas), environment variable schemas, validation logic, and third-party service integrations. The technique transforms black-box frontend testing into white-box code review by exploiting a common build misconfiguration.

## When this applies

- Next.js applications (identified by `/_next/static/chunks/` URL patterns)
- Single-page applications with chunked JavaScript bundles
- Headless CMS architectures where backend is hidden behind frontend framework
- Applications with environment-specific builds (staging, production) that may have different source map configurations

## Triage signals

- JavaScript URLs containing `/_next/static/chunks/` or similar framework-specific paths
- Heavily minified JavaScript that references API endpoints or service integrations
- Build artifacts with version hashes in filenames (e.g., `page-47cfb6057bc373dc.js`)
- Applications where frontend framework differs from suspected backend technology

## Investigation path

1. **Identify Next.js application** → Check HTML source for JavaScript bundle URLs *(via browser view-source or DevTools)* → Look for `/_next/static/chunks/` path patterns indicating Next.js framework [4d77b4455a0ba9d7-webapp]
2. **Extract JavaScript bundle URLs** → Parse all `<script src="...">` tags from HTML *(via browser DevTools Sources tab or manual parsing)* → Collect all chunk URLs including page bundles and app bundles [4d77b4455a0ba9d7-webapp]
3. **Test for source map availability** → For each JavaScript URL, append `.map` extension and request it *(via direct HTTP request: curl or browser)* → HTTP 200 with application/json or application/octet-stream indicates exposed source map [4d77b4455a0ba9d7-webapp]
4. **Download source map files** → Retrieve all accessible .js.map files *(via curl or wget)* → Source maps are JSON files containing mappings and original source code [4d77b4455a0ba9d7-webapp]
5. **Extract source code from sourcesContent** → Parse JSON and extract `sourcesContent` array using jq *(via jq JSON processor: `jq '.sourcesContent[]'`)* → Each array element contains the original unminified source for one file [4d77b4455a0ba9d7-webapp]
6. **Search for framework-specific imports** → Grep extracted source for framework and library imports *(via text search in extracted code)* → Look for `~/__generated__/graphql`, `@wordpress/`, ACF types, Prisma schemas, or other backend framework indicators [4d77b4455a0ba9d7-webapp]
7. **Enumerate API endpoints** → Search for fetch(), axios(), or API client calls in source *(via grep for 'fetch\(', '/api/', 'axios')* → Extract complete endpoint paths, HTTP methods, and expected request/response structures [4d77b4455a0ba9d7-webapp]
8. **Extract validation schemas** → Search for Zod, Yup, or other validation libraries *(via grep for 'z.string()', 'z.object()', 'yup.string()')* → Validation schemas reveal exact environment variable names, field constraints, and data models [4d77b4455a0ba9d7-webapp]
9. **Identify third-party services** → Search for API key variable names and service client initialization *(via grep for '_API_KEY', '_SECRET', 'new.*Client')* → Reveals integrations with SendGrid, AWS, Stripe, analytics services, etc. [4d77b4455a0ba9d7-webapp]
10. **Map complete backend architecture** → Combine framework imports, type definitions, and API patterns *(via manual analysis of extracted findings)* → Reconstruct hidden backend stack (e.g., Next.js → WPGraphQL → WordPress with ACF) [4d77b4455a0ba9d7-webapp]

## Common vulnerable patterns

- **Production source maps**: Build configuration includes source maps in production deployments (webpack `devtool: 'source-map'` or similar) [4d77b4455a0ba9d7-webapp]
- **Headless architecture masking**: Frontend framework hides backend technology, but source maps expose framework-specific imports revealing the backend [4d77b4455a0ba9d7-webapp]
- **Environment variable schemas**: Zod/Yup schemas enumerate all required secrets and their validation rules [4d77b4455a0ba9d7-webapp]
- **API handler source**: Complete server-side request handlers reveal exact JSON structures, validation logic, and business logic [4d77b4455a0ba9d7-webapp]

## Proof of impact

- **Backend fingerprinting**: Show framework and technology stack not visible from public endpoints
- **API endpoint discovery**: Document hidden endpoints not referenced in public documentation
- **Environment variable enumeration**: List all secret variable names and their validation schemas
- **Request structure disclosure**: Provide exact JSON payloads expected by backend for authenticated operations
- **Third-party integration exposure**: Enumerate all external services and their integration patterns

## Detection ideas

- Monitor production web servers for HTTP 200 responses to requests ending in `.js.map`
- Alert on sequential `.js.map` requests from single IP (>3 within short timeframe indicates enumeration)
- Detect when build artifacts include `sourcesContent` or `sources` arrays in deployed .map files
- Flag Next.js builds with `devtool` set to anything other than `false` or `hidden-source-map` in production
- Scan deployed static assets during CI/CD to prevent .js.map files from reaching production

## Pitfalls

- Not all JavaScript bundles have corresponding source maps; test each chunk individually
- Some source maps may have empty `sourcesContent` arrays and only reference external source files
- Backend framework fingerprinting requires knowledge of framework-specific patterns (GraphQL generated code, CMS type systems)
- Variable names in source code (like `SENDGRID_API_KEY`) don't necessarily mean the values are exposed
- Some programs may consider this information disclosure only, not critical; emphasize how it enables targeted attacks

## Related techniques

- JavaScript bundle analysis and secret extraction (see Client-Side Secret Exposure playbook)
- GraphQL introspection and schema enumeration
- API endpoint fuzzing and parameter discovery
- Webpack misconfiguration exploitation

## Takeaways

- On any Next.js application (identified by `/_next/static/chunks/` paths), immediately append `.map` to every JavaScript chunk URL and request it—if source maps are exposed, extract the `sourcesContent` array with jq for complete unminified source code [4d77b4455a0ba9d7-webapp]
- When analyzing source maps, search specifically for framework-specific imports and type definitions (like `~/__generated__/graphql`, ACF types, Prisma client imports) to fingerprint the hidden backend stack even when it's behind a headless architecture [4d77b4455a0ba9d7-webapp]
- Look for Zod validation schemas (`z.string()`, `z.object()`) in extracted source code—these enumerate the exact environment variables and secrets structure the backend expects, revealing third-party integrations and configuration requirements [4d77b4455a0ba9d7-webapp]
- When frontend API calls use relative paths (`fetch('api/submitForm')` vs `fetch('/api/submitForm')`), the source map will show which variant the code uses—test both as they may route differently [4d77b4455a0ba9d7-webapp]
- After discovering a headless CMS architecture (Next.js wrapping WordPress/GraphQL), pivot reconnaissance to finding the backend IP via ASN lookups, Shodan searches for the GraphQL endpoint, or testing for SSRF to bypass the Cloudflare WAF protecting the frontend [4d77b4455a0ba9d7-webapp]
- Document the exact JSON structure and parameter names from API handler code in source maps—this enables crafting precise requests that bypass generic WAF rules and target business logic flaws directly [4d77b4455a0ba9d7-webapp]
- Extract source maps early in recon before attempting blind fuzzing or brute force—the unminified code gives you the complete API surface and validation logic, saving hours of trial-and-error testing [4d77b4455a0ba9d7-webapp]

## Real-world cases

- Logistics company Next.js SPA: Exposed source maps on production revealed unminified source code including WordPress+WPGraphQL backend architecture hidden behind Next.js, complete API handler code for `/api/submitForm` endpoint, Zod schemas enumerating environment variables (SENDGRID_API_KEY, NEXT_AWS_SECRET_ACCESS_KEY, RECAPTCHA_SECRET_KEY), and framework-specific imports from `~/__generated__/graphql` exposing ACF WordPress architecture. Transformed WAF-protected black-box testing into white-box code review. [4d77b4455a0ba9d7-webapp]

## Open questions

- What percentage of production Next.js applications accidentally expose source maps? [4d77b4455a0ba9d7-webapp]
- Do other modern frameworks (Nuxt, Remix, SvelteKit) have similar source map exposure patterns?
- Can source map exposure be detected reliably in automated scanning without downloading every potential .js.map file?
- Are there cases where source maps intentionally expose internal architecture as a feature?

## Sources

- [4d77b4455a0ba9d7-webapp](https://infosecwriteups.com/bypassing-the-frontend-obfuscation-how-i-uncovered-a-companys-entire-internal-architecture-da95e27668c9?source=rss----7b722bfd1b8d---4)
