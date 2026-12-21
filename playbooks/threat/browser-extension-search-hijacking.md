---
agent: threat
version: 1
updated: '2026-12-15'
last_confirmed: '2026-12-15'
sources: 1
claims: 72
single_source_claims: 31
uncited_claims: 41
confidence: low
from_proposal: 20261114-034901.json
---

# Browser extension search hijacking campaigns: proxy-based query interception and monetization

## When it applies
- User reports of search behavior anomalies (searches redirecting through unexpected domains, search results appearing to come from Yahoo/Bing when default search is Google).
- Browser extension investigations where extensions request search or searchProvider permissions.
- Investigations of ad-fraud or affiliate-fraud campaigns targeting browser users.
- Mass-scale extension campaigns with hundreds of similar extensions promoted via ads.

## Triage signals
- Browser extensions that request `search` or `searchProvider` permissions in manifest and modify `chrome.search` or default search engine settings. [4810cf5f2ac3180a]
- Extensions establishing network connections to non-standard search endpoints before forwarding to known search engines (Yahoo, Bing). [4810cf5f2ac3180a]
- Extensions that are unlisted in Chrome Web Store but show install counts; accessible only via direct links. [4810cf5f2ac3180a]
- Extensions with themes like PDF converter, manual finder, AI search, or safe search in metadata. [4810cf5f2ac3180a]
- Search queries tagged with unique identifiers in URL parameters (allowing user tracking over time). [4810cf5f2ac3180a]
- User reports correlating recent extension installations (promoted via ads) with search behavior changes. [4810cf5f2ac3180a]

## Investigation path
1. **When a user reports search behavior anomalies, immediately check installed browser extensions.** Navigate to `chrome://extensions` and look for unfamiliar extensions, especially those installed recently. Check Settings > Search engine for extension control notices. Note: absence of warning doesn't confirm safety. [4810cf5f2ac3180a]

2. **For suspicious extensions from step 1, perform static analysis of extension code and manifest permissions.** Extract the extension source code from the browser's extension directory or download the CRX file. Examine:
   - Manifest.json for `search`, `searchProvider`, `proxy`, `webRequest`, or `webRequestBlocking` permissions
   - Background scripts that modify `chrome.search` API or override default search settings
   - Network requests to domains other than standard search engines
   - Obfuscation or minification that hides functionality
   [4810cf5f2ac3180a]

3. **Analyze network traffic from the suspicious extension using browser developer tools or a proxy.** Look for:
   - Search queries being routed through operator-controlled proxy servers before forwarding to Yahoo or Bing
   - Unique identifiers in query parameters (e.g., `uid=`, `sid=`, `tracking_id=`) that enable cross-session user profiling
   - Referral or affiliate parameters added to search URLs that generate revenue for operators
   - Connections to non-search domains that may be used for C2 or telemetry
   [4810cf5f2ac3180a]

4. **Trace the extension distribution and promotion channels.** Search for:
   - Landing pages that promoted the extension (check browser history, ad network tracking)
   - Google Ads or other ad networks promoting fake utility extensions
   - Unlisted Chrome Web Store entries (accessible only via direct links, not via store search)
   - Related extensions with similar code, manifest patterns, or network endpoints
   [4810cf5f2ac3180a]

5. **Conduct pattern analysis across Chrome Web Store to identify campaign scope.** If you have access to Chrome Web Store metadata or extension analysis tools:
   - Search for extensions with similar manifest permissions (search/searchProvider API)
   - Pivot on shared developer accounts across unlisted entries
   - Cluster by network endpoints for query proxying (shared proxy infrastructure)
   - Group by ad landing page infrastructure and themes (PDF converter, manual finder, AI search, safe search)
   - Identify extensions with similar code structure or obfuscation patterns
   [4810cf5f2ac3180a]

6. **Map the monetization and data-exfiltration flows.** Track:
   - **Revenue flow:** Referral payments from legitimate search engines (Yahoo, Bing) for driving search traffic
   - **Data flow:** Exfiltration endpoints where intercepted queries are sent for analysis, profiling, or resale
   - **Affiliate fraud:** Addition of affiliate parameters to search results or product links
   [4810cf5f2ac3180a]

7. **Check for theoretical phishing or malware redirect capability.** While the documented campaign only proxied queries to legitimate search engines, the infrastructure could theoretically redirect searches to phishing or malware pages. Review extension code for conditional redirect logic based on query content, user geography, or time-based triggers. [4810cf5f2ac3180a]

8. **Attribute and cluster the campaign.** Look for:
   - Shared Chrome Web Store developer accounts across the extension set
   - Common proxy infrastructure (IP ranges, ASNs, certificate patterns)
   - Shared ad campaign infrastructure (landing page domains, ad creatives, affiliate IDs)
   - Code similarity (shared libraries, obfuscation techniques, variable naming)
   - Timeline overlap in extension publication dates and ad campaign timing
   [4810cf5f2ac3180a]

## Detection ideas
- Flag browser extensions that request `search` or `searchProvider` permissions in manifest and modify `chrome.search` or default search engine settings. [4810cf5f2ac3180a]
- Alert on extensions establishing network connections to non-standard search endpoints before forwarding to known search engines like Yahoo/Bing. [4810cf5f2ac3180a]
- Detect extensions that are unlisted in Chrome Web Store but show install counts (accessible only via direct links). [4810cf5f2ac3180a]
- Monitor for extensions with themes like PDF converter, manual finder, AI search, or safe search in metadata, especially when combined with search permissions. [4810cf5f2ac3180a]
- Hunt for search queries tagged with unique identifiers in URL parameters (e.g., `uid=`, `sid=`, `tracking_id=`) that enable cross-session user profiling. [4810cf5f2ac3180a]
- Correlate recent extension installations (especially those promoted via ads) with user reports of search behavior changes. [4810cf5f2ac3180a]
- Detect sudden install spikes or unlisted entries in PDF converter, manual finder, AI search, and safe search categories. [4810cf5f2ac3180a]

## Response checks
- Immediately remove the malicious extension from all affected browsers.
- Review Chrome Web Store developer accounts and report suspicious extensions to Google.
- Rotate any credentials or session tokens that may have been exposed via search queries (e.g., queries containing authentication tokens, API keys).
- Monitor for follow-on malicious activity using stolen search query data (targeted phishing, social engineering).
- Block operator-controlled proxy server domains and IPs at network perimeter or DNS level.
- Educate users about risks of installing extensions promoted via ads and importance of reviewing extension permissions before installation.

## Pitfalls
- **Absence of chrome://extensions warning does not confirm safety.** Extensions may hide control notices or delay showing them until after initial setup. Require manual inspection of installed extensions and search settings. [4810cf5f2ac3180a]
- **Unlisted Chrome Web Store entries bypass store search visibility while maintaining legitimacy appearance.** Do not assume all malicious extensions are discoverable via store search; track direct-link distribution via ads. [4810cf5f2ac3180a]
- **Decade-long campaigns with hundreds of extensions suggest professional operation with sustained infrastructure investment.** Look for automation in extension generation, submission, and ad campaign management, not just individual extension analysis. [4810cf5f2ac3180a]
- **Search hijacking earns dual revenue: referral payments from legitimate search engines AND data monetization from query interception.** Track both the financial flow and data exfiltration endpoints; do not assume profit motive is only referral fraud. [4810cf5f2ac3180a]
- **Unique identifier tagging in hijacked queries enables cross-session user profiling.** Queries may contain sensitive health, financial, and personal information; treat intercepted search data as high-value intelligence for attackers. [4810cf5f2ac3180a]
- **Shared developer accounts across extensions are a pivotable clustering artifact.** When analyzing campaign scope, check for shared accounts explicitly, not just code similarity. [4810cf5f2ac3180a]
- **Extensions themed as PDF converters, manual finders, AI search, and safe search tools are high-value social engineering lures.** Monitor these categories specifically for anomalies rather than treating all extension categories equally. [4810cf5f2ac3180a]

## Open questions
- What are the specific operator-controlled proxy server domains and IPs used for search hijacking? [4810cf5f2ac3180a]
- What is the identity or clustering of the operators behind this decade-long campaign? [4810cf5f2ac3180a]
- What revenue did operators earn from referral payments over the campaign lifetime? [4810cf5f2ac3180a]
- Were any of the 319 extensions clustered by code similarity, shared infrastructure, or developer accounts? [4810cf5f2ac3180a]
- Did Chrome Web Store's unlisted feature policy change during this campaign, and did that impact distribution? [4810cf5f2ac3180a]
- What specific Chrome API permissions and manifest entries distinguish malicious search hijackers from legitimate extensions? [4810cf5f2ac3180a]
- Did any extensions later activate the phishing/malware redirect capability Socket identified as theoretically possible? [4810cf5f2ac3180a]
- How were the extensions submitted to avoid detection during Chrome Web Store review? [4810cf5f2ac3180a]
- What unique identifier scheme was used to track users across searches? [4810cf5f2ac3180a]

## Sources
- 4810cf5f2ac3180a-threat: https://www.malwarebytes.com/blog/news/2026/10/fake-pdf-and-search-tools-hijacked-searches-for-13-4-million-chrome-users
