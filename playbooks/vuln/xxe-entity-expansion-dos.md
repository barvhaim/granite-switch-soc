---
agent: vuln
version: 1
updated: '2026-12-15'
last_confirmed: '2026-12-15'
sources: 1
claims: 35
single_source_claims: 20
uncited_claims: 15
confidence: low
from_proposal: 20261122-080920.json
---

# XML Entity Expansion DoS (Billion Laugh Attack)

## When it applies
- Auditing XML parsers in web applications, especially those accepting user-uploaded XML or importing XML-based data formats
- Testing legacy or "classic" features in modern applications that may use older XML parsing libraries
- Investigating XML import/gadget/template functionality in content management systems, collaboration tools, and document processors
- Reviewing Apache Shindig implementations or other XML gadget/widget frameworks

## Root cause in one sentence
XML parsers process user-supplied documents without enforcing limits on entity expansion, allowing recursive entity definitions to multiply memory consumption exponentially and cause denial of service.

## How it was found
Researcher discovered Google Sites' "Classic Sites" feature through manual reconnaissance of the web UI, then performed source code audit of the Apache Shindig open-source backend to understand its protections. Testing with a classic Billion Laugh payload confirmed the lack of entity expansion limits, crashing the containerized environment with a single request. [a04da6a2723a8417-vuln]

## Trust boundaries
- **User-supplied XML → Server-side parser**: Any endpoint accepting XML uploads, imports, or gadget definitions without entity expansion limits
- **Legacy/classic features → Modern security controls**: Older code paths may predate entity expansion mitigations added in newer parser versions

## Investigation path
1. **Identify XML input surfaces**: Find all endpoints that accept XML data: file uploads, gadget/widget imports, template imports, API endpoints with XML payloads, RSS/Atom feed parsers, SOAP services. [a04da6a2723a8417-vuln]
2. **Prioritize legacy and "classic" features**: Search the UI for labels like 'Classic', 'Legacy', 'Old Version', or 'Archived'—these signal older code paths that may predate modern security mitigations and are prime audit targets. [a04da6a2723a8417-vuln]
3. **Determine the XML parser library and version**: For open-source components (Apache Shindig, Xerces, libxml2, JAXP), review the source code to understand default entity expansion settings. For Java parsers, check if JAXP properties like `entityExpansionLimit`, `entityReplacementLimit`, and `maxOccur` are explicitly set. [a04da6a2723a8417-vuln]
4. **Check for entity expansion limits**: Look for parser configuration that sets safe limits (Java 1.7_45+ defaults to 64,000 entity expansions). If limits are not explicitly set or if the application runs on older JRE versions, the parser may be vulnerable. [a04da6a2723a8417-vuln]
5. **Test with classic Billion Laugh payload**: After requesting permission for DoS testing, submit a standard recursive entity definition payload. Example:
   ```xml
   <?xml version="1.0"?>
   <!DOCTYPE lolz [
     <!ENTITY lol "lol">
     <!ENTITY lol2 "&lol;&lol;&lol;&lol;&lol;&lol;&lol;&lol;&lol;&lol;">
     <!ENTITY lol3 "&lol2;&lol2;&lol2;&lol2;&lol2;&lol2;&lol2;&lol2;&lol2;&lol2;">
     <!-- ... continue nesting ... -->
   ]>
   <root>&lol9;</root>
   ```
   Observe whether the parser crashes, times out, or returns an error indicating expansion limit exceeded. [a04da6a2723a8417-vuln]
6. **Distinguish from other XML attack classes**: Verify that the parser blocks XXE exfiltration (SYSTEM entities) and SSRF (external entity resolution) separately. Entity expansion DoS can exist even when other XXE mitigations are in place. [a04da6a2723a8417-vuln]
7. **Observe post-mitigation behavior**: After fixes are applied, check error messages for entity expansion limit enforcement. Java parsers typically log 'JAXP00010001: The parser has encountered more than N entity expansions' when the limit is enforced. [a04da6a2723a8417-vuln]

## Variant hypotheses
- **Other Apache Shindig deployments**: If Google Sites had this vulnerability, check other products using Apache Shindig (now archived) for the same missing configuration. [a04da6a2723a8417-vuln]
- **Legacy features in modern applications**: When auditing web applications, actively search for 'Classic', 'Legacy', 'Old Version', or 'Archived' features—these often use older code paths with weaker defenses. [a04da6a2723a8417-vuln]
- **Pre-1.7_45 Java environments**: Java versions before 1.7_45 do not set entityExpansionLimit by default. Applications running on old JREs or with custom parser configurations that override defaults are high-risk. [a04da6a2723a8417-vuln]
- **Custom XML parser configurations**: Even modern parsers can be misconfigured to disable entity expansion limits. Grep for parser initialization code that sets limits to -1, 0, or Integer.MAX_VALUE. [a04da6a2723a8417-vuln]
- **Other structured data parsers**: YAML, JSON, and other formats can have similar expansion vulnerabilities (YAML anchors, JSON deeply nested structures). Test for resource exhaustion in all recursive data structure parsers.

## Exploitation
Classic Billion Laugh payload with 9 levels of nesting and 10x expansion per level creates 10^9 entity expansions from a small input document. Without limits, this exhausts memory or CPU and crashes the parser. Single-request crash makes this practical for denial of service. [a04da6a2723a8417-vuln]

## Detection ideas
- Monitor XML parsing for entity expansion counts exceeding safe thresholds (e.g., > 64,000 expansions). Enforce JAXP entityExpansionLimit property and reject documents that trigger parser exceptions like 'JAXP00010001: The parser has encountered more than N entity expansions'. [a04da6a2723a8417-vuln]
- Alert on XML documents with deeply nested entity definitions (>5 levels) or high branching factors (>10 entities per level).
- Track parser resource consumption (CPU, memory) during XML processing and flag anomalous spikes from small input documents.
- Log all XML parsing errors and correlate with request size—small payloads causing out-of-memory errors indicate expansion attacks.

## Pitfalls
- **Don't assume SSRF/XXE mitigations also block expansion DoS**: These are separate vulnerability classes requiring different mitigations. A parser can block external entity resolution but still allow unbounded expansion. [a04da6a2723a8417-vuln]
- **Always request permission before DoS testing**: Entity expansion attacks can crash production services. Even if the program accepts DoS findings, test against isolated environments or request explicit approval. [a04da6a2723a8417-vuln]
- **Single-request crashes are still valuable**: Even in containerized or rate-limited environments, a DoS vulnerability that crashes the service with one request can be rewarded if it affects critical infrastructure. [a04da6a2723a8417-vuln]
- **Check actual parser behavior, not just version**: Defaults can be overridden by application configuration. Even if the JRE version should enforce limits, test to confirm the application didn't disable them. [a04da6a2723a8417-vuln]

## Takeaways
- When auditing XML parsers, differentiate between exfiltration-class bugs (XXE with SYSTEM entities), SSRF (external entity resolution), and expansion-based DoS (recursive entity definitions). Each requires different mitigations and testing approaches. [a04da6a2723a8417-vuln]
- To find Billion Laugh variants in Java XML parsers, check whether JAXP properties like entityExpansionLimit, entityReplacementLimit, and maxOccur are explicitly set. Pre-1.7_45 JREs and custom parser configurations may lack safe defaults. [a04da6a2723a8417-vuln]
- Legacy or 'classic' features in modern web applications are high-value targets for entity expansion DoS—they often use older code paths with weaker defenses and may lack recent security mitigations. [a04da6a2723a8417-vuln]
- When you find XML import/upload functionality, check for entity expansion limits even if SSRF and exfiltration are blocked. Source code review of open-source components can reveal which attack classes are mitigated and which are not. [a04da6a2723a8417-vuln]
- DoS findings can still be rewarded if they affect critical infrastructure or demonstrate a single-request crash. Impact context matters more than vulnerability class. [a04da6a2723a8417-vuln]

## Open questions
- Why wasn't the entityExpansionLimit enforced by default in Google's Apache Shindig deployment? Was it running a pre-1.7_45 JRE or was the limit explicitly overridden?
- Do other XML import features in Google properties use similar configurations?
- What was the actual resource exhaustion behavior—memory, CPU, or both?
- How did containerization prevent the DoS from affecting other users or services?

## Sources
- a04da6a2723a8417-vuln: https://blog.intothesymmetry.com/2018/12/billion-laugh-attack-in.html (Google Sites Classic Sites feature, Apache Shindig XML gadget import, Billion Laugh Attack, missing entityExpansionLimit, single-request crash, fixed with 64,000 entity limit)
