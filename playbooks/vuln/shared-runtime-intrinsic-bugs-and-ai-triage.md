---
agent: vuln
version: 1
updated: '2026-12-15'
last_confirmed: '2026-12-15'
sources: 4
claims: 20
single_source_claims: 18
uncited_claims: 1
confidence: medium
from_proposal: 20261129-130554.json
---

# Shared-runtime intrinsic bugs (blast radius) and AI-assisted discovery workflow

## When it applies
- A bug sits in a runtime library used by many unrelated apps (JDK, PHP core), especially in hardware-specific fast paths. [fca3dc2fb77689c7-vuln, 623b51c78d99d437-vuln]
- You plan an AI-assisted audit of a large C/C++ or binary codebase. [83d5f53cdd7d78ea-vuln]
- Related: playbooks/ai-assisted-vulnerability-discovery.md.

## Java4Shell (CVE-2026-114938)
- Memory corruption in OpenJDK's AVX-512 VBMI Base64 decode intrinsic. The trigger is 64 `A` + `=` on 17.0.6+, or 128 `A` on older versions. It is only reachable on CPUs with VBMI. [fca3dc2fb77689c7-vuln]
- Found with OpenAI Codex auditing OpenJDK in about 1 hour. Initial exploit took about 2 hours and under $200 in AI cost. [fca3dc2fb77689c7-vuln]
- Reported unauthenticated RCE on default Jenkins, Jira, Confluence, Keycloak, Artifactory and PingFederate, and authenticated RCE on Kafka, Solr, Elasticsearch, Gerrit and Spinnaker. [fca3dc2fb77689c7-vuln]
- Workarounds: `-XX:-UseBASE64Intrinsics` or `-XX:UseAVX=2`. [fca3dc2fb77689c7-vuln]

## Investigation path
1. **Audit intrinsics/SIMD stubs**: compare the vector path's length and tail handling against the scalar path. Probe block boundaries (64/128-byte multiples, padding) with repeated characters. [fca3dc2fb77689c7-vuln]
2. **Find the disable flags** (`-XX:-Use*Intrinsics`) and diff behaviour with and without them as an oracle. [fca3dc2fb77689c7-vuln]
3. **Confirm the hardware precondition** (CPU feature flags) in your lab and in target fleets. [fca3dc2fb77689c7-vuln]
4. **Exploitation is per application**: for each target, find a pre-auth path where attacker Base64 reaches `java.util.Base64` (auth headers such as Basic/JWT/SAML, request bodies, uploads). Catalogue all apps on the runtime rather than stopping at the first few. [fca3dc2fb77689c7-vuln]
5. **Bulletins with only bug classes** (e.g. Chrome 157 with five critical UAFs, no CVEs or components) are patch notices. Wait for CVEs and commits before variant work. [94916f59b5481782-vuln]

## AI-assisted discovery workflow
- Forescout harness on 10 TCP/IP stacks: about 10 hours of AI analysis plus 80 hours of manual validation, giving 99 vulnerabilities (66 zero-days), vs an estimated 9 months. Cost was about $935 (about $2.58 per finding). Binary analysis was about 6x the cost of source. Budget roughly 8:1 validation to AI time. [83d5f53cdd7d78ea-vuln]
- Point the harness at parsers and protocol code that are hard to fuzz. Run it across many codebases at once. [83d5f53cdd7d78ea-vuln]
- Use LLMs for exploit adaptation as well as discovery: feed failures back in a test/debug loop to port exploits across versions and layouts (PHP2Shell). Re-rate "too complex to exploit" bugs accordingly. [623b51c78d99d437-vuln]
- Every AI candidate needs reproduction before it counts. [83d5f53cdd7d78ea-vuln]

## Variant hypotheses
- Other AVX-512 intrinsics in HotSpot (encoders, string/array, crypto stubs) and in other runtimes (.NET, Go assembly, simdjson-style parsers). [fca3dc2fb77689c7-vuln]

## Detection ideas
- Base64 inputs of long `A` runs followed by `=` in headers or bodies, paired with JVM crashes on VBMI hosts. Expect false positives. [fca3dc2fb77689c7-vuln]

## Pitfalls
- Java4Shell details come from one news source. The corruption primitive isn't published. [fca3dc2fb77689c7-vuln]
- Forescout didn't name its models, prompts or false-positive rate (one source). [83d5f53cdd7d78ea-vuln]

## Sources
- fca3dc2fb77689c7-vuln: https://www.bleepingcomputer.com/news/security/critical-java4shell-flaw-allows-rce-attacks-on-major-java-applications/
- 83d5f53cdd7d78ea-vuln: https://www.infosecurity-magazine.com/news/ai-cut-vulnerability-discover-nine/
- 623b51c78d99d437-vuln: https://www.wiz.io/blog/php2shell-php-rce
- 94916f59b5481782-vuln: https://www.malwarebytes.com/blog/bugs/2026/11/google-pushes-second-chrome-update-this-week
