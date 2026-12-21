---
agent: hunter
version: 1
updated: '2026-12-15'
last_confirmed: '2026-12-15'
sources: 1
claims: 35
single_source_claims: 29
uncited_claims: 6
confidence: low
from_proposal: 20261212-022351.json
---

# OpenJDK Base64 Memory Corruption (CVE-2026-114938): Hardware-Specific JVM Exploitation

## When it applies
- Critical memory-corruption vulnerability in OpenJDK's Base64 decoder affecting Java 17 (from 17.0.6+), 21, 25, 27, and Oracle Java 8 performance build (8u511b33-perf) on x86-64 processors with AVX-512 VBMI instruction set [59bef92e74b64468-hunter].
- Requires specific CPU features: Intel Xeon Ice Lake or newer, AMD EPYC/Ryzen Zen 4 or newer. ARM64 architectures not affected [59bef92e74b64468-hunter].
- Affects Java applications processing Base64 input from the network: identity platforms, CI/CD systems, collaboration platforms, artifact-management platforms [59bef92e74b64468-hunter].
- Exploitation enables unauthenticated remote code execution or memory disclosure; unsuccessful attempts crash Java process [59bef92e74b64468-hunter].

## Triage signals
- Java processes running vulnerable versions (Java 17.0.6+, 21, 25, 27, or Oracle 8u511b33-perf) on x86-64 hosts with AVX-512 VBMI support [59bef92e74b64468-hunter].
- Unauthenticated HTTP requests with unusually long Base64-encoded content in Authorization headers, tokens, file uploads, or API JSON bodies [59bef92e74b64468-hunter].
- Java process crashes (OutOfMemoryError, segmentation faults) shortly after processing Base64 input from external sources [59bef92e74b64468-hunter].
- Java clients connecting to untrusted TLS servers and processing Base64-encoded certificate or handshake data [59bef92e74b64468-hunter].
- Absence of mitigation flags (-XX:-UseBASE64Intrinsics or -XX:UseAVX=2) in Java process command lines on vulnerable versions [59bef92e74b64468-hunter].

## Investigation path
1. **Exposure hunting: inventory vulnerable attack surface** → Query asset inventory for Java runtimes *(via Process listings, container base image manifests, JVM version detection)* → Identify Java processes running versions 17.0.6+, 21, 25, 27, or Oracle 8u511b33-perf. Cross-reference with host CPU capabilities (/proc/cpuinfo flag 'avx512_vbmi' on Linux, CPUID checks on Windows). Exclude ARM64 systems entirely. Only Java instances meeting ALL criteria (version range + x86-64 + AVX-512 VBMI) are exploitable [59bef92e74b64468-hunter].
2. **Container runtime inventory** → Check bundled JREs in container images *(via Container image manifests, Dockerfile FROM clauses, running container inspection)* → System-installed `java -version` is insufficient—containerized Java apps bundle runtimes invisibly. Query container registries and running containers for base image Java versions [59bef92e74b64468-hunter].
3. **Mitigation compliance check** → Search for JVM command-line flags *(via Process command-line inspection: ps aux, Get-Process, DeviceProcessEvents)* → Hunt processes without -XX:-UseBASE64Intrinsics or -XX:UseAVX=2 on vulnerable versions as interim exposure metric until patched [59bef92e74b64468-hunter].
4. **Application Base64 input vector enumeration** → Map all Base64 processing entry points per application *(via Application code review, API documentation, WAF logs)* → Base64 is ubiquitous: HTTP Authorization headers (Basic, Bearer tokens), JWT tokens, file upload fields, API JSON request/response bodies, TLS certificate exchange, WebSocket frames, gRPC metadata. Enumerate all vectors, not just obvious HTTP headers, to understand full attack surface [59bef92e74b64468-hunter].
5. **WAF and network telemetry review** → Hunt for suspicious Base64 patterns in HTTP logs *(via WAF logs, proxy logs, HTTP access logs)* → Look for unusually long Base64 strings (>200 characters) in Authorization headers, POST bodies, or query parameters. Baseline legitimate token sizes per application before alerting—generic 'long Base64 string' rules will be noisy without tuning [59bef92e74b64468-hunter].
6. **Failed exploitation indicators** → Analyze Java process crash events *(via Application logs, JVM error logs, system crash dumps)* → Memory corruption attempts may crash Java process before achieving RCE. Look for OutOfMemoryError, segmentation faults (SIGSEGV), or unexpected JVM terminations shortly after Base64 processing. These are failed exploit attempts, not benign errors [59bef92e74b64468-hunter].
7. **Post-compromise forensics (if RCE suspected)** → Trace heap corruption artifacts *(via Memory dumps, heap analysis tools, EDR telemetry)* → Buffer overflow occurs in Base64 decoder's output buffer on Java heap. Working exploits use memory disclosure for ASLR bypass followed by heap corruption for code execution. Check for unexpected memory access patterns, heap spray attempts, or unusual network connections from Java processes [59bef92e74b64468-hunter].
8. **Proof-of-concept download monitoring** → Track internal execution of public PoCs *(via GitHub clone events, javac/java execution sequences, file downloads from exploit-db/GitHub)* → PoC repos appear within hours of CVE disclosure. Monitor for suspicious PoC downloads (GitHub clone + javac/java execution) as secondary indicator of attacker reconnaissance [59bef92e74b64468-hunter].

## Detection ideas
- **heuristic (exposure hunt, high confidence)**: Identifies vulnerable attack surface. Only Java instances meeting ALL criteria (version range + x86-64 + AVX-512 VBMI CPU) are exploitable. Check container runtimes and bundled JREs separately—system java -version is insufficient. Cross-reference with internet-facing status to prioritize [59bef92e74b64468-hunter].
```heuristic
Hunt for Java processes running vulnerable versions (Java 17.0.6+, 21, 25, 27, or Oracle 8u511b33-perf) on x86-64 hosts with AVX-512 VBMI support (Intel Xeon Ice Lake or newer, AMD EPYC/Ryzen Zen 4 or newer). Cross-reference system CPU capabilities (/proc/cpuinfo flag 'avx512_vbmi' on Linux, or CPUID checks) with running Java process versions (ps aux | grep java, then check java -version). Exclude ARM64 systems entirely.
```
- **kql (medium confidence, reconstructed)**: Hunt for Java processes without mitigation flags on x86-64 systems. Does not verify AVX-512 VBMI support or Java version—requires manual triage. Use for initial scoping before deeper inventory [59bef92e74b64468-hunter].
```kql
DeviceProcessEvents
| where ProcessCommandLine has_any ("java", "javaw")
| where ProcessCommandLine !has "-XX:-UseBASE64Intrinsics" and ProcessCommandLine !has "-XX:UseAVX=2"
| join kind=inner (DeviceInfo | where OSPlatform == "Linux" or OSPlatform == "Windows" | where ProcessorArchitecture has "x64") on DeviceId
| project Timestamp, DeviceName, ProcessCommandLine, FileName, FolderPath
| summarize count() by DeviceName, FileName, FolderPath
```
- **sigma (medium confidence, reconstructed)**: Broad detection requiring version and CPU feature correlation for true positives. Baseline all Java processes first, then filter to vulnerable versions on capable hardware [59bef92e74b64468-hunter].
```sigma
title: Java Process Without Base64 Intrinsics Mitigation
status: experimental
description: Detects Java processes running without the -XX:-UseBASE64Intrinsics mitigation flag for CVE-2026-114938
logsource:
  category: process_creation
  product: linux
detection:
  selection:
    Image|endswith:
      - '/java'
      - '/javaw'
  filter:
    CommandLine|contains:
      - '-XX:-UseBASE64Intrinsics'
      - '-XX:UseAVX=2'
  condition: selection and not filter
falsepositives:
  - Patched Java runtimes that do not require mitigation flags
  - Java processes on ARM64 or older x86-64 CPUs without AVX-512 VBMI
level: medium
```
- **suricata (medium confidence, reconstructed)**: Detects unusually long Base64 in Authorization headers with null bytes (possible heap spray). High false-positive risk from legitimate large tokens—tune length threshold per environment. Does not catch non-HTTP vectors (file upload, API JSON bodies) [59bef92e74b64468-hunter].
```suricata
alert http any any -> $HOME_NET any (msg:"Possible Java4Shell CVE-2026-114938 Base64 exploit attempt"; flow:to_server,established; content:"Authorization|3a 20|Basic"; http_header; pcre:"/^[A-Za-z0-9+\/]{200,}={0,2}$/R"; content:"|00|"; fast_pattern; threshold:type limit, track by_src, count 1, seconds 60; reference:cve,2026-114938; classtype:attempted-admin; sid:9000001; rev:1;)
```

## Pitfalls
- For runtime-level vulnerabilities in JVM or similar platforms, standard dependency scanners are blind—hunt by inventorying running process versions and correlating with host hardware capabilities (CPU instruction sets in this case). Container image manifests and running container inspection are required for containerized apps [59bef92e74b64468-hunter].
- Hardware-specific exploits require multi-dimensional hunting: version range AND architecture AND CPU feature flags. Build detection logic that filters on ALL dimensions to reduce false positives, then verify each dimension independently during triage. A Java 21 process on ARM64 is not vulnerable; a Java 17.0.5 process on Ice Lake is not vulnerable; only the intersection is exploitable [59bef92e74b64468-hunter].
- Base64 is ubiquitous in modern protocols (auth headers, JWT, file uploads, TLS cert exchange)—when hunting Base64-related vulns, enumerate all input vectors per application, not just obvious ones like HTTP headers. Java clients connecting to malicious TLS servers are also vulnerable [59bef92e74b64468-hunter].
- JVM command-line flags are observable artifacts for mitigation compliance monitoring—hunt processes without -XX:-UseBASE64Intrinsics or -XX:UseAVX=2 on vulnerable versions as interim exposure metric before patching [59bef92e74b64468-hunter].
- Containerized Java apps bundle runtimes invisibly—extend vulnerability hunts to container image manifests and running container inspection, not just host-installed JDKs. Query container registries for base images with vulnerable Java versions [59bef92e74b64468-hunter].
- For memory corruption in widely-deployed runtimes, WAF rules must be tuned per application's Base64 usage patterns—generic 'long Base64 string' rules will be too noisy; coordinate with app teams to baseline legitimate token sizes first [59bef92e74b64468-hunter].
- Proof-of-concept repos appear within hours of CVE disclosure—monitor internal execution of suspicious PoC downloads (GitHub clone + javac/java execution sequences) as secondary indicator of attacker reconnaissance. Working exploits were developed in 'a few hours' after bug was found [59bef92e74b64468-hunter].
- Heap corruption occurs *before* validation rejection—look for JVM crashes immediately following Base64 processing as failed exploit attempts, not just benign errors. Failed exploitation creates denial-of-service by crashing the Java process [59bef92e74b64468-hunter].

## Sources
- 59bef92e74b64468-hunter: https://www.imperva.com/blog/java4shell-cve-2026-114938-what-you-need-to-know-and-how-imperva-protects-you/