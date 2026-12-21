---
agent: hunter
version: 1
updated: '2026-12-15'
last_confirmed: '2026-12-15'
sources: 1
claims: 33
single_source_claims: 33
uncited_claims: 0
confidence: low
from_proposal: 20261212-051337.json
---

# JVM memory corruption and runtime optimization vulnerabilities (HotSpot, AVX-512, SIMD)

## When it applies
- Memory corruption vulnerabilities in Java Virtual Machine (HotSpot) runtime optimizations, particularly SIMD-accelerated encoders/decoders (Base64, hex, URL, UTF-8) on specific CPU architectures [9f285f4a2afb5833].
- Vulnerabilities requiring both software version (Java 17/21/25/27, Java 8 Performance Pack) and hardware capability (AVX-512 VBMI on x86-64) to be exploitable [9f285f4a2afb5833].
- Out-of-bounds heap writes in JVM interpreter/runtime heap enabling object corruption, type confusion, or data leakage even when RCE is unreliable [9f285f4a2afb5833].
- Post-exploitation activity following JVM compromise: web shell deployment, suspicious child processes from Java parent, unusual file writes to application directories [9f285f4a2afb5833].

## Triage signals
- Oracle or OpenJDK security advisory for HotSpot memory corruption, especially in optimized code paths (AVX-512, AVX2, NEON) for encoders/decoders [9f285f4a2afb5833].
- JVM crash logs (hs_err_pid*.log) appearing on systems running internet-facing Java services, particularly with stack traces showing Base64, encoding, or SIMD-related functions [9f285f4a2afb5833].
- Java processes (Tomcat, Spring, WebLogic, JBoss, custom apps) spawning unexpected child processes: cmd.exe, powershell.exe, bash, sh, curl, wget, or system utilities [9f285f4a2afb5833].
- Java processes writing files to web application directories (webapps/, ROOT/, public_html/) with suspicious extensions (.jsp, .jspx, .war) or web shell signatures [9f285f4a2afb5833].
- Processes running Java runtimes with version strings matching vulnerable ranges (17.0.6-17.0.21, 21.0.0-21.0.13, 25.0.0-25.0.5, 27.0.0-27.0.1, Oracle Java 8 Performance Pack) on hardware supporting AVX-512 VBMI (Intel Ice Lake+, AMD Zen 4+) [9f285f4a2afb5833].

## Investigation path
1. **Review Oracle and OpenJDK security advisories** → Vulnerability details and exploitability assessment *(via Vendor security bulletins, CVE databases)* → For CVE-2026-114938: affects HotSpot's AVX-512-optimized Base64 decoding routine on x86-64 with AVX-512 VBMI; out-of-bounds heap write of up to 62 bytes; DoS most likely, RCE theoretical [9f285f4a2afb5833].
2. **Map affected Java versions and hardware requirements** → Two-stage exposure assessment *(via Version inventory, CPU feature detection)* → First confirm hardware supports required CPU features (AVX-512 VBMI via lscpu/WMI); then check Java versions on only those systems. Affects Java 17.0.6-17.0.21, 21.0.0-21.0.13, 25.0.0-25.0.5, 27.0.0-27.0.1, Oracle Java 8 Performance Pack [9f285f4a2afb5833].
3. **Identify common entry points for attacker-supplied data** → Attack surface analysis *(via Application architecture review, code analysis)* → Common pre-authentication entry points for Base64 data: HTTP Basic auth headers, JWTs in Authorization headers, SAML assertions, file uploads, binary API payloads. These process attacker data before authentication [9f285f4a2afb5833].
4. **Deploy sensor-based detection for vulnerable Java runtimes** → EDR-based exposure hunting *(via Falcon Exposure Management, EDR telemetry)* → Implement checks for standard package installs (rpm, dpkg) across Windows/Linux/macOS, plus enhanced checks for custom installs on Windows (7.40+ sensor checks filesystem) and running processes on Linux (7.31+ sensor checks process command lines for version strings) [9f285f4a2afb5833].
5. **Hunt for JVM crash logs near web services** → Crash dump analysis *(via Filesystem search, log aggregation)* → Search for hs_err_pid*.log files modified in last 7 days on systems running web-accessible Java services. Stack traces may reveal exploitation attempts even when RCE fails [9f285f4a2afb5833].
6. **Post-exploitation process lineage investigation** → Suspicious Java child process analysis *(via EDR process telemetry, Sysmon, auditd)* → When Java process spawns shells or system utilities, correlate with application baseline. Check parent process command line for application server name (tomcat, spring, weblogic, jboss). Legitimate child processes are rare; web shells spawn cmd/powershell/bash [9f285f4a2afb5833].
7. **Web shell artifact hunt** → File write correlation with Java processes *(via EDR file events, auditd, inotify)* → Hunt for Java processes writing to web application directories. Cross-reference file contents for web shell signatures: Runtime.getRuntime().exec(), ProcessBuilder, reflection-based execution in JSP/JSPX files [9f285f4a2afb5833].
8. **Container and image-based deployment verification** → Container image vulnerability scanning *(via Kubernetes API, Docker registry scanning, Falcon Cloud Security)* → For containerized Java apps, query orchestration platforms for images based on vulnerable Java base images still running after patch date. Image rebuild and redeployment required, not just base image updates [9f285f4a2afb5833].
9. **Runtime restart verification** → Long-running process uptime audit *(via Process start time queries, uptime metrics)* → Vulnerability patching verification for JVMs requires process restarts, not just file updates. Hunt for Java processes with days+ uptime on systems where Java packages were updated. Unpatched instances remain vulnerable [9f285f4a2afb5833].

## Detection ideas
- **Java spawning suspicious child processes (heuristic, from card)**: Will produce false positives on build systems, DevOps tooling, and legitimate Java applications that invoke system commands. Baseline expected child processes per application first. Post-exploitation IOA [9f285f4a2afb5833].
```heuristic
Detect suspicious child processes spawned by Java processes: Monitor for Java parent process (java.exe, java, or processes with 'java' in command line) spawning unusual child processes including cmd.exe, powershell.exe, bash, sh, curl, wget, nc, or other system utilities not typical of legitimate Java application behavior. Alert when Java process from application server directory (tomcat, weblogic, jboss, spring-boot) spawns shells or network tools.
```
- **Java process writing web shell files (heuristic, from card)**: False positives on legitimate deployments can be reduced by excluding known deployment tools and timeframes. Requires file write telemetry from EDR. Post-exploitation IOA [9f285f4a2afb5833].
```heuristic
Detect Java process writing web shell files: Monitor Java processes (FileName contains 'java' OR ParentProcessName contains 'tomcat'/'weblogic'/'jboss') writing files to web application directories (webapps/, ROOT/, public_html/, deployments/) with suspicious extensions (.jsp, .jspx, .war) OR containing web shell signatures (Runtime.getRuntime().exec(), ProcessBuilder, reflection-based execution). Filter out msiexec.exe, known deployment tools during change windows.
```
- **Two-stage exposure hunt for vulnerable Java on AVX-512 VBMI hardware (query, from card)**: Requires checking hardware CPU features first, then Java versions. Only flag systems meeting both conditions. Many systems run vulnerable Java versions but lack AVX-512 VBMI hardware, so single-stage version checks produce excessive false positives [9f285f4a2afb5833].
```bash
# Stage 1: Check hardware for AVX-512 VBMI support
# Linux:
lscpu | grep -i avx512_vbmi
# Windows PowerShell:
Get-WmiObject Win32_Processor | Where-Object {$_.Architecture -eq 9} | Select-Object Name, Manufacturer
# Look for: Ice Lake, Cascade Lake-SP (server), or AMD Zen 4

# Stage 2: On systems with AVX-512 VBMI, check Java versions:
# Linux:
java -version 2>&1 | head -n 1
rpm -qa | grep -E '(java|jdk|jre)' | grep -E '(17\.0\.(6|7|8|9|10|11|12|13|14|15|16|17|18|19|20|21))|(21\.0\.(0|1|2|3|4|5|6|7|8|9|10|11|12|13))|(25\.0\.[0-5])|(27\.0\.[0-1])'
dpkg -l | grep -E '(java|jdk|jre)' | grep -E '(17\.0\.(6|7|8|9|10|11|12|13|14|15|16|17|18|19|20|21))|(21\.0\.(0|1|2|3|4|5|6|7|8|9|10|11|12|13))|(25\.0\.[0-5])|(27\.0\.[0-1])'

# Windows: Find Java installations:
Get-ChildItem -Path 'C:\\Program Files\\Java', 'C:\\Program Files (x86)\\Java' -Recurse -Filter 'release' -ErrorAction SilentlyContinue | Get-Content | Select-String 'JAVA_VERSION'
```
- **JVM crash hunt following Base64 processing (query, from card)**: Hunt for hs_err crash logs with Base64-related stack traces. High false positive rate without correlation with Base64 processing timing. Use as investigative lead when other indicators present [9f285f4a2afb5833].
```bash
# Linux/Unix - search for hs_err crash logs
find / -name 'hs_err_pid*.log' -mtime -7 -exec grep -l -E '(java.util.Base64|Base64\.Decoder|AVX512)' {} \;

# Check crash logs near web service directories:
find /opt /var/www /usr/local -name 'hs_err_pid*.log' -mtime -7 -ls
```
- **JVM crash correlation with process exit (KQL, reconstructed)**: Correlate Java process crashes with non-zero exit codes on application servers. Filter to web-facing services [9f285f4a2afb5833].
```kql
DeviceProcessEvents
| where Timestamp > ago(7d)
| where ProcessCommandLine contains "java"
| where ActionType == "ProcessTerminated" 
| where ProcessExitCode != 0
| where ProcessCommandLine has_any ("tomcat", "spring", "weblogic", "jboss", "catalina")
| project Timestamp, DeviceName, ProcessCommandLine, ProcessExitCode, AccountName
```
- **Custom Java runtime detection via filesystem search (query, reconstructed)**: Hunt for bundled/custom Java runtimes missed by package manager queries. Search filesystem for 'release' files containing version strings [9f285f4a2afb5833].
```bash
# Find custom Java installs by searching for release files
find / -type f -name 'release' 2>/dev/null | xargs grep -l 'JAVA_VERSION' | while read f; do
  dir=$(dirname "$f")
  grep 'JAVA_VERSION' "$f"
  echo "Location: $dir"
done
```

## Pitfalls
- For JVM vulnerability exposure hunting, always check hardware prerequisites first (CPU features like AVX-512 VBMI) before flagging software versions; a two-stage hunt reduces false positives and prioritizes real risk. Many systems run Java 17/21 but lack AVX-512 VBMI hardware, making them not vulnerable to CVE-2026-114938 [9f285f4a2afb5833].
- When hunting for memory corruption exploitation in JVMs, look for hs_err_pid*.log crash files near web-accessible Java services; these contain stack traces that may reveal exploitation attempts even when RCE fails. Crashes alone don't confirm exploitation, but are investigative leads [9f285f4a2afb5833].
- Runtime vulnerabilities in shared components (JVM, .NET CLR, V8) expose applications even with perfect application code; hunt by identifying processes using the vulnerable runtime, not by application vulnerability scans. DAST/SAST won't catch runtime bugs [9f285f4a2afb5833].
- Post-exploitation detection for compromised Java services: monitor Java parent processes spawning cmd/powershell/bash, writing to webapps directories, or making unusual network connections; baseline legitimate behavior first (build systems, deployment tools spawn child processes legitimately) [9f285f4a2afb5833].
- Vulnerability patching verification for JVMs requires process restarts, not just file updates; hunt for long-running Java processes (days+ uptime) on patched systems to find unprotected instances. Process uptime > package update timestamp = still vulnerable [9f285f4a2afb5833].
- Container-based Java deployments require image rebuild and redeployment, not just base image updates; query container orchestration platforms for images based on vulnerable Java base images still running after patch date. Update to registry ≠ update to running containers [9f285f4a2afb5833].
- EDR-based exposure hunting for custom/bundled Java runtimes: search filesystem for 'release' files in Java directories (contains version strings) and check running process command lines for java -version output. Package manager queries (rpm, dpkg) miss custom installs [9f285f4a2afb5833].
- Runtime optimizations for specific CPU features (AVX-512, AVX2, SIMD, NEON) are high-value audit targets—they skip validation checks and get less scrutiny than main code paths. When hunting for similar bugs, focus on other HotSpot encoders/decoders (hex, URL, UTF-8) with SIMD fast paths [9f285f4a2afb5833].
- Heap overflows ≤64 bytes still deserve high severity when in interpreter/runtime heaps—adjacent object corruption enables type confusion and data leaks even without RCE. Don't dismiss small heap overflows in JVM context; corruption of adjacent Java objects changes behavior [9f285f4a2afb5833].

## Sources
- 9f285f4a2afb5833-hunter: https://www.crowdstrike.com/en-us/blog/crowdstrike-helps-protect-against-java4shell-cve-2026-114938/
