---
agent: vuln
version: 1
updated: '2026-12-15'
last_confirmed: '2026-12-15'
sources: 1
claims: 34
single_source_claims: 25
uncited_claims: 9
confidence: low
from_proposal: 20261128-081410.json
---

# DLL/Binary Hijacking in Build Tool Dependencies (Gradle, Maven, npm)

## When it applies
- Auditing IDE and build-system integrations that automatically download and execute dependencies (gradle-wrapper, maven-wrapper, npm install)
- Investigating remote code execution via malicious project files distributed to developers
- Reviewing Java, Node.js, Python, or other language dependencies for unqualified exec() calls
- Assessing trust boundaries where project-controlled working directories influence dependency execution context

## Root cause pattern
Build tools automatically download and execute dependency JARs/packages when opening or building projects. If a transitive dependency contains an unqualified exec() call (e.g., `Runtime.getRuntime().exec("cmd.exe")` without full path), and the Java/Node/Python process runs from the project directory (attacker-controlled working directory), placing a malicious binary with the same name in the project directory causes it to be executed instead of the system binary. The trust boundary violation: project files should not control which system binaries are executed during dependency resolution or build. [d7a5339b14d76d03-vuln]

## Investigation path
1. **Identify automatic dependency execution paths**: Map where IDEs and build tools automatically download and execute code without explicit user action beyond opening the project. Examples: Android Studio opening a project triggers Gradle wrapper download and execution; VSCode workspace tasks; IntelliJ Maven projects. [d7a5339b14d76d03-vuln]
2. **Trace dependency execution working directories**: For each automatic execution path, determine the working directory of the spawned process. If it's the project directory or any attacker-controllable path, it's a candidate for binary hijacking. [d7a5339b14d76d03-vuln]
3. **Audit transitive dependencies for unqualified exec() calls**: Use source code from Maven Central, npm registry, or PyPI to find exec patterns in libraries. Grep for `Runtime.getRuntime().exec()`, `ProcessBuilder`, `child_process.exec()`, `subprocess.Popen()` with unqualified binary names (no path separators like `/` or `\\`). [d7a5339b14d76d03-vuln]
4. **Prioritize system utility calls in unexpected dependencies**: Libraries that have no business executing system commands (string interpolation, XML parsing, logging) but contain exec() calls to cmd.exe, sh, powershell, rundll32 are high-value targets. Example: plexus-interpolation-1.14.jar (string interpolation library) executing "cmd.exe /c set" to read environment variables. [d7a5339b14d76d03-vuln]
5. **Test with malicious project**: Create a project file (build.gradle with gradle-wrapper.properties, package.json, pom.xml) and place a malicious executable (cmd.exe, sh, powershell.exe) in the project root. Open the project in the IDE and monitor for execution. [d7a5339b14d76d03-vuln]
6. **Check execution timing**: Does the hijacked binary execute immediately on project open, or only during explicit build/run actions? Execution on project open crosses a security boundary users don't expect—opening a file should not execute code. [d7a5339b14d76d03-vuln]

## Exploitation example: Android Studio gradle-wrapper + plexus-interpolation
Android Studio automatically downloads and executes the Gradle distribution specified in `gradle-wrapper.properties` when opening a project. Gradle 2.6 includes `plexus-interpolation-1.14.jar` in its classpath. This JAR contains `OperatingSystemUtils.java` with:
```java
Runtime.getRuntime().exec("cmd.exe /c set");
```
When `java.exe` runs from the project directory (working directory is attacker-controlled), placing `cmd.exe` in the project directory causes it to be executed instead of `C:\\Windows\\System32\\cmd.exe`. The malicious `cmd.exe` executes with developer privileges immediately upon opening the project, before any build or debug actions. [d7a5339b14d76d03-vuln]

## Variant hypotheses
- **Other Gradle versions and plugins**: Check if plexus-interpolation or similar libraries are present in other Gradle versions or in Gradle plugins. [d7a5339b14d76d03-vuln]
- **Maven wrapper and plugins**: Maven uses similar dependency resolution; audit maven-wrapper and Maven plugin JARs for unqualified exec() calls. [d7a5339b14d76d03-vuln]
- **npm scripts and lifecycle hooks**: npm install and npm run-script can execute shell commands from package.json scripts. If npm runs from project directory and scripts contain unqualified binary names, similar hijacking is possible. [d7a5339b14d76d03-vuln]
- **Other JetBrains IDEs**: IntelliJ IDEA, PyCharm, WebStorm use similar project-opening workflows. Check if they automatically execute build tools from project-controlled working directories. [d7a5339b14d76d03-vuln]
- **VSCode workspace tasks**: VSCode can automatically run tasks on workspace open. Check if tasks execute from project directory with attacker-controlled PATH or working directory. [d7a5339b14d76d03-vuln]
- **Eclipse builders**: Eclipse run configurations and builders may execute from project directory. [d7a5339b14d76d03-vuln]

## Detection ideas
- Monitor for executable files (*.exe, *.bat, *.cmd, *.com, sh, bash) in project directories that are not part of legitimate build outputs. Flag projects containing executables in root or unexpected locations before build execution. [d7a5339b14d76d03-vuln]
- Alert on java.exe, node.exe, python.exe spawning system utilities (cmd.exe, powershell.exe, sh) from non-system paths (not in C:\\Windows, /bin, /usr/bin). [d7a5339b14d76d03-vuln]
- Baseline legitimate java.exe child process trees (javac, jar, keytool) to reduce false positives. Alert on deviations like cmd.exe, curl, wget spawned by java.exe from project directories. [d7a5339b14d76d03-vuln]
- Proactively scan developer filesystems for system binaries (cmd.exe, powershell.exe, sh) in workspace/project directories correlated with IDE project files. [d7a5339b14d76d03-vuln]

## Pitfalls
- Don't dismiss this as "opening untrusted code is inherently insecure" if execution happens automatically on project open without explicit build/run actions. Users expect to be able to review project files before executing them. [d7a5339b14d76d03-vuln]
- Code execution from transitive dependencies (dependencies of dependencies) is harder to audit because developers rarely review them. The vulnerable library (plexus-interpolation) is not a direct dependency of the user's project. [d7a5339b14d76d03-vuln]
- Working directory is often overlooked in security reviews. Always check the working directory of spawned processes, not just the executable path. [d7a5339b14d76d03-vuln]

## Takeaways
- When auditing Java code, grep for `Runtime.exec()` and `ProcessBuilder` calls with unqualified binary names (no path separators). Check if the working directory is attacker-controllable. [d7a5339b14d76d03-vuln]
- In dependency/library code, any exec() call is a trust boundary: trace back whether the working directory or PATH can be influenced by user input or project files. [d7a5339b14d76d03-vuln]
- For variant hunting of path-based hijacking: search Maven/npm/PyPI packages for exec calls to system utilities (cmd, sh, powershell, rundll32) without full paths, prioritize packages used in build tools. [d7a5339b14d76d03-vuln]
- IDE and build-system integrations are high-value targets: they run with developer privileges and automatically process project files. Check gradle-wrapper, maven-wrapper, npm scripts, and similar bootstrapping mechanisms. [d7a5339b14d76d03-vuln]
- To find similar bugs: audit all transitive dependencies of build tools, not just the tool itself. Use source code from Maven Central/npm to find exec patterns in libraries that seem unrelated to the main functionality. [d7a5339b14d76d03-vuln]
- Trust boundary: project files (attacker-controlled) should not control which system binaries are executed during dependency resolution. If the working directory for dependency execution is the project directory, place a test binary and verify it's not executed. [d7a5339b14d76d03-vuln]

## Open questions
- Are other versions of Gradle (beyond 2.6) affected by the same plexus-interpolation vulnerability?
- What other JAR dependencies in Gradle or other build systems contain similar unqualified exec() calls?
- Can gradle-wrapper.properties be configured to point to attacker-controlled distribution servers for more sophisticated supply chain attacks?
- Does IntelliJ IDEA or other JetBrains IDEs that use Gradle have the same vulnerability?
- What is the current status of this 0-day—has it been exploited in the wild or patched since disclosure in 2020?

## Sources
- d7a5339b14d76d03-vuln: https://seclists.org/fulldisclosure/2020/Dec/43 (Android Studio RCE via gradle-wrapper downloading Gradle 2.6, plexus-interpolation-1.14.jar unqualified exec("cmd.exe /c set"), Google declined to fix)