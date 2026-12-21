---
agent: hunter
version: 1
updated: '2026-12-15'
last_confirmed: '2026-12-15'
sources: 3
claims: 32
single_source_claims: 27
uncited_claims: 2
confidence: medium
from_proposal: 20261206-084257.json
---

# Code execution on opening an untrusted project in an IDE or cloud shell (binary planting, language-server eval, plugin traversal, PATH hijack)

## When it applies
- Opening a project with no explicit build step causes code execution, because the IDE's initialisation chain (build wrapper, language server, plugin loader) treats project files as trusted [d7a5339b14d76d03][e4bda71370836d8c].
- Examples:
  - Android Studio downloads the Gradle 2.6 distribution named in `gradle-wrapper.properties`. Its `plexus-interpolation-1.14.jar` runs `exec("cmd.exe /c set")` with a relative path, and java.exe's working directory is the project root, so a planted `cmd.exe` there executes [d7a5339b14d76d03].
  - Cloud Shell "Open in Cloud Shell" URLs clone a repo and open files. Solargraph evaluates `.gemspec` files, TSServer loads `tsconfig.json` plugins with `../` traversal, and Cloud Run Button puts `~/gopath/bin` first in PATH [e4bda71370836d8c].
- Vendors may decline to fix (Google: opening untrusted projects is inherently unsafe), so the exposure persists [d7a5339b14d76d03].
- Relevant whenever developers open outside code. Interview "assignments" are one delivery route; see playbooks/fake-recruitment-trojanized-dev-tools.md (link is my inference, not from these cards).

## Triage signals
- A Windows system binary (cmd.exe, powershell.exe) in a project directory, possibly hidden with file attributes [d7a5339b14d76d03].
- `gradle-wrapper.properties` pointing at an old distribution or a non-standard `distributionUrl` [d7a5339b14d76d03].
- An IDE JVM (java.exe with gradle on the command line, under studio64.exe) spawning cmd.exe from outside System32/SysWOW64 [d7a5339b14d76d03].
- A cloned repo containing a `.gemspec` with code, `tsconfig.json` plugins with `../`, thousands of near-identical plugin entries (to guess the username in the path), or binaries landing in a PATH directory [e4bda71370836d8c].
- Cloud CLI/SDK calls or metadata access seconds after a clone. Cloud shells are pre-authenticated, so code execution means immediate credential theft [e4bda71370836d8c].
- WebSocket messages to Theia asking for a terminal or pty when the terminal is meant to be disabled [723c134a29c17288].

## Investigation path (research or exposure)
1. **Map what runs on open.** Wrapper download/extract, language-server start, plugin/config loading, and which URL parameters (`cloudshell_git_repo`, `cloudshell_open_in_editor`) control it [d7a5339b14d76d03][e4bda71370836d8c].
2. **Fingerprint the components.** Process list and filesystem, e.g. Cloud Shell editor = Eclipse Theia plus extension language servers [e4bda71370836d8c].
3. **Statically analyse the distribution.** List the JARs in `lib/plugins` of the downloaded Gradle ZIP and pull their sources from Maven Central. Grep for `exec(` / `Runtime.exec` / `ProcessBuilder` with non-absolute binaries (e.g. `OperatingSystemUtils.java`) [d7a5339b14d76d03].
4. **Audit the language servers' source** for eval of project files (gemspec, setup.py) and unsanitised plugin names. Check the docs for config-driven plugin loading [e4bda71370836d8c].
5. **Check working directory and PATH.** Use Process Explorer to see the child JVM's cwd. Print PATH and note any user-writable directory that comes first [d7a5339b14d76d03][e4bda71370836d8c].
6. **Check the timing of safety checks.** Cloud Run Button's `hasSubDirsInPATH` ran *after* the clone and crashed, leaving files on disk (TOCTOU), so the next shell ran the planted binary [e4bda71370836d8c].
7. **Confirm with a plant.** Place a benign cmd.exe or binary in the project root or PATH directory, open the project, and observe execution [d7a5339b14d76d03].
8. **List adjacent loaders for variants:** VS Code workspace extensions, Maven/Gradle plugins, ESLint configs, npm install scripts, git hooks [e4bda71370836d8c].

## Detection ideas
- **Sigma: IDE Gradle JVM spawns a non-system cmd.exe (reconstructed)**. Low FP. To reduce noise from unrelated builds, also require studio64.exe in the ancestry. Breaks if the planted binary uses a different name the JAR calls, so generalise to any child image named like a System32 binary but outside System32 [d7a5339b14d76d03].
```sigma
title: Gradle JVM Executes cmd.exe From Non-System Path
status: experimental
logsource: {category: process_creation, product: windows}
detection:
  selection_parent:
    ParentImage|endswith: '\java.exe'
    ParentCommandLine|contains: 'gradle'
  selection_child:
    Image|endswith: ['\cmd.exe','\powershell.exe']
  filter:
    Image|startswith: ['C:\Windows\System32\','C:\Windows\SysWOW64\']
  condition: selection_parent and selection_child and not filter
falsepositives: [Build scripts that copy system binaries (rare)]
level: high
```
- **Cheap file sweep (one data source, yes/no answer)**: cmd.exe/powershell.exe/bash outside system directories in directories that also contain `gradle-wrapper.properties`, `.idea` or `build.gradle` [d7a5339b14d76d03].
- **Wrapper drift**: `gradle-wrapper.properties` changed after project creation, `distributionUrl` not on services.gradle.org, or a Gradle version <3.0. Enforce `distributionSha256Sum` [d7a5339b14d76d03].
- **Cloud IDE delivery**: links in mail/chat with `cloudshell_git_repo` plus `cloudshell_open_in_editor` targeting `.gemspec`, `tsconfig.json` or gopath. Noisy, so baseline your organisation's repos [e4bda71370836d8c].
- **Plugin traversal**: `tsconfig.json` whose `plugins` contain `../`, or a tsserver command line containing `plugin` and `../`. Breaks if loading happens in-process [e4bda71370836d8c].
- **PATH-directory writes**: git creating files under `~/gopath/bin`, `~/bin` or `~/.local/bin` [e4bda71370836d8c].
- **Post-exploitation**: gcloud/aws/az or metadata-service calls from IDE/language-server descendants within about 60 s of a clone [e4bda71370836d8c].
- **Hidden terminal**: Theia WebSocket messages with `createTerminal` / `spawn` / `pty` where the terminal feature is disabled. Needs WebSocket payload logging [723c134a29c17288].

## Pitfalls
- No build or debug click is needed. "The user only opened it" is not exculpatory [d7a5339b14d76d03].
- Application allow-listing that trusts java.exe misses this. Detect on binary location and lineage [d7a5339b14d76d03].
- Unknown: whether other Gradle versions or JetBrains IDEs are affected. Test before scoping [d7a5339b14d76d03].
- Crashed security checks can still leave payloads on disk. Inspect after a failed check [e4bda71370836d8c].

## Sources
- d7a5339b14d76d03-hunter: https://seclists.org/fulldisclosure/2020/Dec/43
- e4bda71370836d8c-hunter: https://blog.daviddworken.com/posts/cloud-shell-bugs-explained/
- 723c134a29c17288-hunter: https://ψ.fun/i/yvpMj
