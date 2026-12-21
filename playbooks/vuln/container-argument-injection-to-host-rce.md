---
agent: vuln
version: 1
updated: '2026-12-15'
last_confirmed: '2026-12-15'
sources: 1
claims: 74
single_source_claims: 39
uncited_claims: 35
confidence: low
from_proposal: 20261130-092806.json
---

# Container Argument Injection to Host/VM Code Execution

## When it applies
- Auditing containerized services that invoke host or VM binaries with user-supplied input
- Investigating container escape vulnerabilities through shared APIs or filesystems
- Reviewing AI/ML inference tools, developer tooling, or other container-accessible services
- Analyzing Docker extensions, VM-to-host boundaries, and cross-layer sandbox architectures

## Root cause pattern
Containerized services expose REST APIs or sockets that accept user-controlled JSON/config and invoke host or VM processes with parameters derived from that input. When argument parsing uses tokenization (like shellwords.Parse) but no validation/allowlist, attackers inject arbitrary command-line flags. The injected flags exploit file-operation parameters (--log-file, --config, --output) to write attacker-controlled content to predictable paths outside the sandbox, achieving RCE when those paths contain executable assets of higher-privilege components. [818a7b201aa40d45-vuln]

Key conditions:
1. **API reachable from containers**: REST endpoint, Unix socket, or IPC mechanism accessible from default-privilege containers
2. **Argument injection**: User input appended to command-line without flag allowlist or validation
3. **File-operation flags available**: Target binary accepts flags that read/write files (--log-file, --grammar-file, --output, --config)
4. **Cross-boundary write targets**: Sandbox permits writing to executable assets, extensions, or config files of host/VM components
5. **Content control**: Attacker can influence written file contents (via log output, metadata, error messages, or verbose mode)

## Investigation path

### Finding argument injection primitives
1. **Enumerate container-accessible APIs**: Search for REST endpoints, Unix sockets, or IPC mechanisms exposed to containers. Common patterns: model-runner.docker.internal, /run/host-services/*.sock, localhost APIs bound to container-reachable interfaces. [818a7b201aa40d45-vuln]
2. **Trace JSON/config to process invocation**: For each API endpoint that triggers process creation, follow how JSON fields flow to exec/spawn calls. Grep for CreateProcess, exec, spawn, Command.Run, shellwords.Parse. [818a7b201aa40d45-vuln]
3. **Check for unvalidated append operations**: Look for patterns like `args = append(baseArgs, userInput...)` or `cmd := exec.Command(binary, tokenize(userJSON)...)` without allowlist or flag validation. [818a7b201aa40d45-vuln]
4. **Enumerate target binary's flags**: Review the invoked binary's command-line documentation and source code for flags that perform file operations: --log-file, --output, --config, --grammar-file, --chat-template, --plugin, --script. [818a7b201aa40d45-vuln]
5. **Test argument injection**: Craft API requests with injected flags: `{"runtime-flags": "--log-file=/target/path --verbose"}`. Verify that flags reach the process command-line and execute. [818a7b201aa40d45-vuln]

### Mapping sandbox boundaries and write targets
6. **Review sandbox configurations**: For each layer (container, VM, host), identify which filesystem paths are writable:
   - macOS: Check Seatbelt profiles for allowed paths (~/Library/Containers/*, Docker.raw)
   - Windows: Check Job Object constraints (often none beyond DACL)
   - Linux: Check seccomp-bpf, AppArmor, or SELinux policies
   - Docker: Check volume mounts, VirtioFS, 9P shares [818a7b201aa40d45-vuln]
7. **Identify executable asset paths**: Find predictable paths containing executable code, scripts, or config of higher-privilege components:
   - Docker Extensions: `~/Library/Containers/com.docker.docker/Data/vms/0/extensions/*/ui/index.html` (macOS), `%APPDATA%\Docker\extensions\*` (Windows)
   - LaunchAgents: `~/Library/LaunchAgents/*.plist` (macOS)
   - Autostart: `~/.config/autostart/*.desktop` (Linux)
   - Binary paths: `~/.docker/bin/*` where sandbox allows self-overwrite [818a7b201aa40d45-vuln]
8. **Verify cross-boundary access**: Test whether file-write primitive from container/VM can reach identified targets. Check if mounts, shared filesystems, or sandbox rules permit writes. [818a7b201aa40d45-vuln]

### Achieving content control and code execution
9. **Find content-control sinks**: When file-write primitive exists but contents are initially uncontrolled (like log output), search for sinks that allow attacker to influence written data:
   - Metadata injection: Model formats (GGUF general.name), config file key-value pairs
   - Verbose mode: Flags like --verbose that log user-supplied prompts or parameters
   - Error messages: Trigger errors that include user input in output
   - Override flags: --override-kv or similar that inject attacker data into logged metadata [818a7b201aa40d45-vuln]
10. **Craft payload delivery**: Create input (model file, config, prompt) with JavaScript, shell script, or plist XML payload embedded in controlled metadata fields. [818a7b201aa40d45-vuln]
11. **Trigger write to execution target**: Use argument-injection primitive to write payload-containing file to executable asset path (extension index.html, LaunchAgent plist, autostart desktop entry). [818a7b201aa40d45-vuln]
12. **Achieve code execution**: Trigger execution context:
    - Docker Extensions: User opens extension UI → JavaScript with ddClient API access executes
    - LaunchAgents: Next user login
    - Autostart: Next desktop session start
    - Self-replace binary: Next service restart [818a7b201aa40d45-vuln]

### Sandbox escape via parent process delegation (macOS specific)
13. **Audit Mach service access**: For macOS Seatbelt profiles using `(allow default)`, enumerate non-denied Mach services: `sandbox-exec -p <profile> launchctl list`. Check if delegation services like com.apple.launchservicesd are accessible. [818a7b201aa40d45-vuln]
14. **Test binary self-replacement**: If sandbox permits writing to binary's own path, replace it with a script that calls delegation tools (`/usr/bin/open`, `launchctl`). Test whether execution is forwarded to unsandboxed parent (launchd). [818a7b201aa40d45-vuln]

## Variant hypotheses
- **Other container-accessible developer tools**: Check VS Code Server, JetBrains Gateway, GitHub Codespaces agents, language servers (LSP), linters, formatters, or other development tooling exposed to containers for similar argument injection. [818a7b201aa40d45-vuln]
- **Other AI/ML inference servers**: Audit vLLM, text-generation-inference, Ollama, TensorFlow Serving, Triton Inference Server for unvalidated command-line argument construction from API input. [818a7b201aa40d45-vuln]
- **Docker Desktop components beyond extensions**: Check other Docker Desktop features with API surfaces: Kubernetes dashboard, Docker Scout, resource saver, file sharing settings. [818a7b201aa40d45-vuln]
- **WSL2 VM-to-host pivots**: Enumerate other API endpoints at `/run/host-services/*.sock` beyond backend.sock for settings manipulation or privileged operations callable from WSL2 VM. [818a7b201aa40d45-vuln]
- **Other file-operation flags**: Beyond --log-file, check for --output, --dump, --export, --plugin-dir, --script, --include, --config flags in target binaries that may provide write primitives. [818a7b201aa40d45-vuln]
- **Metadata injection in other formats**: If GGUF metadata injection works, check other model/data formats (HuggingFace safetensors, TensorFlow SavedModel, ONNX) for unsanitized metadata fields that reach log/output sinks. [818a7b201aa40d45-vuln]

## Detection ideas
- Monitor API calls to container-accessible endpoints for suspicious command-line flags: --log-file, --output with paths outside expected directories, absolute paths, or parent directory traversal (../) [818a7b201aa40d45-vuln]
- Alert on process creation from containerized services with arguments pointing to sensitive paths: Docker.raw, extension directories, LaunchAgents, autostart folders, or UNC paths [818a7b201aa40d45-vuln]
- Detect modifications to Docker Extension files (index.html, metadata.json) by processes other than Docker Desktop itself [818a7b201aa40d45-vuln]
- On macOS, monitor when sandboxed processes invoke /usr/bin/open or access com.apple.launchservicesd Mach service [818a7b201aa40d45-vuln]
- Alert on POST requests from WSL2 VM to /run/host-services/backend.sock endpoint /app/settings with onlyMarketPlaceExtensions or other security-relevant setting modifications [818a7b201aa40d45-vuln]
- Monitor SMB connections from container or VM processes, especially with UNC paths in command-line arguments (potential credential disclosure) [818a7b201aa40d45-vuln]
- File integrity monitoring on executable asset paths: extension directories, LaunchAgents, autostart folders, self-modifiable binaries [818a7b201aa40d45-vuln]

## Pitfalls
- **Job Objects on Windows provide no filesystem isolation**: Windows Job Objects constrain CPU/memory/process but impose zero filesystem access restrictions beyond user DACL. Do not assume they provide isolation equivalent to Linux seccomp or macOS Seatbelt. [818a7b201aa40d45-vuln]
- **Partial validation is insufficient**: Filtering individual argument values doesn't prevent injection if the append operation itself lacks a flag allowlist. Must validate both the flags and their values. [818a7b201aa40d45-vuln]
- **Sandbox permits for "safe" paths become unsafe at boundaries**: A write to ~/Library/Containers/com.docker.docker/Data seems safe until you realize Docker.raw VM disk and extension assets live there. Audit the full path tree, not just the root. [818a7b201aa40d45-vuln]
- **Username disclosure matters for Windows exploitation**: Many Windows write targets require knowing the username for path construction. UNC path techniques or error message leaks that disclose usernames are critical enablers. [818a7b201aa40d45-vuln]
- **Mach service access in Seatbelt profiles**: Absence of denial is as significant as explicit allow. If a delegation service isn't explicitly denied, test if it forwards execution outside the sandbox. [818a7b201aa40d45-vuln]

## Code review checklist
When auditing container-accessible services:
1. Enumerate all API endpoints, sockets, or IPC reachable from containers
2. Trace JSON/config fields from API to exec/spawn, noting tokenization and validation steps
3. Check if argument construction uses append without allowlist
4. Review target binary documentation for file-operation flags
5. Test with crafted requests containing injected flags
6. Map sandbox rules for all layers (container, VM, host) to identify writable executable asset paths
7. Search for content-control sinks in logging, metadata, verbose mode, error handling
8. Verify whether file-write primitive + content control reaches identified RCE targets
9. On macOS, enumerate Mach services accessible from sandbox and test delegation tools
10. On Windows, test UNC path username disclosure and check Job Object configs

## Real-world example: Docker Model Runner (CVE-2025-0444, CVE-2025-0445, CVE-2025-0446)
Docker Model Runner exposed REST API at model-runner.docker.internal reachable from default-privilege containers. The /engines/_configure endpoint accepted runtime-flags and raw-runtime-flags JSON properties appended directly to llama-server command-line without validation. Attackers injected --log-file, --grammar-file, and --chat-template-file flags to achieve arbitrary file read/write. [818a7b201aa40d45-vuln]

**macOS chain**: GGUF model with JavaScript payload in general.name metadata → --log-file pointed to Docker Extension index.html → user opens extension UI → JavaScript with ddClient.extension.host.cli.exec executes → helper container drops payload via VirtioFS mount → host code execution. [818a7b201aa40d45-vuln]

**Windows chain**: --log-file with UNC path leaked username via SMB → crafted GGUF logged payload to %APPDATA%\Docker\extensions\*\ui\index.html → same extension execution primitive. [818a7b201aa40d45-vuln]

**macOS sandbox escape (CVE-2025-0445)**: Replaced ~/.docker/bin/inference/com.docker.llama-server with script calling /usr/bin/open → Seatbelt profile failed to deny com.apple.launchservicesd → launchd spawned apps outside sandbox. [818a7b201aa40d45-vuln]

**WSL2 VM escape (CVE-2025-0446)**: POST to /run/host-services/backend.sock endpoint /app/settings toggled onlyMarketPlaceExtensions from WSL2 VM → re-enabled arbitrary extension installation → extension host code execution. [818a7b201aa40d45-vuln]

**Attack surface**: Any user with ability to create containers or call Docker APIs can reach model-runner.docker.internal. No authentication required. [818a7b201aa40d45-vuln]

**Exploitation**: Argument injection primitive + file write to extensions + content control via GGUF metadata = arbitrary host code execution. All chains required only API access from container. [818a7b201aa40d45-vuln]

## Takeaways
- When auditing containerized services that invoke host binaries with user-supplied input, trace every JSON field through tokenization to final exec/spawn; unvalidated append operations create argument-injection primitives even if individual values seem constrained. [818a7b201aa40d45-vuln]
- In cross-boundary architectures (container-VM-host, renderer-backend), map which filesystem paths each layer's sandbox permits; a write primitive becomes RCE when the sandbox allows overwriting executable assets or config files of a higher-privilege component. [818a7b201aa40d45-vuln]
- To find variants: grep for argument construction patterns like `args = append(baseArgs, userInput...)` or `exec.Command(bin, shellwords.Parse(userJSON)...)` without allowlist validation, then check if the target binary accepts file-operation flags. [818a7b201aa40d45-vuln]
- To control file-write contents when only log output is writable: find unsanitized sinks in logging code (metadata serialization, verbose prompts, error messages), then inject payloads through metadata fields, prompt parameters, or forced errors. [818a7b201aa40d45-vuln]
- To audit macOS sandbox escapes: for each Seatbelt profile using `(allow default)`, enumerate non-denied Mach services with `sandbox-exec -p <profile> launchctl list`, then test whether any delegate execution to unsandboxed parents like launchd. [818a7b201aa40d45-vuln]
- When a sandbox permits writing to an executable's own path, replacing the binary with a script that calls delegation tools (/usr/bin/open, launchctl) can escape if those tools forward execution outside the sandbox. [818a7b201aa40d45-vuln]
- Windows Job Objects constrain process/memory/CPU but impose zero filesystem restrictions; always check DACL boundaries separately and don't assume filesystem isolation. [818a7b201aa40d45-vuln]

## Sources
- 818a7b201aa40d45-vuln: https://www.thezdi.com/blog/2026/11/17/hostile-inference-exploiting-docker-model-runner-for-container-escapes (Docker Model Runner argument injection, CVE-2025-0444/0445/0446, llama-server flag injection to Docker Extension RCE, macOS Seatbelt escape via LaunchServices, WSL2 VM escape via backend.sock)