---
agent: vuln
version: 1
updated: '2026-12-15'
last_confirmed: '2026-12-15'
sources: 1
claims: 56
single_source_claims: 30
uncited_claims: 26
confidence: low
from_proposal: 20261122-075810.json
---

# Electron Prototype Pollution to Code Execution via Environment Variables

## When it applies
- Auditing Electron applications with IPC handlers that accept object parameters
- Investigating sandbox escapes in Electron that reach main process
- Reviewing child process creation in Electron updaters, installers, or privileged utilities
- Hunting for prototype pollution vulnerabilities that can inject environment variables

## Root cause in one sentence
Electron main-process IPC handlers accept object parameters and use Object.assign or spread operators to merge them into child process environment or configuration, allowing __proto__ pollution to inject environment variables (COR_PROFILER, NODE_OPTIONS, LD_PRELOAD) that execute code in subsequently spawned processes.

## How it was found
Researcher exploited CVE-2026-15776 V8 bug to escape renderer sandbox, then discovered Asana's set-desktop-settings IPC handler accepted __proto__ key pollution. By injecting CLR profiler environment variables and triggering Squirrel updater, the polluted prototype inherited into child_process.spawn environment via Object.assign, causing signed Update.exe to load attacker DLL. [e6482c4ded6f5de9-vuln]

## Trust boundaries
- **Renderer IPC → main-process object properties**: IPC handlers that merge untrusted objects into privileged contexts without own-property checks
- **Main-process Object.prototype → child process environment**: Object.assign or spread operators copying enumerable properties from polluted prototypes into child_process.spawn options
- **Environment variable inheritance → code execution**: CLR profiler (COR_*), Node.js (NODE_OPTIONS), or dynamic linker (LD_PRELOAD) variables controlling code load before main() runs

## Investigation path

### Finding prototype pollution in Electron IPC
1. **Enumerate main-process IPC handlers**: Search for ipcMain.handle(), ipcMain.on(), and webContents.send() handlers. Focus on those accepting object parameters or merging renderer-supplied data into main-process state. [e6482c4ded6f5de9-vuln]
2. **Trace object merge operations**: For each handler, grep for Object.assign(target, ipcData), {...spread}, or iteration patterns that copy properties from IPC parameters into privileged objects. Check if handlers validate against __proto__, constructor, or prototype keys. [e6482c4ded6f5de9-vuln]
3. **Check settings and preference APIs**: Electron apps often expose settings APIs (electron-store, electron-settings, custom preference managers). Test whether these accept arbitrary keys including __proto__. [e6482c4ded6f5de9-vuln]
4. **Test prototype pollution**: Send IPC messages with __proto__ or constructor.prototype keys containing test properties. Check if subsequent code reads those properties from Object.prototype. Use payloads like `{"__proto__": {"testKey": "testValue"}}` and verify with `Object.prototype.testKey`. [e6482c4ded6f5de9-vuln]

### Chaining to child process execution
5. **Identify child process creation points**: Search for child_process.spawn(), child_process.fork(), child_process.exec(), and updater invocations (Squirrel, electron-updater, autoUpdater). Focus on those triggered after IPC handling or settings changes. [e6482c4ded6f5de9-vuln]
6. **Trace environment variable construction**: For each spawn call, check how the env option is constructed. Look for Object.assign({...process.env}, options.env) or {...process.env, ...customEnv} patterns that inherit prototype properties. [e6482c4ded6f5de9-vuln]
7. **Test environment variable injection**: Pollute Object.prototype with environment variables specific to the target platform:
   - **Windows CLR**: COR_ENABLE_PROFILING=1, COR_PROFILER={GUID}, COR_PROFILER_PATH=path/to/dll
   - **Node.js**: NODE_OPTIONS=--require=payload.js
   - **Linux/macOS**: LD_PRELOAD=payload.so, DYLD_INSERT_LIBRARIES=payload.dylib [e6482c4ded6f5de9-vuln]
8. **Stage payload in accessible location**: The DLL/SO/JS payload must be in a path the spawned process can read. Electron apps often use IndexedDB Blob storage, app.getPath('userData'), or temp directories writable from renderer. [e6482c4ded6f5de9-vuln]
9. **Trigger child process spawn**: Find user actions or timers that trigger child process creation (update checks, installer launches, utility tool invocations). Confirm that the spawned process inherits the polluted environment. [e6482c4ded6f5de9-vuln]

### Confirming code execution
10. **Build platform-specific payload**: For CLR profiler, create a DLL with exported functions matching ICorProfilerCallback interface. For NODE_OPTIONS, write a .js file that executes on require(). For LD_PRELOAD, write a shared object with constructor attribute. [e6482c4ded6f5de9-vuln]
11. **Monitor for execution**: Use process monitoring (Process Monitor, strace, dtrace) to confirm the child process loads the payload. For CLR, look for profiler DLL load before main(). For Node, check require() logs. [e6482c4ded6f5de9-vuln]
12. **Demonstrate impact**: Execute a benign payload (write a file, make a network request, pop calc.exe) to prove code execution. The Asana case loaded a profiler DLL from IndexedDB Blob storage into signed Update.exe. [e6482c4ded6f5de9-vuln]

## Variant hypotheses
- **Other Electron IPC handlers**: If one settings API is vulnerable, check all IPC handlers that accept objects: configuration updates, theme settings, extension registrations, plugin installations. [e6482c4ded6f5de9-vuln]
- **Electron auto-updaters**: Squirrel (Windows), electron-updater, and autoUpdater all spawn child processes. Check if any inherit environment from Object.assign patterns. [e6482c4ded6f5de9-vuln]
- **Other desktop frameworks**: NW.js, Tauri, and native apps embedding V8 may have similar prototype pollution → environment injection chains if they use JavaScript for configuration and spawn processes from that context. [e6482c4ded6f5de9-vuln]
- **Other environment variable hijacks**: Beyond COR_PROFILER and NODE_OPTIONS, test: PYTHONPATH, JAVA_TOOL_OPTIONS, QT_PLUGIN_PATH, GTK_MODULES, NSS_DEFAULT_DB_TYPE. [e6482c4ded6f5de9-vuln]

## Detection ideas
- **Monitor for polluted Object.prototype**: In Electron main process, periodically check Object.prototype for unexpected properties (enumerate own properties, alert on non-empty set). [e6482c4ded6f5de9-vuln]
- **Alert on COR_* environment variables in child processes**: Flag child processes spawned by Electron apps with COR_ENABLE_PROFILING=1 or COR_PROFILER_PATH pointing to non-standard locations (IndexedDB, temp dirs, user-writable paths). [e6482c4ded6f5de9-vuln]
- **IndexedDB Blob writes with PE headers**: Monitor Electron renderer processes for IndexedDB Blob writes containing PE/ELF/Mach-O headers (MZ, \x7fELF, 0xFEEDFACE), especially before process spawn events. [e6482c4ded6f5de9-vuln]
- **Anomalous NODE_OPTIONS or LD_PRELOAD**: Alert on child processes with NODE_OPTIONS=--require pointing to non-application paths, or LD_PRELOAD/DYLD_INSERT_LIBRARIES referencing user-writable directories. [e6482c4ded6f5de9-vuln]

## Pitfalls
- **Don't assume IPC handlers validate keys**: Many Electron apps directly assign IPC parameters to objects without filtering __proto__. Always test with polluted keys. [e6482c4ded6f5de9-vuln]
- **Prototype pollution doesn't always propagate**: The pollution must reach a code path that uses Object.assign, spread, or property iteration before spawning a child process. Static analysis alone won't confirm exploitability. [e6482c4ded6f5de9-vuln]
- **Platform-specific payloads**: COR_PROFILER only works on Windows .NET processes. NODE_OPTIONS requires Node.js or Electron child processes. LD_PRELOAD is Linux/Unix-only. Test all platforms the app targets. [e6482c4ded6f5de9-vuln]
- **Signed executables don't prevent profiler loading**: Windows allows CLR profilers to load into signed .NET executables if the environment variables are set, as demonstrated by Update.exe loading attacker DLL. [e6482c4ded6f5de9-vuln]

## Code review checklist
When auditing Electron apps for this vulnerability class:
1. Grep for `ipcMain.handle` and `ipcMain.on` with object parameters
2. For each handler, check if it uses Object.assign, spread operators, or property iteration on IPC data
3. Verify that handlers filter `__proto__`, `constructor`, and `prototype` keys before merging
4. Locate all child_process.spawn/fork/exec calls
5. Trace how the `env` option is constructed for each spawn call
6. Test whether polluting Object.prototype propagates to child process environment
7. Check auto-updater and installer invocation paths for environment inheritance

## Real-world example: Asana Electron app CLR profiler hijack
Asana's Electron app exposed a set-desktop-settings IPC handler that accepted arbitrary keys including __proto__. An attacker with renderer code execution (via CVE-2026-15776 V8 exploit) polluted Object.prototype with COR_ENABLE_PROFILING=1, COR_PROFILER={GUID}, and COR_PROFILER_PATH pointing to an attacker DLL stored in IndexedDB Blob storage. When the user triggered "download-update-and-restart", Squirrel's child_process.spawn used Object.assign to merge environment, inheriting the polluted CLR variables. The signed Update.exe launched with these variables, causing Windows CLR to load the attacker's profiler DLL before main(), achieving arbitrary code execution in a signed process. [e6482c4ded6f5de9-vuln]

**Attack surface**: Any Electron app feature that accepts user-controlled object parameters via IPC and later spawns child processes with merged environments.

**Exploitation requirements**:
1. Renderer code execution (via browser exploit, XSS, or other vulnerability)
2. IPC handler with prototype pollution
3. Child process spawn with environment inherited from polluted objects
4. Writable storage location for payload (IndexedDB, userData, temp)

## Takeaways
- When auditing Electron apps, enumerate all IPC handlers that accept object parameters and check if any use Object.assign, spread operators, or property iteration on the input. Test with __proto__ pollution payloads to see if properties propagate to privileged contexts. [e6482c4ded6f5de9-vuln]
- Prototype pollution in main process becomes code execution when combined with child_process.spawn that inherits environment via Object.assign({...process.env}, options.env) or similar patterns. The pollution doesn't need to corrupt code—just inject COR_PROFILER, NODE_OPTIONS, or LD_PRELOAD. [e6482c4ded6f5de9-vuln]
- To find variants: grep Electron codebases for (1) ipcMain handlers calling Object.assign(target, ipcData), (2) child_process.spawn with env constructed from Object.assign or spread, (3) settings/preference APIs that don't filter __proto__. [e6482c4ded6f5de9-vuln]
- CLR profiler hijacking (COR_ENABLE_PROFILING, COR_PROFILER, COR_PROFILER_PATH) is a Windows-specific post-sandbox primitive: any .NET process started with attacker-controlled environment inherits the profiler DLL before main() runs. This works even on signed executables. [e6482c4ded6f5de9-vuln]
- IndexedDB Blob storage is attacker-writable from Electron renderer and survives app restarts, making it a viable payload staging location. Monitor for Blob writes containing executable file headers (PE, ELF, Mach-O). [e6482c4ded6f5de9-vuln]
- When a setting or preference API accepts arbitrary keys, test whether changes propagate to privileged contexts—especially before Object.assign, spread operators, or iteration over objects used as environment or config. [e6482c4ded6f5de9-vuln]

## Open questions
- What other Electron apps use similar settings APIs that accept __proto__ keys?
- Are there Electron framework-level protections against prototype pollution in IPC handlers?
- Do Electron security best practices documents warn against Object.assign on IPC parameters?
- What other environment variables can achieve code execution on Windows, macOS, and Linux?
- How common is Object.assign usage in child_process.spawn across popular Electron apps?

## Sources
- e6482c4ded6f5de9-vuln: https://bugcrowd.com/crowdstream#disclosures-2026-11-07-f870f9f3 (Asana Electron app: iframe injection → CVE-2026-15776 V8 exploit → prototype pollution via set-desktop-settings → CLR profiler hijack in Squirrel Update.exe)
