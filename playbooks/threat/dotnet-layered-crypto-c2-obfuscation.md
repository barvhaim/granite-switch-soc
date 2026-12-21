---
agent: threat
version: 1
updated: '2026-12-15'
last_confirmed: '2026-12-15'
sources: 1
claims: 72
single_source_claims: 24
uncited_claims: 48
confidence: low
from_proposal: 20261212-073913.json
---

# Sophisticated .NET malware with layered cryptographic C2, GUID-derived obfuscation (FrostyMorph), and multi-process IPC (ShadowWraith, FrostyStash)

## When it applies
- Reverse engineering .NET malware with obfuscated strings and data types that resist standard deobfuscation tools.
- Investigations involving multi-stage backdoors with dynamic .NET code compilation and encrypted configurations.
- Incidents with multi-process malware communicating via Windows messages (SendMessage API) and SQLite staging databases.
- Attribution analysis for Russian FSB Center 16 (Secret Blizzard/Turla) campaigns targeting government, defense, and diplomatic entities.

## Triage signals
- .NET assemblies with obfuscated strings that do not deobfuscate with standard tools (de4dot, dnSpy). [370ab31be7e81d1b]
- Code containing StackFrame reflection to access calling assembly's ModuleVersionId GUID metadata. [370ab31be7e81d1b]
- Multiple .NET processes on the same host communicating via Windows SendMessage API with COPYDATASTRUCT messages containing JSON payloads. [370ab31be7e81d1b]
- SQLite databases with Market, News, and Trade table names, especially when created by .NET processes. [370ab31be7e81d1b]
- .NET processes establishing WebSocket connections with proxy support, especially when paired with hidden WinForms windows. [370ab31be7e81d1b]
- Encrypted XML or file-based configurations using AES with hard-coded keys or PBKDF2-derived keys from machine name. [370ab31be7e81d1b]
- C2 traffic with multi-layer encryption: RSA-wrapped AES session keys + XOR transport obfuscation using 51-byte random arrays. [370ab31be7e81d1b]
- .NET assemblies with dynamic code compilation capability (CSharpCodeProvider, CompileAssemblyFromSource). [370ab31be7e81d1b]

## Investigation path
1. **When you encounter a .NET assembly with obfuscated strings that resist standard deobfuscation, check for FrostyMorph/K1MORPHER obfuscation.** Look for:
   - Code referencing System.Diagnostics.StackFrame to access MethodBase and ModuleVersionId.
   - Squirrel3 RNG implementation (or similar PRNGs seeded with GUID bytes).
   - Decryption routines that derive keys from .NET assembly metadata rather than hard-coded values.
   Microsoft released a FrostyMorph deobfuscator; use it or replicate the approach: extract ModuleVersionId GUID from assembly metadata, seed Squirrel3 RNG, generate decryption key, decrypt strings/types. [370ab31be7e81d1b]

2. **For ShadowWraith samples, extract and decrypt the embedded XML configuration.** Look for:
   - AesCryptoServiceProvider with hard-coded key/salt in the code.
   - Embedded resources or data sections containing encrypted XML.
   - Configuration structure: GUID, beacon intervals, RSA key material, C2 URLs, crypto_type, cc_type fields.
   Example from card: `ai104xrppc.smartrelease.jp` as C2 URL, crypto_type 48 (RSA_AES), cc_type 20785 (XOR). [370ab31be7e81d1b]

3. **Reverse engineer the four-layer C2 protocol.** Map each layer:
   - **Layer 1 (payload construction):** Registration payload with victim metadata.
   - **Layer 2 (RSA_AES encryption):** Wraps AES session keys with RSA public key, signs with SHA1.
   - **Layer 3 (XOR obfuscation):** XORs encrypted payload with 51-byte random array; the random array itself is XORed with a transport key.
   - **Layer 4 (HTTP delivery):** Encodes and POSTs to C2 URL with various formats (3=<blob>, action/data key-value pairs, p/q parameters).
   The card shows this provides both confidentiality (RSA+AES) and integrity (SHA1 signing). Hunt for config fields specifying layer implementations (crypto_type, cc_type). [370ab31be7e81d1b]

4. **For FrostyStash samples, identify and analyze all three components:** bridge, network, and system. Each is a separate .NET executable. Look for:
   - **Bridge component:** Creates SQLite database with Market, News, Trade tables; News table queues outbound data, Trade table holds C2 tasks; coordinates other components via Windows messages.
   - **Network component:** Handles WebSocket C2 transport with proxy support; buffers messages until END_OF_MESSAGES marker.
   - **System component:** Executes tasks (file collection, screenshots, process launching, reconnaissance); packages results into ZIP archives.
   All three run as hidden WinForms applications (ShowInTaskbar = false). [370ab31be7e81d1b]

5. **Reconstruct the Windows message-based IPC.** Analyze:
   - SendMessage API calls with COPYDATASTRUCT.
   - Window title enumeration to find peer processes.
   - JSON message structure: `{"Guid": "...", "MessageData": "...", "TypeData": "..."}` with message types Ping, Online, Task, Request, Connect.
   The IPC is the seam between components; monitor CreateWindow, FindWindow, EnumWindows, SendMessage calls to detect multi-process malware. [370ab31be7e81d1b]

6. **For FrostyStash configuration decryption, test both hard-coded password and machine name as PBKDF2 key sources.** The card shows the malware uses environmental keying (machine name) to complicate sandbox analysis. Try both approaches when reverse engineering. [370ab31be7e81d1b]

7. **Analyze dynamic code compilation capability in ShadowWraith.** Look for:
   - CSharpCodeProvider, CompileAssemblyFromSource method calls.
   - In-memory module loading without disk writes.
   - Operator-supplied .NET source code loaded on-demand or as persistent modules.
   - Module registration markers (strings starting with '// Refs:').
   This allows arbitrary code execution without writing modules to disk. [370ab31be7e81d1b]

8. **Pivot on infrastructure and operational patterns for attribution.** The card shows:
   - ShadowWraith used by Storm-2453 sub-cluster (Asia/Middle East focus).
   - FrostyStash used by Kazuar sub-cluster (Europe/Asia/South America).
   - Both target Ukraine extensively.
   - Attribution to FSB Center 16 per CISA.
   Regional targeting patterns help distinguish sub-groups within Secret Blizzard. [370ab31be7e81d1b]

9. **Hunt for SQLite staging databases on endpoints.** Search for `.db` or `.sqlite` files with Market, News, Trade table names, especially in user-writable directories. Query file creation events and correlate with .NET process execution. [370ab31be7e81d1b]

10. **Monitor for WebSocket C2 from .NET processes.** Look for processes establishing WebSocket connections with proxy support, especially when the process is a hidden WinForms application. The card shows FrostyStash network component uses this pattern. [370ab31be7e81d1b]

## Detection ideas
- **Alert on .NET processes using StackFrame reflection to access ModuleVersionId GUID metadata** (FrostyMorph obfuscation signature). [370ab31be7e81d1b]
- **Detect multi-process Windows message IPC:** SendMessage API calls with COPYDATASTRUCT from .NET processes, especially when JSON payloads contain Guid, MessageData, TypeData fields. [370ab31be7e81d1b]
- **Hunt for SQLite databases with Market, News, Trade tables** created by .NET processes. [370ab31be7e81d1b]
- **Flag hidden .NET processes (ShowInTaskbar = false) establishing WebSocket connections.** [370ab31be7e81d1b]
- **Monitor for dynamic .NET compilation:** CSharpCodeProvider, CompileAssemblyFromSource method calls from non-development processes. [370ab31be7e81d1b]
- **Detect multi-layer C2 encryption patterns:** RSA + AES + XOR in .NET network code, especially with 51-byte XOR arrays. [370ab31be7e81d1b]
- **Alert on .NET processes collecting and ZIP-archiving files, screenshots, or system information** without user interaction. [370ab31be7e81d1b]

## Response checks
- Use Microsoft's FrostyMorph deobfuscator (or replicate the approach) to decrypt obfuscated strings and data types in suspected samples.
- When you identify one FrostyStash component, hunt for the other two on the same host (bridge, network, system) using process name patterns, file paths, and IPC telemetry.
- Extract C2 URLs from decrypted configurations and pivot on infrastructure (certificates, passive DNS, hosting patterns).
- For ShadowWraith, focus on memory forensics to capture dynamically compiled modules that never touch disk.
- Rotate credentials and secrets accessible from compromised hosts, especially those in encrypted configurations or SQLite staging databases.
- Check for lateral movement using credentials collected by FrostyStash system component (file enumeration, credential harvesting).

## Pitfalls
- Standard .NET deobfuscation tools (de4dot, dnSpy) will not decrypt FrostyMorph-protected strings because the decryption key is derived from assembly metadata at runtime, not embedded in the code. Use the specialized deobfuscator or manual analysis. [370ab31be7e81d1b]
- Hash count alone is misleading for multi-process malware like FrostyStash. Three separate hashes (bridge, network, system) are part of one framework; cluster by IPC patterns and SQLite database schema, not just file hashes. [370ab31be7e81d1b]
- FrostyStash's environmental keying (machine name as PBKDF2 input) means configuration decryption may fail in sandbox environments with generic hostnames. Use the actual victim machine name or the hard-coded password fallback when reverse engineering. [370ab31be7e81d1b]
- ShadowWraith's dynamic code compilation means no on-disk modules; memory forensics or runtime instrumentation is required to capture operator-supplied payloads. [370ab31be7e81d1b]
- The SQLite database tables (Market/News/Trade) are cleared regularly, so staging artifacts may be transient. Capture memory or database snapshots during active infection. [370ab31be7e81d1b]
- Secret Blizzard sub-clusters use different tooling (ShadowWraith vs. FrostyStash) but share obfuscation (FrostyMorph/K1MORPHER). Obfuscator overlap alone is not sufficient attribution; require infrastructure or targeting pattern overlap. [370ab31be7e81d1b]

## Open questions
- What is the full scope of crypto_type and cc_type implementations supported by ShadowWraith? Only type 48 (RSA_AES) and 20785 (XOR) were observed.
- How does the FrostyStash network component discover and register with the bridge component initially? The window title enumeration suggests pre-shared naming convention—what determines these titles?
- What is the typical deployment sequence for FrostyStash's three components? Are they dropped simultaneously or staged over time?
- The report mentions ShadowWraith can load XML config from predefined path but only embedded configs were observed—what scenarios trigger file-based config loading?
- How does Secret Blizzard deliver these frameworks in initial access? The report focuses on post-compromise but doesn't detail delivery mechanisms.
- What is the overlap between FrostyMorph-protected samples and other Secret Blizzard tools beyond FrostyStash and Kazuar? Is this obfuscator used across the entire arsenal?
- The SQLite database tables (Market/News/Trade) are cleared regularly—what is the clearing interval and does it vary by component or configuration?

## Sources
- 370ab31be7e81d1b-threat: https://www.microsoft.com/en-us/security/blog/2026/12/11/shadowwraith-frostymorph-reverse-engineering-secret-blizzards-net-arsenal/