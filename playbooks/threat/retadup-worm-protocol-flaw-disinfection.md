---
agent: threat
version: 1
updated: '2026-12-15'
last_confirmed: '2026-12-15'
sources: 1
claims: 70
single_source_claims: 28
uncited_claims: 42
confidence: low
from_proposal: 20261127-194318.json
---

# Retadup worm: C2 protocol design flaw enabling passive disinfection

## When it applies
- Latin America-focused malware campaigns distributing cryptocurrency miners via removable media.
- Worms spreading through LNK files on USB drives with AutoIt/AutoHotkey interpreters.
- C2 takedown opportunities where protocol design allows command injection without arbitrary code execution.
- Investigations of self-propagating malware with MQTT or HTTP-based C2 protocols.

## Triage signals
- LNK files on removable drives (non-C:) with patterns like `<folder_name> copy fpl.lnk` pointing to hidden/system directories containing AutoIt/AutoHotkey interpreter + script. [c83692e87ae3c882]
- Scheduled tasks created via schtasks.exe set to execute every minute, launching AutoIt/AutoHotkey interpreter with script from hidden directory. [c83692e87ae3c882]
- HTTP GET requests where victim information (disk serial, Windows version, computer name, username) is base64/hex encoded in the URL path rather than POST body. [c83692e87ae3c882]
- 32-bit process executing Heaven's Gate technique (far jump to 0x33 segment) followed by direct syscall execution to perform process hollowing. [c83692e87ae3c882]
- Process loading second copy of ntdll.dll into memory and parsing function bodies to extract syscall numbers (Lagos Island method). [c83692e87ae3c882]
- XMRig execution with donate-level set to 0, avoiding mining when taskmgr.exe is running, with watchdog process respawning worker. [c83692e87ae3c882]

## Investigation path
1. **When you identify a worm spreading via removable media, capture LNK files and examine target paths.** Look for LNK files with appended strings like 'copy fpl.lnk' that point to hidden directories—this pattern generated hundreds of false positive reports in the Retadup campaign, indicating effective user deception. The LNK arguments reveal the interpreter location and script name. [c83692e87ae3c882]
2. **Decompile AutoIt bytecode and AutoHotkey source code.** AutoIt scripts are distributed as compiled bytecode but are high-level and reversible. AutoHotkey scripts may be distributed as source. Check for public obfuscators: CodeCrypter uses AES decryption shellcode + aPLib decompression + CallWindowProc trampoline—look for CallWindowProc calls with suspicious first arguments. [c83692e87ae3c882]
3. **Reverse-engineer the C2 protocol to identify design flaws enabling takedown.** For HTTP-based protocols:
   - Decode base64/hex layers in URL paths to extract victim ID format (Retadup: disk serial + truncated Windows version)
   - Analyze HTTP response body command structure and dispatcher logic
   - **Look for protocol design flaws that allow command injection or self-destruct without requiring arbitrary code execution on victims**
   - Check if commands are JSON-dispatched with predictable structure
   Retadup's C2 protocol had a design flaw that enabled researchers to send self-destruct commands by replacing the C2 server, neutralizing 850,000+ infections without executing additional malicious code. [c83692e87ae3c882]
4. **For cryptocurrency miners using advanced evasion, hunt for direct syscall and Heaven's Gate patterns.** Look for:
   - **Lagos Island method:** Secondary ntdll load from disk, parsing function bodies to extract clean syscall numbers
   - **Heaven's Gate technique:** Far jump to 0x33 segment on WoW64 to execute 64-bit syscalls from 32-bit code
   - Process creates suspended process, unmaps original sections, maps XMRig PE with resolved relocations and imports, resumes process
   - Config strings encrypted with Vigenère cipher or similar simple crypto
   These patterns indicate userland hook bypass and advanced injection. [c83692e87ae3c882]
5. **Pivot on mining pool APIs to estimate revenue and identify infrastructure.** Extract wallet addresses from config files or memory, then query mining pool public APIs (minexmr.com, supportxmr.com, nicehash.com, xmrpool.net, pool.minergate.com, minexcash.com) using the wallet address as username. Pool APIs often expose earnings, worker counts, and last-seen timestamps. [c83692e87ae3c882]
6. **When collaborating with law enforcement on C2 takedowns, request server disk snapshots.** Prioritize:
   - Server-side controller code (Node.js/PHP/Python) to reveal full command set, variant management logic, and design flaws
   - Database backends (MongoDB, MySQL) to count infections, track variants, and extract affiliate/distributor data
   - Config files for MQTT brokers, mining pools, GitHub accounts, and staging infrastructure
   - Non-PII artifacts that can be shared for intelligence: config files, source code, database schemas
   In Retadup, the C2 snapshot revealed eleven Node.js controllers managing distinct variants, MongoDB backend, XMRig proxy infrastructure on ports 9556/667/666, and that operators had accidentally infected their own server with Neshta file infector—proving lack of defensive measures. [c83692e87ae3c882]
7. **For Node.js C2 servers, enumerate all listening ports and database instances.** C2 servers may run multiple versions on different ports managing distinct malware variants with separate MongoDB databases. Check for:
   - Multiple Node.js processes on sequential ports
   - Database collections per variant or distributor
   - XMRig Proxy config files with per-pool credentials
   - Affiliate/distributor ID schemes in victim telemetry
   [c83692e87ae3c882]
8. **Check if malware operators' infrastructure is itself infected.** In Retadup, all C2 executables were infected with Neshta file infector, proving lack of AV protection and potentially exposing additional artifacts or hindering operations. When you gain C2 access, scan for secondary infections, Trojans, or RATs that may have compromised the operators. [c83692e87ae3c882]
9. **Track social media bragging and correlate with infrastructure.** When threat actors brag on Twitter or underground forums with throwaway accounts:
   - Archive screenshots, interface elements, file paths, timestamps
   - Correlate screenshots with obtained C2 controller UI, panel interfaces, or filesystem artifacts
   - Cross-reference usernames, handles, language, timezone metadata
   In Retadup, @radblackjoker screenshots matched the actual C2 controller interface, confirming authenticity and providing tier-2 attribution evidence. [c83692e87ae3c882]
10. **Map the full payload distribution chain beyond the initial miner.** Retadup's download command delivered additional families (WmRAT, Stop ransomware, Arkei stealer). Delivery from one tool to another is stronger attribution evidence than lures alone, but cross-reference against prior public research on the second family to confirm operational links. [c83692e87ae3c882]
11. **Analyze polymorphic mutation mechanisms.** Commands like Retadup's 'updateself' that prepend random comments and rename variables are low-effort mutations. Focus detection on protocol patterns and behavioral signatures rather than static strings. Document the mutation logic for future variant tracking. [c83692e87ae3c882]
12. **Assess user impact via public remediation tutorial view counts.** YouTube tutorial view counts indicate prevalence and geographic distribution. Retadup's top 5 removal tutorials had 250,000+ combined views, mostly Spanish, aligning with Latin America targeting. This provides ground-truth impact data independent of telemetry. [c83692e87ae3c882]

## Detection ideas
- LNK files on removable drives (non-C:) with patterns like `<folder_name> copy fpl.lnk` pointing to hidden/system directories containing AutoIt/AutoHotkey interpreter + script. [c83692e87ae3c882]
- Scheduled tasks created via schtasks.exe set to execute every minute, launching AutoIt/AutoHotkey interpreter with script from hidden directory. [c83692e87ae3c882]
- HTTP GET requests with URL paths containing base64/hex encoded victim information patterns (disk serial + Windows version, OS caption, computer name, username, distributor ID) to C2 domains. [c83692e87ae3c882]
- 32-bit process executing Heaven's Gate technique (far jump to 0x33 segment) followed by direct syscall execution to perform process hollowing. [c83692e87ae3c882]
- Process loading second copy of ntdll.dll into memory and parsing function bodies to extract syscall numbers (Lagos Island method). [c83692e87ae3c882]
- XMRig execution with donate-level set to 0, avoiding mining when taskmgr.exe is running, with watchdog process respawning worker. [c83692e87ae3c882]
- Files with CallWindowProc calls where first argument is suspicious (CodeCrypter obfuscation pattern), combined with AES shellcode and aPLib decompression signatures. [c83692e87ae3c882]

## Response checks
- When a protocol design flaw is identified that enables disinfection, coordinate with law enforcement to seize C2 infrastructure and deploy disinfection server that sends self-destruct commands. Document the flaw and disinfection methodology for future campaigns.
- Mining pool wallet addresses found in config files should be reported to pool operators for account suspension and to blockchain intelligence firms for tracking.
- Rotate credentials and API keys for any accounts accessed from infected hosts, especially if shell history or AutoIt script variables contained plaintext secrets.
- For worms spreading via removable media, educate users on LNK file risks and implement GPO policies to block autorun from removable drives.
- When C2 server snapshots are obtained, share non-PII artifacts (config formats, protocol schemas, module delivery mechanisms) with the security community to enable hunting across other environments.

## Pitfalls
- **LNK files with folder name variations generated hundreds of false positive reports.** When hunting for worm activity, expect high false positive rates and require additional behavioral correlation (scheduled task creation, hidden directory writes, network beaconing) before escalating. [c83692e87ae3c882]
- **AutoIt bytecode is reversible but requires specialized tools.** Do not rely on static string extraction alone; use AutoIt decompilers to recover high-level logic and understand obfuscation layers. [c83692e87ae3c882]
- **Heaven's Gate and direct syscall techniques bypass userland hooks but are detectable via kernel callbacks.** EDR solutions relying only on userland hooks will miss this evasion; ensure kernel-mode monitoring is enabled. [c83692e87ae3c882]
- **Mining pool API data is public but may be delayed or rate-limited.** Cross-reference revenue estimates across multiple pools and check for wallet reuse across campaigns. [c83692e87ae3c882]
- **C2 server self-infection (Neshta in Retadup) is rare but highly valuable intelligence.** When you find secondary malware on operator infrastructure, extract IOCs and check if operators are themselves victims of other campaigns. [c83692e87ae3c882]
- **Social media bragging by operators is tier-2 attribution evidence when correlated with infrastructure, not proof alone.** Treat Twitter screenshots, forum posts, and handle claims as leads requiring technical confirmation. [c83692e87ae3c882]
- **Polymorphic mutation via comment insertion and variable renaming is trivial to bypass with behavioral detections.** Do not invest heavily in static signature updates; focus on protocol patterns and execution chains. [c83692e87ae3c882]
- **Removal via uninstall or factory reset may not work for firmware-level implants, but Retadup was not firmware-level.** For AutoIt/AutoHotkey worms persisting via registry and scheduled tasks, uninstall and scheduled task deletion should be sufficient. Confirm persistence mechanisms before recommending full OS reinstall. [c83692e87ae3c882]

## Open questions
- What was the specific C2 protocol design flaw that enabled passive disinfection? The post confirms it existed but does not detail the vulnerability.
- How many total infections occurred over Retadup's entire lifespan (2017-2019)? Only the disinfection count (850,000+) at takedown is given.
- Were other C2 servers outside France identified and taken down, or did operators continue activity after the French server seizure?
- What percentage of infections received each payload type (miner vs Stop ransomware vs Arkei stealer)?
- How was the distributor ID ('rad' in the example) assigned? Were there multiple affiliate distributors with separate IDs?
- What was the relationship between Retadup and HoudRat? Same authors or code reuse?
- Did the self-infection with Neshta impact the operators' ability to control infrastructure or were there operational security failures?
- What is the total revenue across all mining pool addresses and affiliate distributors?
- What specific UAC bypass methods were attempted before payload execution?

## Sources
- c83692e87ae3c882-threat: https://www.gendigital.com/blog/insights/research/putting-an-end-to-retadup-a-malicious-worm-that-infected-hundreds-of-thousands
