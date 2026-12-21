---
agent: vuln
version: 1
updated: '2026-12-15'
last_confirmed: '2026-12-15'
sources: 1
claims: 35
single_source_claims: 22
uncited_claims: 13
confidence: low
from_proposal: 20261129-075329.json
---

# Bootloader Proprietary OEM Command Abuse

## When it applies
- Android devices with unlockable bootloaders or devices in fastboot mode
- Physical access scenarios (device theft, lost device, evil maid)
- Malicious charging accessories that can issue fastboot commands
- Security research on mobile device bootloaders

## Root cause pattern
Device bootloaders expose proprietary OEM commands via the fastboot interface that perform privileged operations (computing hashes, reading memory, modifying partitions) without proper authorization checks. The commands validate parameter syntax (e.g., "size >= offset") but don't verify whether the caller should access that resource at all. This creates information oracles and privileged operation primitives accessible to anyone with fastboot access. [c1117395a7e38210-vuln]

Example: Google Pixel bootloader's `fastboot oem sha1sum <partition> <size> <offset>` computed SHA-1 hashes of arbitrary partition data with the only constraint that size >= offset. An attacker could brute-force small chunks (1-7 bytes) by computing SHA-1 of all possible values until finding a match, leaking partition contents incrementally. [c1117395a7e38210-vuln]

## Investigation path
1. **Enumerate proprietary OEM commands**: With a device in fastboot mode, run `fastboot oem help` or `fastboot oem` with no arguments to list supported commands. Many devices don't document these, so fuzzing command names is also effective. Look for commands containing: `read`, `write`, `dump`, `hash`, `sha`, `md5`, `mem`, `part`, `unlock`, `verify`. [c1117395a7e38210-vuln]
2. **Test parameter validation**: For each discovered command, test with various parameters to understand what it accepts. Try different data types (strings, integers, hex), ranges, and special values. Check error messages for hints about expected format. [c1117395a7e38210-vuln]
3. **Identify authorization boundaries**: Does the command work when the bootloader is locked? Does it require specific unlock states? Can it access any partition or only specific ones? For hash/checksum commands, can they target arbitrary offsets and sizes? [c1117395a7e38210-vuln]
4. **Assess information leakage potential**: If the command computes hashes or returns checksums, calculate the feasibility of preimage attacks. For small data chunks (1-8 bytes), SHA-1/MD5 preimages are brute-forceable. Test with known data first (e.g., the researcher leaked 'HTC-BOAR' from offset 0 of board_info partition by matching the returned SHA-1). [c1117395a7e38210-vuln]
5. **Map partition access**: List all partitions (`fastboot getvar all` shows some; `fastboot oem device-info` on some devices). For commands that accept partition names, test which partitions are accessible. Prioritize partitions containing: boot images, system/vendor images, modem firmware, persist (device-specific data), userdata (if unencrypted). [c1117395a7e38210-vuln]
6. **Test incremental leakage**: For hash oracle commands, develop a PoC that leaks data byte-by-byte or in small chunks. The researcher leaked bytes 0-7 and 158-161 from board_info by brute-forcing SHA-1 preimages. Consider whether known patterns at specific offsets (magic bytes, file headers, encryption key material) can be extracted. [c1117395a7e38210-vuln]
7. **Evaluate threat model**: Who can reach fastboot mode? Physical attacker with device in hand? Malicious charging cable (like O.MG cables that can issue fastboot commands)? ADB-enabled device where `adb reboot bootloader` is possible? The easier the access, the higher the severity. [c1117395a7e38210-vuln]

## Variant hypotheses
- Other vendor bootloaders (Samsung, Xiaomi, OnePlus, Motorola, LG) likely have similar proprietary OEM commands. Enumerate and test each vendor's command set. [c1117395a7e38210-vuln]
- Commands beyond hash computation: look for `oem dump`, `oem read`, `oem mem`, or commands that return data directly rather than just hashes. These may leak information without requiring brute-force. [c1117395a7e38210-vuln]
- Write primitives: commands like `oem write`, `oem flash`, or partition manipulation without proper authorization could enable persistence or bootloader compromise. [c1117395a7e38210-vuln]
- UEFI/firmware interfaces on laptops and servers may expose similar commands via proprietary extensions or vendor-specific tools. [c1117395a7e38210-vuln]
- IoT device bootloaders (routers, smart home hubs, automotive systems) with custom boot sequences may have similar command-line interfaces with privileged operations. [c1117395a7e38210-vuln]

## Detection ideas
- **Device logs**: Monitor for unexpected reboots to bootloader mode (`adb reboot bootloader`) or fastboot mode activations from devices that shouldn't be in development mode.
- **USB connection patterns**: Alert on devices entering fastboot mode when connected to untrusted USB ports or chargers.
- **Bootloader unlock state monitoring**: Track devices with unlocked bootloaders in enterprise environments (via MDM or device management tools).
- **Partition integrity**: After a device is returned from untrusted physical access, verify partition hashes against known-good values to detect unauthorized reads or modifications.

## Pitfalls
- Hash-based oracles only work for small data chunks where brute-force is feasible. For larger data (kilobytes+), preimage attacks become impractical even with weak hashes like MD5 or SHA-1. Focus on known patterns, file headers, or small secrets. [c1117395a7e38210-vuln]
- Bootloader unlock state may limit some commands but not others. Test both locked and unlocked states; some vendors only restrict write operations when locked, leaving read/hash operations accessible. [c1117395a7e38210-vuln]
- Physical access is often dismissed as "game over," but incremental data leakage via hash oracles requires only brief physical access (seconds to minutes), not full disassembly or chip-off forensics. Treat these primitives seriously. [c1117395a7e38210-vuln]
- Malicious charging infrastructure is a supply-chain threat: consider USB-C charging stations, in-vehicle chargers, and loaned/replacement chargers as potential attack vectors. [c1117395a7e38210-vuln]

## Takeaways
- When auditing bootloaders, enumerate all proprietary OEM commands and test their parameter validation. Look for commands that operate on partitions, memory, or device state without authorization checks. [c1117395a7e38210-vuln]
- Hash computation primitives in privileged contexts are information oracles. If an attacker can request the hash of arbitrary data and the hash output space is small enough (like SHA-1 of a few bytes), preimage attacks become practical. [c1117395a7e38210-vuln]
- Trust boundaries in bootloaders: commands accessible in fastboot mode should validate not just parameter ranges but whether the caller should access that resource at all. The constraint "size >= offset" validated arithmetic but not authorization. [c1117395a7e38210-vuln]
- To find similar bugs, grep for hash/checksum functions exposed via OEM commands, UEFI variables, or firmware interfaces, then check if they can target arbitrary memory regions or partitions without ACL checks. [c1117395a7e38210-vuln]
- Incremental leakage via oracle: even expensive operations like SHA-1 become practical if you can target small chunks (few bytes) and have a pattern to match. Look for scenarios where attackers know prefixes, suffixes, or approximate structure. [c1117395a7e38210-vuln]
- Physical access threat model extends to malicious charging accessories that can issue fastboot commands. When reviewing bootloader security, consider supply-chain attacks on charging infrastructure. [c1117395a7e38210-vuln]

## Open questions
- What other proprietary OEM fastboot commands exist across different vendor bootloaders?
- What specific partitions contain the most sensitive data exploitable via hash oracle techniques?
- Could this technique be chained with other bootloader primitives for further exploitation?
- What patterns in encrypted partitions could be targeted for higher-offset preimage attacks?
- Are there modern Android devices still vulnerable to similar OEM command abuse?

## Sources
- c1117395a7e38210-vuln: https://securityresear.ch/2017/01/04/fastboot-oem-sha1sum/ (Google Pixel CVE-2016-8462, fastboot oem sha1sum command, partition data leakage via SHA-1 preimage brute-force)
