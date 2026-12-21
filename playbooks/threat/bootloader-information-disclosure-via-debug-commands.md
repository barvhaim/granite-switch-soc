---
agent: threat
version: 1
updated: '2026-12-15'
last_confirmed: '2026-12-15'
sources: 1
claims: 83
single_source_claims: 13
uncited_claims: 70
confidence: low
from_proposal: 20261121-190532.json
---

# Bootloader information disclosure via proprietary debug commands: fastboot oem enumeration, hash oracle exploitation, and physical-access threat modeling

## When it applies
- Android device security research or forensic investigations involving bootloader access.
- Physical-access threat scenarios: device seizure, malicious charging accessories, compromised host with ADB access.
- Vulnerability research on vendor-specific fastboot oem commands or bootloader extensions beyond standard AOSP.
- Incident response involving data extraction from locked or encrypted devices via bootloader interfaces.
- Supply-chain security assessments of Android OEM devices, especially evaluation of debug command exposure.

## Triage signals
- Proprietary fastboot oem commands that accept user-controlled parameters (partition names, offsets, sizes, addresses) and return hash/checksum values or other data-derived outputs. [c1117395a7e38210]
- Bootloader debug menus or command interfaces that are accessible without authentication or with only physical access (no secure boot check, no anti-rollback enforcement). [c1117395a7e38210]
- Hash computation or checksum functions exposed via bootloader commands that lack access control or partition restrictions. [c1117395a7e38210]
- Devices marketed with 'developer-friendly' bootloaders or unlockable bootloaders that expose more functionality than standard fastboot protocol. [c1117395a7e38210]
- Malicious charging accessories or ADB-over-USB connections that can reboot device to bootloader and issue fastboot commands without user interaction. [c1117395a7e38210]

## Investigation path
1. **When you have physical access to an Android device or ADB access from a compromised host, reboot to bootloader mode.** Use `adb reboot bootloader` or hardware key combinations (typically Power + Volume Down) to enter fastboot mode. This is the starting point for bootloader command enumeration. [c1117395a7e38210]

2. **Enumerate all available fastboot commands, especially vendor-specific 'oem' extensions.** Standard fastboot commands are documented in AOSP; focus on undocumented or proprietary commands. Use:
   - `fastboot oem help` (may list available commands)
   - `fastboot oem <tab>` (command-line completion if supported)
   - Brute-force common command names: `device-info`, `sha1sum`, `md5sum`, `checksum`, `read`, `dump`, `unlock`, `verify`, `test`, `debug`, `log`
   - Search OEM firmware update tools, factory images, or engineering builds for fastboot command references
   
   For Google Pixel, the proprietary `fastboot oem sha1sum` command was discovered this way. [c1117395a7e38210]

3. **Analyze each oem command for controllable parameters and data-derived outputs.** For commands that accept arguments:
   - Identify parameter types: partition name, memory address, size, offset, flags
   - Test with known partition names (`boot`, `system`, `userdata`, `recovery`, `board_info`, `persist`)
   - Test with arbitrary offsets and sizes to see if the command validates ranges or allows arbitrary reads
   - Check if the command returns raw data, hashes, checksums, or status codes
   
   The `oem sha1sum` command accepted partition name, size, and offset—all user-controlled—and returned SHA1 hash of the specified partition region. [c1117395a7e38210]

4. **If a command returns hashes or checksums of arbitrary data, test for preimage attack feasibility.** Hash oracles enable information disclosure even without direct read access:
   - For small data chunks (1-16 bytes), compute hashes of all possible values and match against the oracle output
   - For known data structures (headers, magic bytes, version strings), verify by hashing expected values
   - For sensitive data (keys, tokens, serial numbers), attempt incremental leakage by varying offset and size
   
   CVE-2016-8462 PoC: `fastboot oem sha1sum board_info 8 0` leaked bytes 0-7 ('HTC-BOAR'); `fastboot oem sha1sum board_info 4 158` leaked bytes 158-161 (0xA2800000). Preimage attack was practical for small chunks. [c1117395a7e38210]

5. **Identify the most sensitive partitions accessible via the vulnerable command.** Prioritize:
   - `persist`: contains device-specific data, Wi-Fi MAC, Bluetooth MAC, IMEI, serial number, calibration data
   - `board_info`: hardware identifiers, manufacturing data
   - `keystore`, `tee`, `tz`: trusted execution environment data, secure keys
   - `boot`, `recovery`: kernel images, ramdisk (may contain init scripts with hardcoded credentials)
   - `userdata`: encrypted user data (if encryption keys are in other partitions)
   
   Document which partitions are readable and which contain the highest-value targets. [c1117395a7e38210]

6. **Calculate practical attack complexity for incremental data leakage.** For hash oracle attacks:
   - Time per hash computation (network round-trip + bootloader processing)
   - Bytes per hash (controllable via size parameter)
   - Total data to extract (partition size or target data size)
   - Brute-force search space per byte (256 for single-byte chunks, larger for multi-byte with known structure)
   
   For CVE-2016-8462, leaking known small structures was practical; leaking arbitrary large partitions would require known prefixes/suffixes or structure. [c1117395a7e38210]

7. **Test the physical-access threat model: malicious charging accessories and ADB-over-USB.** Simulate:
   - Malicious USB charger that enumerates as ADB host, issues `adb reboot bootloader`, then executes fastboot commands
   - Compromised laptop/PC with ADB access that reboots device to bootloader and extracts data
   - Device left unattended in fastboot mode (common in repair shops, refurbishment centers)
   
   These threat models are more realistic than 'attacker has physical device indefinitely.' [c1117395a7e38210]

8. **Search for other devices by the same OEM or chipset vendor with similar bootloader implementations.** Bootloader code is often shared across product lines:
   - Same OEM, different models (e.g., Google Pixel and Pixel XL)
   - Same chipset vendor (Qualcomm, MediaTek, Samsung Exynos) across OEMs
   - Same bootloader base (Little Kernel, U-Boot, proprietary)
   
   CVE-2016-8462 affected Google Pixel specifically; HTC bootloader code was involved ("HTC-BOAR" string). Check if HTC devices or other Qualcomm-based devices share the vulnerable command. [c1117395a7e38210]

9. **Review vendor's patch and mitigation strategy.** Check:
   - Was the command removed entirely or restricted to specific partitions?
   - Was authentication added (e.g., bootloader unlock required)?
   - Was the fix applied to all affected models and Android versions?
   - Are there other similar commands that survived the patch?
   
   Google's fix for CVE-2016-8462 restricted which partitions the `sha1sum` command can target. [c1117395a7e38210]

10. **Cross-reference with public vulnerability databases and OEM security bulletins.** Search:
    - Android Security Bulletins for bootloader vulnerabilities
    - OEM-specific security bulletins (Google Pixel, Samsung, OnePlus, Xiaomi)
    - CVE databases for 'fastboot', 'bootloader', 'preimage', 'information disclosure'
    - Google Vulnerability Research Program (VRP) write-ups and researcher blogs
    
    CVE-2016-8462 was reported independently by multiple researchers in October and December 2016, patched January 2017. [c1117395a7e38210]

## Detection ideas
- **For device owners/enterprises:** Monitor for unexpected ADB connections or bootloader reboots on managed devices. Alert when device enters fastboot mode outside maintenance windows.
- **For forensic investigators:** Check device logs (`/proc/last_kmsg`, bootloader logs if available) for fastboot command history, especially oem commands with unusual parameters.
- **For OEMs/chipset vendors:** Code review of bootloader sources for hash/checksum functions, memory read primitives, or partition access functions that accept user-controlled parameters without access control checks. Grep for: `oem_cmd`, `fastboot_oem_`, SHA/MD5/CRC functions with offset/size parameters.
- **For supply-chain security:** Test sample devices from each production batch for bootloader command exposure; include malicious charger testing in QA.

## Response checks (for OEMs/vendors)
- Remove or restrict bootloader debug commands that accept arbitrary partition names, offsets, or sizes. Whitelist allowed partitions if the command is needed for diagnostics.
- Require bootloader unlock or authentication before exposing partition access commands, even read-only or hash-based access.
- Audit all proprietary fastboot oem commands for information disclosure, command injection, or buffer overflow vulnerabilities.
- Implement rate limiting on bootloader commands to slow brute-force or hash oracle attacks.
- Sign and verify partition data before allowing hash computation; reject requests for sensitive partitions like `persist`, `keystore`, `tee`.
- For malicious charger threat model: consider disabling ADB-over-USB when device is locked or implementing user confirmation for bootloader access from ADB.

## Response checks (for device owners/enterprises)
- Enable bootloader lock (re-lock) on production devices to disable fastboot command access. Unlocked bootloaders expose full fastboot command surface.
- Disable ADB debugging on production devices or require user authorization for each ADB connection.
- Encrypt sensitive partitions (`userdata`, `persist`) so that information disclosure from bootloader yields only ciphertext.
- For high-security environments, disable USB data connections when device is locked (charge-only mode).
- Monitor for devices that enter bootloader mode unexpectedly or for extended periods; this may indicate malicious charger or physical tampering.

## Pitfalls
- Bootloader command enumeration via `fastboot oem help` may not list all available commands. Many OEM commands are undocumented or hidden; brute-force common command names and search firmware for references. [c1117395a7e38210]
- Hash oracle attacks are practical for small data chunks (1-16 bytes) or data with known structure (headers, magic bytes), but become impractical for arbitrary large data without additional constraints. Document attack complexity assumptions. [c1117395a7e38210]
- Physical-access threat model includes malicious charging accessories and compromised ADB hosts, not just 'attacker has device indefinitely.' Test realistic scenarios. [c1117395a7e38210]
- Bootloader lock alone may not disable all fastboot commands; some OEMs allow diagnostics commands even on locked bootloaders. Verify which commands remain accessible when locked. [c1117395a7e38210]
- Partition names and layouts vary by OEM and device model. `board_info`, `persist`, and other sensitive partitions may have different names or not exist on all devices. Enumerate partitions first. [c1117395a7e38210]
- A patched command may still be present but restricted; test whether the fix is effective. For CVE-2016-8462, the fix restricted target partitions but did not remove the command entirely. [c1117395a7e38210]
- Bootloader vulnerabilities are often shared across models/OEMs due to code reuse. One disclosure may indicate broader exposure; check related devices. [c1117395a7e38210]

## Open questions
- What specific partitions contain the most sensitive data accessible via CVE-2016-8462 or similar vulnerabilities on different Android devices?
- What is the practical time complexity for conducting preimage attacks on larger partition regions (e.g., 1KB, 1MB) given network and bootloader processing latency?
- Were there any documented in-the-wild exploitation attempts of CVE-2016-8462 before the patch?
- What other fastboot oem commands exist across different Android OEMs (Samsung, OnePlus, Xiaomi, Motorola) that might have similar information disclosure issues?
- How do malicious charging accessories enumerate and exploit bootloader commands in practice—what is the user interaction model?
- What bootloader audit or fuzzing tools exist to systematically discover undocumented commands or parameter-handling bugs?
- Which chipset vendors (Qualcomm, MediaTek, Samsung Exynos) share bootloader code across OEM customers, creating supply-chain risk?

## Sources
- c1117395a7e38210-threat: https://securityresear.ch/2017/01/04/fastboot-oem-sha1sum/
