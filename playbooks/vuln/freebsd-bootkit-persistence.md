---
agent: vuln
version: 1
updated: '2026-12-15'
last_confirmed: '2026-12-15'
sources: 1
claims: 42
single_source_claims: 35
uncited_claims: 7
confidence: low
from_proposal: 20261211-084915.json
---

# FreeBSD Bootkit Persistence on Network Appliances

## When it applies
- Auditing network appliances running FreeBSD (Citrix NetScaler, pfSense, OPNsense, other BSD-based edge devices)
- Investigating persistent compromise on appliances that survive firmware upgrades and reboots
- Analyzing malware that modifies boot process, bootloaders, or in-memory kernel images
- Responding to incidents where firmware reinstallation does not remove malware

## Root cause pattern
FreeBSD appliances boot using BTX bootloader which loads the kernel and an initial MFS (memory filesystem) root. Attackers replace the legitimate `/flash/boot/loader` binary with a trojanized version that:
1. Hooks kernel loading functions (elf32_loadfile/elf64_loadfile)
2. Patches the kernel's MFS root filesystem image (`md_image`) in RAM before kernel execution
3. Injects backdoors, webshells, and SUID shells into the volatile RAM filesystem
4. Survives reboots because the patching happens every boot from the persistent bootloader [8e9c53b469faa463-vuln]

To survive firmware upgrades, attackers trojanize system utilities (like `/usr/bin/tar`) that are used during upgrade extraction. The trojanized utility detects upgrade-related operations (e.g., `bootloader.tgz` in command-line arguments) and executes backup-restore sequences to preserve the malicious bootloader across the upgrade. [8e9c53b469faa463-vuln]

**Trust boundary violated**: The bootloader is assumed to be part of trusted firmware. Once compromised, it has complete control over kernel initialization before any security mechanisms activate.

## Investigation path

### Detecting bootloader compromise
1. **Extract and hash the bootloader binary**: On NetScaler or similar appliances, extract `/flash/boot/loader` and compare its hash against known-good vendor hashes. If the hash doesn't match, the bootloader is likely compromised. [8e9c53b469faa463-vuln]
2. **Check bootloader file size and entropy**: Legitimate bootloaders have predictable sizes. FLASHHILL embeds a 59,448-byte ELF payload. Check for unusual size increases or high-entropy sections that may contain encrypted payloads. [8e9c53b469faa463-vuln]
3. **Search for XOR-encrypted patterns**: Bootkit payloads are often XOR-encrypted with repeating keys. Extract the bootloader and search for strings that appear after XOR decryption with common key lengths (20 bytes in FLASHHILL's case). Look for startup script references, httpd.conf paths, and system utility paths like `/usr/bin/tar`. [8e9c53b469faa463-vuln]
4. **Dump RAM and search for injected files**: Since the bootkit patches the MFS root in RAM, dump memory and search for unexpected files in paths like `/root/.ssh/`, `/usr/local/apache2/htdocs/`, or other web-accessible directories. FLASHHILL writes PHP webshells and SUID root shells that only exist in RAM. [8e9c53b469faa463-vuln]
5. **Diff bootloader across firmware versions**: If you have multiple appliances or backups, extract bootloaders from different firmware versions and diff them. Legitimate bootloaders should be identical across appliances with the same firmware. Variants indicate compromise. [8e9c53b469faa463-vuln]

### Detecting trojanized system utilities
1. **Compare in-RAM vs. on-disk binaries**: During boot, compare the ELF headers and checksums of utilities in RAM (from `/usr/bin/`) against their on-disk counterparts in `/flash/`. Trojanized utilities are written to RAM by the bootkit and may differ from disk copies. [8e9c53b469faa463-vuln]
2. **Monitor upgrade operations**: Hook or log command-line arguments to `tar`, `gzip`, `pkg`, and other archive/package utilities during firmware upgrades. Watch for backup-restore sequences targeting `/flash/boot/loader` or other boot-critical paths. [8e9c53b469faa463-vuln]
3. **Static analysis of system utilities**: Extract utilities suspected of trojanization (e.g., `/usr/bin/tar`) and check for string patterns like `bootloader.tgz`, `/flash/boot/loader`, or file operation sequences (cp/mv chains) not present in legitimate versions. SMOKEHILL preserves full bsdtar 3.4.2 functionality, so behavioral testing alone may not reveal compromise. [8e9c53b469faa463-vuln]

### Investigating in-memory kernel patching
1. **Identify hooked kernel load functions**: Analyze the bootloader for hooks to `elf32_loadfile`, `elf64_loadfile`, or other kernel loading functions. These are the insertion points for in-memory patches. [8e9c53b469faa463-vuln]
2. **Dump kernel image before and after boot**: If possible, dump the kernel image immediately after bootloader execution and compare it to the on-disk kernel. Look for modifications to the MFS `md_image` section. [8e9c53b469faa463-vuln]
3. **Check for volatile filesystem artifacts**: After boot, list files in RAM-based filesystems (`/tmp`, `/var/tmp`, `/root`, web directories). Compare against a known-good baseline. Persistent backdoors across reboots that aren't in the firmware image indicate bootkit activity. [8e9c53b469faa463-vuln]

### Post-compromise forensics
1. **Extract XOR keys from bootkit samples**: If you recover a bootkit binary, reverse-engineer the XOR decryption routine to extract the key. FLASHHILL used a 20-byte repeating XOR key that changed between variants. Document the key for use in decrypting other artifacts. [8e9c53b469faa463-vuln]
2. **Timeline bootkit deployment**: Check appliance logs, backup timestamps, and firmware upgrade history to identify when the bootloader was replaced. Cross-reference with authentication logs and network traffic to identify initial access. [8e9c53b469faa463-vuln]
3. **Search for related malware on internal systems**: Bootkits on edge appliances are often paired with post-exploitation frameworks on internal systems. Check Windows servers behind the appliance for signs of lateral movement or memory-resident malware. [8e9c53b469faa463-vuln]

## Variant hypotheses
- **Other FreeBSD-based appliances**: pfSense, OPNsense, FreeNAS/TrueNAS, Juniper SRX (FreeBSD-based), and other network/storage appliances using FreeBSD bootloaders. The same bootkit techniques apply. [8e9c53b469faa463-vuln]
- **Linux bootkit equivalents**: GRUB and U-Boot bootloaders on Linux appliances can be similarly compromised. Check for hooks to kernel loading, initramfs patching, and trojanized utilities in `/bin` or `/usr/bin`. [8e9c53b469faa463-vuln]
- **UEFI bootkits on Windows/Linux servers**: The same persistence principle (compromise the bootloader to patch the OS before it runs) applies to UEFI Secure Boot bypass malware on servers. [8e9c53b469faa463-vuln]
- **Firmware-level implants in routers and IoT**: Many embedded devices use U-Boot or proprietary bootloaders. Similar hooks and in-memory patching techniques can be applied. [8e9c53b469faa463-vuln]

## Detection ideas
- **Bootloader integrity monitoring**: Regularly hash `/flash/boot/loader` (or equivalent bootloader path) on all appliances and alert on changes not tied to legitimate firmware updates. [8e9c53b469faa463-vuln]
- **RAM filesystem monitoring**: After boot, snapshot the contents of RAM-based filesystems and diff against a known-good baseline. Alert on unexpected PHP files, SUID binaries, or SSH keys. [8e9c53b469faa463-vuln]
- **Firmware upgrade anomaly detection**: Monitor file operations during firmware upgrades. Alert on backup-restore sequences targeting `/flash/boot/` or unusual invocations of `tar`, `gzip`, or `pkg` with boot-related files. [8e9c53b469faa463-vuln]
- **Entropy analysis of boot partitions**: Scan bootloader binaries for high-entropy sections that may contain encrypted payloads. Legitimate bootloaders have predictable entropy profiles. [8e9c53b469faa463-vuln]

## Pitfalls
- **Firmware reinstallation doesn't remove bootkits**: If the trojanized utility is part of the firmware image or the bootkit survives the upgrade process via backup-restore, reinstalling firmware will not clean the system. Manual bootloader replacement from a known-good source is required. [8e9c53b469faa463-vuln]
- **In-memory artifacts disappear on reboot**: The injected files in RAM disappear on reboot, but are recreated by the bootkit on next boot. If you reboot to "clean" the system, the compromise persists. [8e9c53b469faa463-vuln]
- **Hash-based detection alone is insufficient**: Attackers may preserve most of the legitimate bootloader and only patch small sections. Byte-for-byte comparison is more reliable than simple hash matching if you have known-good samples. [8e9c53b469faa463-vuln]
- **Trojanized utilities pass functional testing**: SMOKEHILL preserved full bsdtar functionality. Behavioral testing or fuzzing may not reveal compromise. Static analysis and binary diffing are required. [8e9c53b469faa463-vuln]

## Takeaways
- To find bootkit persistence on FreeBSD appliances, extract and diff `/flash/boot/loader` against known-good vendor hashes, then search RAM dumps for XOR-encrypted payload patterns referencing startup scripts, httpd.conf, and `/usr/bin/tar`—bootloaders rarely modify those paths legitimately. [8e9c53b469faa463-vuln]
- Firmware upgrade persistence via trojanized system utilities (tar, gzip, pkg) can be detected by comparing in-RAM `/usr/bin/*` ELF headers against on-disk `/flash` copies during boot; hooking archive extraction syscalls during upgrades may reveal backup-restore sequences targeting bootloaders. [8e9c53b469faa463-vuln]
- When investigating appliance compromise that survives firmware reinstallation, check the bootloader first. If the bootloader is compromised, it can reinfect the system on every boot regardless of what else you clean. [8e9c53b469faa463-vuln]
- Bootkit in-memory kernel patching leaves no persistent filesystem artifacts outside the bootloader itself. Focus forensic effort on the bootloader binary, RAM dumps immediately after boot, and comparing running system state to on-disk firmware. [8e9c53b469faa463-vuln]
- XOR encryption with repeating keys is common in bootkit payloads. When analyzing suspicious bootloaders, try XOR decryption with key lengths from 4 to 32 bytes and look for plaintext strings related to system paths, configuration files, or shell commands. [8e9c53b469faa463-vuln]

## Open questions
- What specific NetScaler vulnerability did PLUME CASTLE initially exploit to gain administrative access and deploy the bootkit? The post describes 'suspected NetScaler vulnerability' without CVE. [8e9c53b469faa463-vuln]
- How did the actor identify and harvest the per-variant 20-byte XOR keys used in FLASHHILL/SMOKEHILL encryption? Keys differ between May 2025 and July 2025 builds. [8e9c53b469faa463-vuln]
- Can the bootkit be detected via UEFI Secure Boot or other hardware-level integrity checks on appliances that support them? NetScaler appliances may not have Secure Boot, but other FreeBSD appliances might. [8e9c53b469faa463-vuln]

## Sources
- 8e9c53b469faa463-vuln: https://cloud.google.com/blog/topics/threat-intelligence/from-edge-appliances-to-fileless-windows-residency-plume-castle-deploys-flashhill-bootkit-and-coldstart-memory-only-framework/ (PLUME CASTLE FLASHHILL FreeBSD bootkit on NetScaler, SMOKEHILL trojanized tar, in-memory MFS patching)