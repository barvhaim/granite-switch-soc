---
agent: hunter
version: 1
updated: '2026-12-15'
last_confirmed: '2026-12-15'
sources: 1
claims: 23
single_source_claims: 22
uncited_claims: 1
confidence: low
from_proposal: 20261129-125421.json
---

# UEFI bootkits bypassing Secure Boot (Baton Drop / BlackLotus lineage, e.g. APT41 BlackX)

## When it applies
- Espionage (here, diplomatic bodies in Tajikistan, Uzbekistan and Turkmenistan, 2026) where a bootkit exploits CVE-2022-21894 (Baton Drop). It installs its own Machine Owner Keys and loads a signed malicious kernel driver at boot [4c3244e8ac89dd6d].
- Machines that are "fully patched" can still be exploitable: the Baton Drop fix only takes effect after an admin sets a registry flag and runs a scheduled task [4c3244e8ac89dd6d].

## Triage signals
- Installer launched with an encrypted payload file plus a key-like argument on the command line (two 12–16 character uppercase alphanumeric tokens), from ProgramData [4c3244e8ac89dd6d].
- File writes to `\EFI\Microsoft\Boot\` or `System32\drivers` by anything other than servicing (dism/wusa/TrustedInstaller) [4c3244e8ac89dd6d].
- New MOK enrolment: the first-stage sign of a Secure Boot bypass, before bootkit files appear [4c3244e8ac89dd6d].
- Security products losing kernel callbacks or ETW providers being tampered with. Opening bootkit files returns calc.exe instead, because the rootkit redirects file handles [4c3244e8ac89dd6d].
- A signed updater (googleupdate.exe) outside Program Files sideloading an OLLVM-obfuscated DLL next to a v8_context_snapshot.bin blob [4c3244e8ac89dd6d].
- A non-browser process polling several cloud drives (Google Drive, OneDrive, Yandex.Disk) for command files [4c3244e8ac89dd6d].

## Investigation path
1. Endpoint telemetry: find the installer and its encrypted companion file, and keep the command line. It may hold the decryption key [4c3244e8ac89dd6d].
2. Reverse the installer statically to see what it writes to the system and EFI partitions. Compare with public BlackLotus code to spot reuse [4c3244e8ac89dd6d].
3. Image the EFI System Partition and analyse it offline. Check the boot files and the certificate on the injected driver; check whether that certificate has been revoked [4c3244e8ac89dd6d].
4. Reverse the driver (callbacks removed, ETW patching, file protection), then the user-mode payloads (memory dumps, network) [4c3244e8ac89dd6d].
5. Attribution: combine PDB-path identifiers, OLLVM use, sideloading style and vendor reports. Here this pointed to APT41 / FishMonger. That combination is a clustering heuristic, not proof [4c3244e8ac89dd6d].
6. **Exposure:** check the registry and scheduled tasks for Baton Drop mitigation activation across the whole fleet, not just the patch KB [4c3244e8ac89dd6d].

## Detection ideas (reconstructed)
- File writes into EFI\Microsoft\Boot by anything other than servicing binaries. High FP during updates; correlate with other signals [4c3244e8ac89dd6d].
- Secure-Boot-Update scheduled task created by a process other than the expected system one [4c3244e8ac89dd6d].
- Exposure hunt: Secureboot registry flag changed with no Secure-Boot-Update task within 24 h, or the patch installed but never activated [4c3244e8ac89dd6d].
- googleupdate.exe/updater images outside Program Files loading a DLL from their own folder [4c3244e8ac89dd6d].
- Cloud-drive polling: 2 or more cloud storage providers and more than 10 connections from a non-browser process. Baseline sync clients first [4c3244e8ac89dd6d].
- What breaks these: rename the installer, change the key format, use a different updater to sideload. The patched-but-not-activated exposure hunt keeps working regardless.

## Pitfalls
- Being on the latest patches is not protection when a fix needs manual activation. Build activation-state checks for every such CVE [4c3244e8ac89dd6d].
- Disk-based scanners can be lied to by the rootkit. Do forensics offline or on an ESP image [4c3244e8ac89dd6d].
- One source (Kaspersky). Signer certificate and key values live in the IOC store [4c3244e8ac89dd6d].

## Sources
- 4c3244e8ac89dd6d-hunter: https://securelist.com/uefi-bootkit-blackx/121539/
