---
agent: threat
version: 1
updated: '2026-12-15'
last_confirmed: '2026-12-15'
sources: 1
claims: 15
single_source_claims: 15
uncited_claims: 0
confidence: low
from_proposal: 20261206-031301.json
---

# PPL bypass via service DLL or svchost downgrade (BYOVSDLL / custom ServiceMain) for LSASS dumping and EDR tampering

## When it applies
- An admin-level attacker needs to dump PPL-protected LSASS or kill EDR processes running as Anti-Malware PPL, without a vulnerable kernel driver. [01eee74796beb9b1]
- Unit 42's PPLhost PoC demonstrated two techniques; no in-the-wild use is reported. [01eee74796beb9b1]

## Triage signals
- Writes under `HKLM\SYSTEM\CurrentControlSet\Services\*` to LaunchProtected, ServiceDll, ObjectName or RequiredPrivileges (e.g. TapiSrv set to LaunchProtected=2, SYSTEM, SeDebugPrivilege). [01eee74796beb9b1]
- Catalog (.cat) files installed together with service changes. The catalog makes an old DLL without an embedded signature validate. [01eee74796beb9b1]
- svchost.exe running from outside System32, especially an older build with an embedded signature. [01eee74796beb9b1]
- A registry ServiceMain value pointing to an unexpected export (e.g. a werui.dll export that writes a full memory dump). [01eee74796beb9b1]

## Investigation path (how the technique was built, and so what to look for)
1. **Technique 1, BYOVSDLL:** take an old signed service DLL with a public exploit (a tapisrv.dll use-after-free). Copy it plus its catalog from an older Windows build. Repoint the service and set it to launch as PPL with SYSTEM and debug privilege, restart it, then trigger the UAF to run shellcode inside PPL. Look for: catalog install → service registry change → service restart → handles to LSASS/EDR. [01eee74796beb9b1]
2. **Technique 2, custom ServiceMain:** StartServiceW passes parameters to ServiceMain, so any export in a PCA-signed DLL with an argc/argv-compatible signature can be called. Modern svchost blocks custom ServiceMain under PPL, so the attacker brings an older svchost.exe. Look for: an old svchost version or timestamp outside System32, plus a ServiceMain value naming a non-standard export. [01eee74796beb9b1]
3. **Compare binary versions with the dates mitigations were introduced** to show a deliberate downgrade. [01eee74796beb9b1]
4. **Expect LSASS access that does not look like Mimikatz**: dumps written by a service process via a signed DLL export, not by OpenProcess from a tool. [01eee74796beb9b1]

## Detection ideas
- Monitor the four service registry values on all services. [01eee74796beb9b1]
- Alert on svchost.exe outside System32, and on .cat installs that coincide with service changes. [01eee74796beb9b1]
- Alert on PROCESS_VM_READ/WRITE/TERMINATE handles to LSASS or EDR processes from svchost or other unusual PPL processes. [01eee74796beb9b1]

## Pitfalls
- "Needs admin" is not "out of scope"; registry tampering and version mismatches are the detection points. [01eee74796beb9b1]
- Credential Guard (LSAISO in VTL1) protects credentials even from code running as PPL; recommend it. [01eee74796beb9b1]

## Sources
- 01eee74796beb9b1-threat: https://unit42.paloaltonetworks.com/bypassing-windows-ppl-pplhost/
