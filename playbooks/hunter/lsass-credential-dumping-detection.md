---
agent: hunter
version: 1
updated: '2026-12-15'
last_confirmed: '2026-12-15'
sources: 2
claims: 29
single_source_claims: 25
uncited_claims: 1
confidence: medium
from_proposal: 20261205-215537.json
---

# LSASS credential dumping: detection coverage, prevention controls and attacker fallbacks

## When it applies
- Any intrusion where credential access from LSASS memory is likely (T1003.001), via comsvcs.dll MiniDump through rundll32, Mimikatz variants, procdump -ma, taskmgr dumps, or injection-based dumpers [8e301d27740dec27]. It also appears inside agent-driven intrusions [2d4c06c5e27ca294].
- **Reading a vendor test or coverage report** (e.g. Microsoft's write-up of AV-Comparatives' 15-case LSASS test). This is product testing, not an incident. Your job is to turn the test-case list into your own coverage matrix, not to investigate hosts [8e301d27740dec27].

## Triage signals
- rundll32 loading comsvcs.dll with a MiniDump export, often with a PID instead of 'lsass' [8e301d27740dec27][2d4c06c5e27ca294].
- procdump with `-ma` against lsass (name or PID). taskmgr.exe writing a .dmp of lsass [8e301d27740dec27].
- PowerShell Invoke-Mimikatz (PoshC2, Empire variants) in script-block logs [8e301d27740dec27].
- Writes to `HKLM\SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest\UseLogonCredential` = 1. Attackers do this when direct dumping fails, to force plaintext creds into memory. Defender names it Behavior:Win32/WDigestNegMod.B [8e301d27740dec27].
- Evasive cases in the test set: process herpaderping, reflective DLL injection, RunPE snapshot, alternative snapshot APIs, silent process exit, MalSecLogon [8e301d27740dec27].
- Follow-on: pass-the-hash, then PsExec/WMI/RDP lateral movement [8e301d27740dec27].

## Investigation path A: coverage testing from a vendor report (the missed job)
1. **Rank techniques by real-world frequency first.** Microsoft aggregated March–August 2022 telemetry. The most frequent were comsvcs via rundll32, Mimikatz variants, procdump and taskmgr, mapped to actors (rundll32+comsvcs: DEV-0270; taskmgr: DEV-0300). Prioritise those in your own tests [8e301d27740dec27].
2. **Baseline run with default settings** (no ASR, no PPL) in a lab: execute each test case and record prevented / detected-only / missed. Microsoft's first run prevented 11 of 15 and alerted on 3 more [8e301d27740dec27].
3. **Analyse failures from the test logs:** for each miss, which telemetry existed (process access, image load, file create) and what logic would catch it [8e301d27740dec27].
4. **Improve, then retest** until the gaps close. Microsoft reached 15/15 after shipping fixes [8e301d27740dec27].
5. **Retest with the generic control enabled** (the ASR rule 'Block credential stealing from the Windows local security authority subsystem'). It alone blocked all 15. Run audit mode first to find FPs [8e301d27740dec27].
6. **Test the fallback:** after blocking dumping, confirm you alert on the WDigest UseLogonCredential change [8e301d27740dec27].
7. Include public and modified/private variants. Signature coverage of stock Mimikatz says little about behavioural coverage [8e301d27740dec27].

## Investigation path B: suspected dump on a real host
1. Pull process creation and process access (Sysmon 10 / MDE OpenProcessApiCall) events targeting lsass.exe, and any .dmp creation, around the alert [8e301d27740dec27].
2. Check the WDigest key and whether PPL (RunAsPPL) and Credential Guard are on. Win11 22H2 enterprise enables them by default; older hosts are higher risk [8e301d27740dec27].
3. Correlate even blocked attempts with later lateral movement (PsExec, WMI, RDP) and NTLM logons that look like pass-the-hash, to size the blast radius [8e301d27740dec27].

## Detection ideas
- **comsvcs MiniDump without the 'lsass' string (Sigma, reconstructed):** catches the PID evasion. A broader variant drops the filter entirely, since any comsvcs MiniDump is rare [2d4c06c5e27ca294][8e301d27740dec27].
```sigma
title: LSASS Dump via comsvcs.dll MiniDump
status: test
logsource:
  product: windows
  category: process_creation
detection:
  selection:
    Image|endswith: '\rundll32.exe'
    CommandLine|contains|all: ['comsvcs', 'MiniDump']
  condition: selection
falsepositives:
  - Legitimate diagnostics (very rare)
level: critical
```
This breaks if the export is called by ordinal (`#24`), so add `CommandLine|contains: '#24'` with comsvcs. The ordinal is my own knowledge; verify it on your Windows build.
- **procdump -ma on lsass:** match on the OriginalFileName/Description of procdump to survive renames, plus `-ma` and (`lsass` or a numeric PID arg). Baseline admin troubleshooting [8e301d27740dec27].
- **taskmgr dump:** taskmgr.exe creating `lsass*.dmp` (FileCreate) [8e301d27740dec27].
- **WDigest downgrade (registry, high fidelity):** a value set on `...\SecurityProviders\WDigest\UseLogonCredential` to 1 by any process [8e301d27740dec27].
- **Behavioural (engine-agnostic):** handle opens to lsass.exe with read-memory rights from unusual processes (not AV/EDR/backup). This catches the injection and API-variant cases that command-line rules miss. Baseline security tooling first [8e301d27740dec27].
- **Controls:** enable the LSASS ASR rule with tamper protection, PPL and Credential Guard. Track coverage gaps as a hunt target list [8e301d27740dec27].

## Pitfalls
- Don't plan endpoint forensics for a vendor-testing post. Extract the technique list and the coverage method instead [8e301d27740dec27].
- Command-line rules miss herpaderping, reflective injection and direct-API dumpers. Pair them with process-access telemetry or ETW [8e301d27740dec27].
- The source is a 2022 vendor post about its own product, so the coverage claims are self-reported. Run the tests yourself [8e301d27740dec27].
- PPL is bypassable with kernel access (vulnerable drivers). PPL being on is not proof that no dump happened [8e301d27740dec27].

## Sources
- 8e301d27740dec27-hunter: https://www.microsoft.com/en-us/security/blog/2022/10/05/detecting-and-preventing-lsass-credential-dumping-attacks/
- 2d4c06c5e27ca294-hunter: https://securelist.com/tr/cyberstrikeai-attacks/121715/
