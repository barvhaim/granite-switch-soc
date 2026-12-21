---
agent: hunter
version: 1
updated: '2026-11-05'
last_confirmed: '2026-11-05'
sources: 1
claims: 31
single_source_claims: 31
uncited_claims: 0
confidence: low
from_proposal: 20261105-102649.json
---

# VirusTotal YARA-X process lineage detection (Livehunt with vt.behaviour.processes_list)

## When it applies
- You need to port Sigma detection rules that rely on ParentImage/parent process checks to VirusTotal Livehunt YARA-X format [b69e2617801cf8f8].
- You want to hunt retroactively across VirusTotal's corpus for behavioral patterns (process ancestry, file drops leading to execution, LOLBin chains) that don't have static file signatures [b69e2617801cf8f8].
- Suspicious process lineages are your starting point: mshta spawning shells, system binaries with wrong parents, scheduled tasks executing dropped files, headless console abuse [b69e2617801cf8f8].

## Triage signals (patterns that work in vt.behaviour telemetry)
- DCOM-launched mshta chains: mshta.exe parent is svchost.exe DcomLaunch, not Office application; grandparent (ancestor_names[1]) reveals the true origin (CVE-2017-0199 pattern) [b69e2617801cf8f8].
- System process masquerading: services.exe/smss.exe/lsass.exe with parent_name != wininit.exe, executed from non-standard paths (C:\Windows\System32\NlsLexicons0c1a\, temp directories) [b69e2617801cf8f8].
- Dropped file execution chain: files_written by one process later appears in name field of another process whose parent is Task Scheduler service (svchost.exe -s Schedule or taskeng.exe) [b69e2617801cf8f8].
- Headless console: PowerShell parent_name contains "--headless" (catches renamed conhost.exe) [b69e2617801cf8f8].
- .NET LOLBin credential theft: aspnet_compiler.exe/MSBuild.exe/RegAsm.exe has PowerShell/mshta in ancestor_names AND writes browser credential files (Login Data, Web Data, Cookies in User Data directories) [b69e2617801cf8f8].

## Investigation path (porting and testing workflow)
1. Identify the Sigma rule's parent-child relationship and image name conditions. Extract the ParentImage and Image field checks [b69e2617801cf8f8].
2. Port to YARA-X using `for any p in vt.behaviour.processes_list` with `p.parent_name` and `p.name` fields; use `icontains` (case-insensitive substring) not `==` or `endswith` because sandbox naming is inconsistent (quoted paths, unexpanded variables, case differences) [b69e2617801cf8f8].
3. Test against the original triggering sample hash in Livehunt rule tester. If it doesn't match, pull raw sandbox JSON to check path normalization issues (doubled backslashes in VMRay, command-line quoting in CAPE) [b69e2617801cf8f8].
4. For multi-level chains (grandparent, great-grandparent), use `p.ancestor_names[1]` (grandparent) or `for any a in p.ancestor_names` (any ancestor at any depth). This avoids PID-based linkage that breaks across sandbox reports [b69e2617801cf8f8].
5. Test against clean file corpus (324 clean signed files used in the research) to measure false positives. Remove problematic system processes (lsass.exe showed inconsistent parent attribution in 19/43 clean files) [b69e2617801cf8f8].
6. For file-drop-to-execution chains, correlate `files_written` from dropper process with `name` field of later process whose parent is a service (Task Scheduler, WMI). Use `icontains` substring match because VMRay sometimes doubles backslashes [b69e2617801cf8f8].
7. Deploy to Livehunt and monitor initial matches. Rules began matching within minutes of live deployment in the research [b69e2617801cf8f8].
8. Compare ancestor-based version against parent-only version on real malicious corpus: the .NET LOLBin rule with ancestor check matched 5 additional malicious samples vs parent-only on a 420 malicious + 324 clean test set [b69e2617801cf8f8].

## Detection ideas
- **YARA-X mshta spawns shell (direct parent check)**: Port of Sigma 03cc0c25. Misses renamed mshta.exe (no OriginalFileName in sandbox data) and DCOM-launched chains where parent is svchost, not Office [b69e2617801cf8f8].
```yara
import "vt"

rule mshta_spawns_shell {
  meta:
    description = "Port of Sigma 03cc0c25 (Suspicious MSHTA Child Process)"
  condition:
    for any p in vt.behaviour.processes_list : (
      p.parent_name icontains "mshta.exe" and
      (
        p.name icontains "cmd.exe" or
        p.name icontains "powershell" or
        p.name icontains "pwsh" or
        p.name icontains "wscript" or
        p.name icontains "cscript" or
        p.name icontains "bash.exe" or
        p.name icontains "reg.exe" or
        p.name icontains "regsvr32" or
        p.name icontains "bitsadmin"
      )
    )
}
```
- **YARA-X DCOM-launched mshta chain (grandparent check)**: Catches CVE-2017-0199 where Office uses DCOM object request → svchost.exe DcomLaunch → mshta.exe → shell. Trivial evasion: change service launch method [b69e2617801cf8f8].
```yara
import "vt"

rule dcom_mshta_spawns_shell {
  condition:
    for any p in vt.behaviour.processes_list : (
      (p.name icontains "cmd.exe" or p.name icontains "powershell") and
      p.parent_name icontains "mshta.exe" and
      p.ancestor_names[1] icontains "svchost.exe" and
      p.ancestor_names[1] icontains "dcomlaunch"
    )
}
```
- **YARA-X fake services.exe with wrong parent**: Does not check lsass.exe due to sandbox inconsistencies (19/43 clean files had lsass parent as services.exe). Evaded by renaming or injection [b69e2617801cf8f8].
```yara
import "vt"

rule fake_services_wrong_parent {
  condition:
    for any p in vt.behaviour.processes_list : (
      p.name iendswith "\\services.exe" and
      p.parent_name != "" and
      not p.parent_name icontains "wininit.exe"
    )
}
```
- **YARA-X dropped system binary executed**: Requires both file copy and process execution visible in same sandbox run. Checks if services.exe/smss.exe/etc. in files_copied destination later appears in processes_list name [b69e2617801cf8f8].
```yara
import "vt"

rule copy_with_system_name_is_executed {
  condition:
    for any c in vt.behaviour.files_copied : (
      (
        c.destination iendswith "\\services.exe" or
        c.destination iendswith "\\smss.exe" or
        c.destination iendswith "\\lsass.exe" or
        c.destination iendswith "\\csrss.exe" or
        c.destination iendswith "\\svchost.exe" or
        c.destination iendswith "\\wmiprvse.exe" or
        c.destination iendswith "\\taskhostw.exe" or
        c.destination iendswith "\\conhost.exe"
      ) and
      for any p in vt.behaviour.processes_list : (
        p.name icontains c.destination and
        p.parent_name != ""
      )
    )
}
```
- **YARA-X headless console runs PowerShell**: Checks for --headless flag in parent_name rather than conhost.exe name to catch renamed conhost. Does not match legitimate terminal emulator pseudo-console (those don't spawn shells) [b69e2617801cf8f8].
```yara
import "vt"

rule headless_console_runs_powershell {
  condition:
    for any p in vt.behaviour.processes_list : (
      (p.name icontains "powershell" or p.name icontains "pwsh") and
      p.parent_name icontains "--headless"
    )
}
```
- **YARA-X scheduled task runs dropped file**: Links dropper's files_written to later execution via Task Scheduler parent. VMRay path normalization (doubled backslashes) can break substring match; ancestor_names check is fallback. Evaded if task delay exceeds sandbox runtime [b69e2617801cf8f8].
```yara
import "vt"

rule task_scheduler_runs_dropped_file {
  condition:
    for any run in vt.behaviour.processes_list : (
      (
        run.parent_name icontains "-s schedule" or
        run.parent_name icontains "taskeng.exe"
      ) and
      for any dropper in vt.behaviour.processes_list : (
        for any f in dropper.files_written : (
          (f iendswith ".exe" or f iendswith ".dll" or f iendswith ".vbs" or
           f iendswith ".js" or f iendswith ".ps1" or f iendswith ".bat" or
           f iendswith ".cmd") and
          run.name icontains f
        )
      )
    )
}
```
- **YARA-X .NET LOLBin touches browser logins (ancestor version)**: Ancestor check catches multi-level chains (aspnet_compiler spawning aspnet_compiler). Matched 5 additional samples vs parent-only on 420 malicious + 324 clean test set [b69e2617801cf8f8].
```yara
import "vt"

rule dotnet_lolbin_touches_browser_logins {
  condition:
    for any p in vt.behaviour.processes_list : (
      (
        p.name icontains "aspnet_compiler.exe" or
        p.name icontains "regasm.exe" or
        p.name icontains "regsvcs.exe" or
        p.name icontains "msbuild.exe" or
        p.name icontains "installutil.exe" or
        p.name icontains "addinprocess"
      ) and
      for any a in p.ancestor_names : (
        a icontains "powershell" or
        a icontains "wscript" or
        a icontains "cscript" or
        a icontains "mshta"
      ) and
      for any f in p.files_written : (
        f icontains "\\User Data\\" and
        (f icontains "\\Login Data" or f icontains "\\Web Data" or f icontains "\\Cookies")
      )
    )
}
```

## Pitfalls
- Use `icontains` on executable names, never `==` or `startswith` with full paths. Sandbox naming is inconsistent: CAPE quotes command lines, Zenbox prepends image path, HABO gives only .exe name, environment variables often unexpanded [b69e2617801cf8f8].
- When a rule should match known samples but doesn't, check raw sandbox JSON first for path normalization issues (doubled backslashes in VMRay, case differences). `ancestor_names` checks are more resilient than substring matching `files_written` against `process.name` [b69e2617801cf8f8].
- Test every parent-based rule against clean files before deployment. Sandboxes report legitimate system process parentage inconsistently: lsass.exe parent in 19/43 clean files; baseline what telemetry actually says, not OS spec [b69e2617801cf8f8].
- For multi-level process chains, always use `ancestor_names` array over nested loops. It's pre-built per sandbox report so never mixes PIDs across reports. `ancestor_names[1]` is grandparent, `[2]` is great-grandparent; `for any a in p.ancestor_names` catches the chain at any depth [b69e2617801cf8f8].
- Behavioral rules that check what a process is + what's above it + what it wrote are harder to evade than flat IOC lists. An actor must change the entire chain, not just rename one binary [b69e2617801cf8f8].
- Not all scheduled tasks fire within sandbox analysis windows (2-5 minutes typical). A task with 10-minute delay won't show execution in telemetry [b69e2617801cf8f8].
- Intelligence search with `behavior_processes:"<string>"` finds candidate hashes first, then write the parent-aware rule and test in Livehunt editor. Search finds noise, rule filters it by ancestry [b69e2617801cf8f8].
- Livehunt rule tester can rebuild vt module for files analyzed before `parent_name` and `ancestor_names` fields existed, so you can test against old samples [b69e2617801cf8f8].

## Sources
- b69e2617801cf8f8-hunter: https://blog.virustotal.com/2026/10/process-trees-in-livehunt-yara-rules.html
