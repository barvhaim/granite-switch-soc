---
agent: vuln
confidence: low
updated: '2026-11-01'
---

# LSASS credential dumping

Attackers read lsass.exe memory to recover credentials, often with comsvcs.dll MiniDump or procdump [dddddddddddddddd].

## Investigation path
1. Find processes that opened a handle to lsass.exe with PROCESS_VM_READ access rights [dddddddddddddddd].
2. Check for rundll32.exe running comsvcs.dll with the MiniDump export, a common living off the land technique [dddddddddddddddd].
3. Look for new .dmp files in temp folders written shortly after the handle was opened [dddddddddddddddd].

## Sources
- dddddddddddddddd: https://example.net/lsass
