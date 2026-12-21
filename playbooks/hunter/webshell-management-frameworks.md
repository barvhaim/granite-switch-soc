---
agent: hunter
version: 1
updated: '2026-12-15'
last_confirmed: '2026-12-15'
sources: 2
claims: 38
single_source_claims: 36
uncited_claims: 0
confidence: medium
from_proposal: 20261205-220045.json
---

# Webshell management frameworks (AntSword, China Chopper lineage) and webshells planted on app/backup servers

## When it applies
- A public-facing app (SharePoint, Exchange, Ivanti EPMM, Trimble Cityworks, backup consoles) was exploited and a one-line eval() stub or JSP/ASPX shell is suspected. Operators include APT41, Earth Lusca, APT15/Ke3chang, Dalbit, CL-UNK-1068, UAT-6382 [08e392865a771e74].
- Backup software servers (AhsayCBS, Veeam) are compromised and webshells, miners and implants are layered on top [3c047d6850b2ba02].
- You have research about a webshell *framework* (not an incident). Do source-code review first, then write detections [08e392865a771e74].

## Triage signals
- GET to a newly written script file followed within seconds by POSTs. Unit 42 measured 35 s from webshell write to first AntSword command, and ~40 s from CVE-2019-0604 exploitation to first GET [08e392865a771e74].
- POSTs to .php/.aspx/.jsp with six randomly named parameters (lowercase letter + hex), or 150–250 junk parameters, multipart or chunked bodies, no Referer, and a different User-Agent on each request [08e392865a771e74].
- Plaintext AntSword PHP preamble in the body: `@ini_set("display_errors", "0");@set_time_limit(0);` plus a `get_magic_quotes_gpc` polyfill and an open_basedir chdir("..") loop [08e392865a771e74].
- Web worker (w3wp, httpd, java/tomcat, cbssvcX64.exe) spawning cmd/powershell/whoami/nltest [08e392865a771e74][3c047d6850b2ba02].
- New .jsp files in vendor web dirs (AhsayCBS `webapps\cbs`, `webapps\rps`), random six-character folders, and Linux-style paths on Windows (C:\opt, C:\usr, C:\home) left by cross-platform exploit sprays [3c047d6850b2ba02].
- Shells that accept only keyed parameters and return 404 on mismatch, or HMAC-SHA256-signed requests carrying timestamp/nonce/auth parameters [3c047d6850b2ba02].
- SYSTEM scheduled task running every minute that checks tasklist for a miner and restarts it, with a backdated start time [3c047d6850b2ba02].

## Investigation path
### A. Researching a framework (source-code route)
1. Clone the framework and its plugin repos (AntSwordProject/antSword, AwesomeEncoder, As-Exploits) and map the encoder/decoder modules per shell type. AntSword has 13 shell types: PHP 4 built-in encoders (base64, chr, chr16, rot13), ASPX 3, ASP 2, JSP 0. AwesomeEncoder adds 14 more, including AES-128-ECB and dynamic XOR [08e392865a771e74].
2. Read the parameter-generation code (`source/core/base.js` argv()/format()). AntSword uses six random parameter names instead of China Chopper's fixed z0/z1/z2. Secondary parameters (command, path) are filled by `#{base64::...}` tags, so they **stay base64 even when the main payload is RSA/AES**. Use this leak as your detection [08e392865a771e74].
3. Reverse the command-execution template (`source/core/php/template/command.js`). It falls back through nine methods: system, passthru, shell_exec, exec, popen, proc_open → antsystem() → Shellshock (CVE-2014-6271) via putenv + error_log/mail → Windows COM WScript.Shell [08e392865a771e74].
4. Trace transport evasion in `modules/request.js` together with CHANGELOG.md: multipart (2018) → chunked with AntRead splitting 16 keywords mid-string across chunks (2019) → addMassData with 150–250 junk parameters (2020) → RAW mode (2021) → WebSocket upgrade (v2.1.15, 2022). Random User-Agent arrived in v2.1.11 and newbase64 with a random prefix in v2.1.9 [08e392865a771e74].
5. Dynamic-key encoders. The cookie variant uses MD5(random_hex).substr(6) as a 26-char XOR key in PHPSESSID, unique per request. The time variant uses MD5(yyyy-MM-dd HH:mm) in PRC time, so the key changes every minute. Neither has a key-exchange handshake (unlike Behinder), so network-only detection is blind [08e392865a771e74].
6. Compare in-the-wild samples to the defaults. In the Ivanti EPMM case, renaming variables ('k' instead of 'ant') and appending the shell to 403.jsp was enough to defeat file YARA [08e392865a771e74].

### B. Responding on a host
1. Filesystem sweep of vendor web dirs for new .jsp/.aspx/.php files, random-named folders and Linux-style paths on Windows. Hash-match across hosts: byte-identical shells written seconds apart point to scripted deployment [3c047d6850b2ba02].
2. Static analysis of each shell. AhsayCBS.jsp extracts an AES-encrypted Java class from the PNG LSB pixel data and loads it through a custom ClassLoader stored under the QuCh attribute. nsmind.jsp uses HMAC-signed exec/cd/upload/download and can download files up to 4 GB in chunks [3c047d6850b2ba02].
3. Scheduled tasks: inspect the task XML for every-minute SYSTEM tasks that run tasklist and restart a binary from SysWOW64, and for backdated start dates [3c047d6850b2ba02].
4. Look for embedded Python under the SYSTEM profile and deobfuscate it (base64 → lzma → marshal). The implant in this case was keyed to SHA-256(MachineGuid) plus a marker file and loaded a reflective DLL. If it won't run in your lab, check for the missing marker [3c047d6850b2ba02].
5. Pivot to backup credential stores on the same estate: PowerShell (often via WMI) querying the VeeamBackup database and decrypting with DPAPI, matching the NetExec Veeam module [3c047d6850b2ba02].
6. Check Defender exclusions added for ProgramData, Windows, temp folders and the vendor service binary [3c047d6850b2ba02].
7. Correlate access-log entries for the exploit endpoint (AhsayCBS: UpdateReceivers.do) with your webshell write times, and check they predate the hotfix [3c047d6850b2ba02].

## Detection ideas
- YARA/Suricata on the plaintext PHP preamble (copied from the card's reconstruction). Any encoder defeats it, so treat it as a low-skill-operator tripwire [08e392865a771e74].
```yara
rule AntSword_PHP_Preamble {
  strings:
    $preamble = "@ini_set(\"display_errors\", \"0\");@set_time_limit(0);" nocase
    $magic_quotes = "if(!function_exists(\"get_magic_quotes_gpc\")){function get_magic_quotes_gpc(){return 0;}}" nocase
    $open_basedir = "$opdir=@ini_get(\"open_basedir\");" nocase
    $chdir_loop = "for($i=0;$i<sizeof($cntarr);$i++){@chdir(\"..\")"
  condition:
    2 of them
}
```
- **Secondary-parameter leak hunt (heuristic):** on a WAF or decrypting proxy, base64-decode every POST parameter to script endpoints and alert on whoami/ipconfig/net /nltest/mimikatz/cmd /c. Also flag base64-like values with a 1–3-character prefix, which is the newbase64 workaround [08e392865a771e74]. The false-positive rate on apps that legitimately post base64 is unknown.
- **Request-structure hunt:** at least 6 parameters matching `[a-z][0-9a-f]{10,20}=` with long values, or at least 150 parameters, POST to a script endpoint with no Referer. Baseline parameter counts per app first. Upload-heavy apps are noisy [08e392865a771e74].
- **GET→POST correlation:** a GET to a script URI written in the last 24 h, followed within 60 s by POSTs from the same source. Add score for chunked/multipart transport or a WebSocket upgrade to that URI [08e392865a771e74].
- **Web worker child processes (KQL).** The card's version queried DeviceNetworkEvents for command lines, which is wrong. Use process events instead [08e392865a771e74][3c047d6850b2ba02]:
```kql
DeviceProcessEvents
| where InitiatingProcessFileName in~ ("w3wp.exe","httpd.exe","java.exe","tomcat.exe","cbssvcX64.exe")
| where FileName in~ ("cmd.exe","powershell.exe","pwsh.exe","whoami.exe","nltest.exe","net.exe","ipconfig.exe","certutil.exe")
| summarize cmds=make_set(ProcessCommandLine), n=count() by DeviceName, InitiatingProcessFileName, bin(Timestamp, 1m)
| where n >= 3
```
- Sigma: `ParentImage|endswith '\cbssvcX64.exe'` and Image cmd/powershell/pwsh (reconstructed). Baseline legitimate AhsayCBS children first [3c047d6850b2ba02].
- File event: directories named C:\opt, C:\usr or C:\home created on Windows servers. These are high-fidelity tells of a cross-platform spray [3c047d6850b2ba02].
- KQL: python.exe/pythonw.exe running from `\Users\SYSTEM\` or `\config\systemprofile\`, excluding real Python installs [3c047d6850b2ba02].
- Access log: POSTs carrying timestamp=, nonce= and auth= parameters together (the nsmind-style signed API) [3c047d6850b2ba02].

## Pitfalls
- AntSword's own authors say the built-in base64 encoder is already a WAF signature. If you catch base64 traffic you found a low-skill operator. Mature operators use chr, AES, XOR or custom encoders [08e392865a771e74].
- File YARA on default shell strings is broken by trivial variable renames (Ivanti EPMM case) [08e392865a771e74].
- WebSocket mode targets WAFs/IDS that skip upgraded connections. Check that your sensor inspects ws:// after the upgrade [08e392865a771e74].
- The card's KQL/Sigma for IIS assume POST parameters show up in cs-uri-query. They usually don't (they're in the body). You need body logging or a WAF [08e392865a771e74].
- Webshell code paths share families (Behinder, Godzilla, ASPXSpy). Don't attribute from the tool alone [08e392865a771e74].
- On backup servers, assume backup credential stores were read. Rotate Veeam/Ahsay stored credentials even if no lateral movement is seen [3c047d6850b2ba02].

## Sources
- 08e392865a771e74-hunter: https://osintteam.blog/threat-analysis-antsword-webshell-management-framework-254a2cf183c8?source=rss----2983bc435765---4
- 3c047d6850b2ba02-hunter: https://www.huntress.com/blog/ahsaycbs-webshells
