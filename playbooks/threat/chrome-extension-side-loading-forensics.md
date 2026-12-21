---
agent: threat
version: 1
updated: '2026-12-15'
last_confirmed: '2026-12-15'
sources: 1
claims: 50
single_source_claims: 27
uncited_claims: 23
confidence: low
from_proposal: 20261120-185509.json
---

# Chrome extension side-loading investigation and MultiPlug adware family forensics

## When it applies
- Chrome extensions found in side-loaded paths outside the user profile (`C:\Programdata\<extension-id>\` or `C:\Users\<user>\AppData\Local\<extension-id>\`).
- Reports of extensions not present on Chrome Web Store but installed on endpoints.
- Investigations of adware, infostealer, or web-inject families delivered via browser extensions.
- Malware samples that drop browser extension files as part of their payload.
- MultiPlug adware family and its variants (Adware.MultiPlug, JS/Adware.MultiPlug).

## Triage signals
- Extension directories in `C:\Programdata\<random-32-char-id>\` with manifest.json, content scripts, and background pages, but not in standard Chrome profile paths. [04f6cfff005a1a8d]
- Chrome Web Store query for extension ID returns `error-unknownApplication` (not legitimate install). [04f6cfff005a1a8d]
- VirusTotal detections for content.js or background scripts (ESET JS/Adware.MultiPlug, Kaspersky AdWare.Script.Generic). [04f6cfff005a1a8d]
- JavaScript files with `eval(chrome.extension.sendMessage({m:1}))` or similar message-passing patterns that execute arbitrary code. [04f6cfff005a1a8d]
- localStorage wrappers caching payloads (`lsdb.js` pattern: stores `scode`, `url`, `epoch` keys). [04f6cfff005a1a8d]
- 7-Zip SFX (`.sfx.exe`) installers or parent samples in VirusTotal relationships. [04f6cfff005a1a8d]

## Investigation path
1. **When you find a Chrome extension in a side-loaded path (`C:\Programdata\<id>\` or similar), immediately check Chrome Web Store and ChromeStats presence.** Use Chrome update server API, ChromeStats service, and OpenSearch (30-day) to confirm whether the extension ID is legitimate. An `error-unknownApplication` response confirms the extension is not on the Web Store and was side-loaded via installer or policy, not user-installed. [04f6cfff005a1a8d]
2. **Query VirusTotal by hash for all extension files (manifest.json, content.js, background scripts, utility scripts).** Look for:
   - Detection counts and vendor labels (ESET JS/Adware.MultiPlug.M/N, Kaspersky AdWare.Script.Generic)
   - First-seen dates to establish campaign timeline
   - Execution parents or bundled-with relationships to find parent installers (7-Zip SFX, MSI, other droppers)
   [04f6cfff005a1a8d]
3. **Pivot on file hash to parent samples via VirusTotal execution parents or bundled-with relationships.** For MultiPlug family, the same `content.js` and `lsdb.js` hashes appear under 100+ different extension IDs, all dropped by `7zS.sfx.exe` installers. Installer domains: `newyourbookinstall.info`, `zipbookinstall.info`. This pivot reveals campaign scope and infrastructure. [04f6cfff005a1a8d]
4. **Static analysis of content scripts and background pages:**
   - **content.js message passing:** Look for `chrome.extension.sendMessage({m:1})` or `{m:2}` calls that send messages to background page, then `eval()` the response in page context. This enables arbitrary JavaScript execution on all matched sites.
   - **lsdb.js localStorage payload cache:** Check for localStorage wrappers that store `scode` (payload code), `url` (C2 endpoint), `epoch` (timestamp). This caches the payload to avoid repeated C2 fetches.
   - **Background script obfuscation:** MultiPlug uses string-table obfuscation (e.g., `r0w60` array) and custom base64 variants (`zycript` alphabet) to hide C2 domains. Decode these to extract infrastructure.
   [04f6cfff005a1a8d]
5. **Decode background script to extract C2 infrastructure.** For MultiPlug:
   - Deobfuscate string tables and custom base64 (e.g., `zycript.encode`)
   - Extract C2 beacon endpoints (e.g., `/sync/?q=<encoded-fingerprint>`)
   - List failover C2 domains (MultiPlug typically includes 9+ domains in rotation with 0-24h backoff)
   - Document fingerprint data sent in beacons: machine IDs (`ssd`, `hid`, `ind`, `exid`), campaign tags (`pid`, `regd` timestamp), extension name (`xname`)
   [04f6cfff005a1a8d]
6. **Check C2 infrastructure status via DNS resolution, VirusTotal history, and OpenSearch events (7d/30d).** For dead infrastructure (common with historical adware campaigns), check VirusTotal URL relationships for stored `/sync/` or similar endpoint URLs. Even if response bodies are not stored, failover parameters (`&err=1&errurl=...&atmp=N`) reveal backup domains. [04f6cfff005a1a8d]
7. **Analyze manifest.json declared permissions vs actual API usage.** Trace whether background page or content scripts actually call declared APIs (`cookies`, `management`, `notifications`, `contextMenus`). For MultiPlug, permissions are often declared but unused (template leftovers). Content scripts in isolated world cannot call `chrome.cookies` or `chrome.management` APIs even if manifest declares them. [04f6cfff005a1a8d]
8. **For MultiPlug family specifically:** Stable `content.js` + `lsdb.js` hashes across 100+ random extension IDs. Pivot on these hashes, not the extension ID. Background script uses custom base64 (`zycript`) and string-table obfuscation; decode to extract C2 list. [04f6cfff005a1a8d]

## Detection ideas
- File creation in `C:\Programdata\<extension-id>\` or similar side-loaded paths with `manifest.json` + content/background scripts by non-browser processes (installers, droppers). [04f6cfff005a1a8d]
- Chrome Web Store API queries returning `error-unknownApplication` for installed extension IDs. [04f6cfff005a1a8d]
- VirusTotal detections for `content.js` or `lsdb.js` files matching known MultiPlug hashes (check against known-bad hash list). [04f6cfff005a1a8d]
- JavaScript files with `eval(chrome.extension.sendMessage({m:1}))` or `eval(chrome.extension.sendMessage({m:2}))` patterns. [04f6cfff005a1a8d]
- HTTP beacons to `/sync/?q=<base64>` on known MultiPlug C2 domains with custom base64 prefixes (`C6qUo`, `hfZ9o`). [04f6cfff005a1a8d]
- localStorage keys `scode`, `url`, `epoch` created by browser extension contexts. [04f6cfff005a1a8d]

## YARA signature
```yara
rule MultiPlug_ContentJS_eval {
  meta:
    description = "Matches MultiPlug content.js message-eval pattern"
    source = "04f6cfff005a1a8d-threat"
  strings:
    $a = "{m:1}"
    $b = "{m:2}"
    $c = "eval("
    $d = "sendMessage"
  condition:
    all of them and filesize < 2KB
}
```

## Response checks
- Remove side-loaded extension directories from affected systems.
- Rotate credentials for any accounts accessed from browsers where the extension was active (localStorage and cookies were accessible).
- Block installer domains (`newyourbookinstall.info`, `zipbookinstall.info`) and C2 domains at network perimeter.
- Audit endpoint software deployment policies to prevent side-loading via registry/policy manipulation.
- Check for other extension IDs dropped by the same installer hash (VirusTotal execution parents).

## Pitfalls
- Declared manifest permissions may be template leftovers; trace actual API calls in background and content scripts to confirm capability. Content scripts in isolated world cannot call `chrome.cookies` or `chrome.management` even if manifest declares them. [04f6cfff005a1a8d]
- For dead C2 infrastructure, absence of live payload does not mean the extension is harmless—historical VirusTotal data and failover parameters reveal the full infrastructure scope. [04f6cfff005a1a8d]
- MultiPlug family: 100+ extension IDs share identical `content.js`/`lsdb.js` hashes. Pivot on file hashes, not extension IDs, to cluster samples and find parent installers. [04f6cfff005a1a8d]
- VirusTotal may have `/sync/` URLs but no stored response bodies; failover parameters (`&errurl=`) in error URLs reveal backup domains even when primary C2 is dead. [04f6cfff005a1a8d]
- When extension files are side-loaded to `C:\Programdata\<id>\` outside the Chrome profile, the path structure itself is a forensic indicator—document it, not just the file contents. [04f6cfff005a1a8d]

## Open questions
- What is the actual payload delivered in `scode` for MultiPlug? VirusTotal has 100+ `/sync/` URLs but no stored response bodies; a live fetch would reveal operator IP. [04f6cfff005a1a8d]
- Are any of the 12 failover C2 domains (`thebestfiles.co.il`, `operationsfiles.com`, `syncjpionline.co.il`, etc.) still live? [04f6cfff005a1a8d]
- Why do 100+ extension IDs share identical `content.js`/`lsdb.js` hashes? Is the ID randomized per victim or per campaign? [04f6cfff005a1a8d]
- What are the original `manifest.json` and `background.html` matching ticket hashes 496BE689... and 38AFB815...? Supplied files in the case do not match. [04f6cfff005a1a8d]
- What is the SFX dropper hash that installed `lobnpajegaokdlbnpdafoldmbmonibmp`? Not in case folder. [04f6cfff005a1a8d]

## Sources
- 04f6cfff005a1a8d-threat: case:Web-Injects/PPRR-17378/report.md (my-case, first-hand investigation)
