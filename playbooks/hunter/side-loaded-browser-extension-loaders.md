---
agent: hunter
version: 1
updated: '2026-12-15'
last_confirmed: '2026-12-15'
sources: 1
claims: 32
single_source_claims: 32
uncited_claims: 0
confidence: low
from_proposal: 20261206-032159.json
---

# Side-loaded browser extension loaders (remote-code eval extensions, e.g. MultiPlug adware)

## When it applies
- An EDR or BIRA alert lists extension files (manifest.json, background.html, *.js) in a non-standard path such as `C:\ProgramData\<32-char-id>\` [04f6cfff005a1a8d].
- An extension ID is present on a host but not in the Chrome Web Store, which suggests a dropper or policy side-load [04f6cfff005a1a8d].
- The extension's content script injects into every page and evals code it gets from the background or C2. Payloads are operator-controlled and change server-side [04f6cfff005a1a8d].
- Source weight: this playbook comes from the analyst's own case (my-case, high confidence). It is still one case, so treat family-specific details as leads [04f6cfff005a1a8d].

## Triage signals
- Folder `C:\ProgramData\<[a-p]{32}>\` containing manifest.json + background.html + small .js files. Legitimate Chrome extensions don't install there [04f6cfff005a1a8d].
- Manifest has content_scripts on `http://*/*` + `https://*/*` with `all_frames:true`, plus broad permissions (all hosts, cookies, tabs, management, storage) [04f6cfff005a1a8d].
- background.html loads one or more scripts with random 5-character names (e.g. `[A-Z0-9]{5}.js`) plus a localStorage helper (lsdb.js) [04f6cfff005a1a8d].
- Content script sends `sendMessage({m:1})`, falls back to `{m:2}`, and calls `eval()` on the response. localStorage keys like `scode`, `url` and `epoch` cache the remote payload [04f6cfff005a1a8d].
- Beacon `GET /sync/?q=<custom-base64>`. In this family the prefix differs per build (`q=C6qUo` decodes to `ssd=`; an alternate build uses `q=hfZ9o`). Failover parameters look like `&err=1&errurl=...&atmp=N` [04f6cfff005a1a8d].

## Investigation path (ordered)
1. **Is it published?** Query the Google update server / Web Store for the ID. An `error-unknownApplication` response plus no ChromeStats record confirms a side-load or dropper install [04f6cfff005a1a8d].
2. **Hash lookup** of each extension file in VirusTotal. Note family labels and first-seen dates (here content.js/lsdb.js were first seen in 2015 and labelled MultiPlug). manifest.json and background.html are often not in VT [04f6cfff005a1a8d].
3. **Static read of the content script and localStorage helper.** Establish the delivery primitive (message → eval in page context) before worrying about the background script [04f6cfff005a1a8d].
4. **Pivot on VT file relationships of the shared JS hashes.** In this case the same hashes appeared under 100+ extension IDs inside 7zS.sfx.exe droppers, so **the extension ID is randomised per install**. Follow the dropper parents to their installer-stage domains [04f6cfff005a1a8d].
5. **Fleet telemetry for the ID.** Expect zero hits because IDs are randomised. Hunt on hashes, path pattern and beacon shape instead [04f6cfff005a1a8d].
6. **Parse the manifest.** List every script background.html references and flag any missing from the collected set. The missing script usually holds the C2 URL and message handler (OA3Fd.js was missing here) [04f6cfff005a1a8d].
7. **Compare sibling samples.** Identical content scripts with different manifest names and background scripts mean one template is being rebranded [04f6cfff005a1a8d].
8. **Deobfuscate the background script.** Anchor on plaintext that can't be hidden (`scode`, the decoder name `zycript`, string-table variable `r0w60`). Extract the full C2 list, the rotation logic (60 s timeout, random backoff) and the beacon fields (ssd, hid, ind, exid, instance_id, osid, pid, tag_id, xname, regd) [04f6cfff005a1a8d].
9. **Check C2 liveness** with DNS, WHOIS and VT URL history. Parked or expired domains mean the extension is inert. VT may still hold historical `/sync/?q=` URLs, but not the response bodies [04f6cfff005a1a8d].
10. **Fleet hunt** for the C2 domains and the beacon URI shape over 7 and 30 days, in every region [04f6cfff005a1a8d].
11. **Confirm capability by code flow, not by declared permissions.** Here the background script stored the payload and passed it on but never evaluated it. The payload ran as a content script (isolated world, no chrome.* API access), and the cookies/management permissions were never called [04f6cfff005a1a8d].
12. **Date the build.** Install timestamps baked into the beacon (`regd=YYMMDDHHMMSS`) and artifact dates, compared with the alert time, tell you whether this is a stale forensic artifact or an active threat [04f6cfff005a1a8d].
13. **Find the load mechanism.** Check ExtensionInstallForcelist, ExtensionSettings and master_preferences in policy/registry. This step was left open in the case, so don't skip it next time [04f6cfff005a1a8d].

## Detection ideas
- **Path hunt (KQL, reconstructed, cheap, one data source):** file events matching `C:\ProgramData\[a-z]{32}\(manifest.json|background.html|lsdb.js|content.js|[A-Z0-9]{5}.js)`. Low false-positive risk because legitimate extensions don't live in ProgramData. Breaks if the dropper moves to `%LOCALAPPDATA%` or a user profile, so add a broader variant: any `manifest.json` written outside browser profile directories by a non-browser process [04f6cfff005a1a8d].
- **Structural YARA (from the case, plus a reconstructed regex variant):** content script under 5 KB containing `sendMessage({m:1` / `{m:2` and `eval(`. Background script under 60 KB containing the `r0w60` + `zycript` + `scode` anchors. The exact-string rules match only one build, and variable names are randomised per build, so prefer the regex form [04f6cfff005a1a8d].
- **Beacon (Suricata, reconstructed):** `GET` to URI `/sync/` with `q=C6qUo` or `q=hfZ9o`. Changing the encoding alphabet breaks it trivially. Broader variant: `/sync/?q=` followed by roughly 300 characters of base64, on any domain [04f6cfff005a1a8d].
- **Dropper (KQL, reconstructed):** process events for `7zS.sfx.exe`, or `7zS*` temp paths, that write files into ProgramData extension-style folders [04f6cfff005a1a8d].
- **Policy heuristic (reconstructed):** enumerate extension policy keys and flag IDs that aren't in the Web Store and whose manifest has all-URL content scripts plus cookies/all_urls, and whose background page loads obfuscated script names. Then statically scan the content scripts for sendMessage + eval. Compare against the approved enterprise extension list [04f6cfff005a1a8d].

## Pitfalls
- Extension IDs are not stable indicators for dropper-installed families. Shared file hashes across 100+ IDs are the better pivot [04f6cfff005a1a8d].
- Detections that rely on manifest permissions alone will flag legitimate extensions, and they overstate the threat: declared permissions here were template leftovers [04f6cfff005a1a8d].
- Parking-provider IPs behind dead C2 domains are generic. Don't block or cluster on them [04f6cfff005a1a8d].
- A dead C2 doesn't make the artifact worthless: its hashes and deobfuscated configs map the infrastructure. Do still assess whether the threat is current before escalating [04f6cfff005a1a8d].
- Alerts may supply only some of the files, and hashes can mismatch between the ticket and the supplied copies. Record which file versions you actually analysed [04f6cfff005a1a8d].

## Sources
- 04f6cfff005a1a8d-hunter: case:Web-Injects/PPRR-17378/report.md (my-case)
