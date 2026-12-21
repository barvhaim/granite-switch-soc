---
agent: hunter
version: 1
updated: '2026-12-15'
last_confirmed: '2026-12-15'
sources: 2
claims: 25
single_source_claims: 19
uncited_claims: 4
confidence: medium
from_proposal: 20261129-125421.json
---

# ClickFix paste-and-run delivery of MaaS infostealers (Amatera / ACR / GrMsk lineage)

## When it applies
- The victim is told by a fake CAPTCHA, browser-crash or "fix" page to paste a command into Win+R, PowerShell, cmd or Terminal. Running it outside the browser gets past download protections [b4ee93999dd0655a][16f4d4ed3995f549].
- MaaS stealers delivered this way, e.g. Amatera: C++, $199/month, Telegram support. It topped ESET's LATAM stealer detections in H1 2026 [b4ee93999dd0655a].

## Triage signals
- Variants to recognise [b4ee93999dd0655a]:
  - Fake CAPTCHA.
  - AI-fix: impersonates Anthropic Artifacts, OpenAI Canvas or Copilot Pages.
  - CrashFix: fake ad blocker or browser crash.
  - ConsentFix: OAuth token theft (see oauth-token-hijack-consent-device-code).
- Malvertising and SEO pages impersonating AI and developer tools (Claude Code, NotebookLM, JetBrains, Comet, Snowflake) aimed at developers. Also compromised WordPress sites hosting the lure [b4ee93999dd0655a].
- After execution: a scheduled task, PowerShell history cleared, rundll32 pulling from WebDAV/HTTP/UNC paths [b4ee93999dd0655a].
- Stealer impact: browser credentials and cookies (session tokens, so takeover without any password-reset alert), wallet clipboard hijacking, SSH/FTP secrets, and documents synced from OneDrive/SharePoint [b4ee93999dd0655a].
- Other LOLBins seen in ClickFix commands: mshta, wscript, certutil, regsvr32. On macOS the target is Terminal.app with bash/zsh/osascript [16f4d4ed3995f549].

## Investigation path
1. Rank families by volume in vendor telemetry, then trace each family's history: code similarity with older samples plus earlier vendor reports. Here Amatera = rebranded ACR Stealer = updated GrMsk (Sekoia, May 2024). Rebrands keep their code structure, so check whether old detections still fire [b4ee93999dd0655a].
2. List the ClickFix variants seen against you and classify each by the outcome it leads to (malware execution vs OAuth consent) [b4ee93999dd0655a].
3. Catalogue impersonated brands and who they target. Developer/AI-tool lures point to developers, so add secrets theft and repo access to the scope [b4ee93999dd0655a].
4. Line up surges against new capabilities. A surge against Microsoft enterprise customers (late April–mid June 2026) matched Amatera's new OneDrive/SharePoint document theft. When a family gains a capability, expect it to be used against the matching targets [b4ee93999dd0655a].
5. On a host: find the paste-execution event, then persistence and cleanup, then credential stores touched, then exfil destination. Rotate session tokens as well as passwords [b4ee93999dd0655a].

## Detection ideas (reconstructed)
- **Explorer-parent paste execution:** a Win+R paste makes explorer.exe the parent of powershell/cmd. Match download cmdlets (IWR, curl, wget, DownloadString) AND execution (IEX, Start-Process) or -enc / -ExecutionPolicy Bypass [16f4d4ed3995f549].
- **Browser-parent version:** browser → powershell/cmd with IEX/DownloadString/FromBase64String + http. Catches the variants that say to paste into a terminal opened from the browser [b4ee93999dd0655a].
```kql
DeviceProcessEvents
| where FileName in~ ("powershell.exe","pwsh.exe","cmd.exe","mshta.exe")
| where InitiatingProcessFileName in~ ("explorer.exe","chrome.exe","msedge.exe","firefox.exe","brave.exe","opera.exe")
| where ProcessCommandLine has_any ("IEX","Invoke-Expression","DownloadString","iwr","-enc","FromBase64String","Start-Process")
| where ProcessCommandLine has "http"
```
  FP: admin scripts and browser automation. Baseline them. The RunMRU registry key also records Win+R pastes.
- **Registry/command line:** PowerShell history cleared (ConsoleHost_history.txt / PSReadline). A scheduled task created within minutes of the paste execution [b4ee93999dd0655a].
- **Proxy:** domains under 30 days old containing AI/dev brand names + gclid/gbraid parameters [b4ee93999dd0655a].
- **Exfil:** files read from OneDrive/SharePoint sync folders + a non-Microsoft upload within 5 min [b4ee93999dd0655a].
- **Clipboard (Chrome's approach):** inspect what gets copied on pages already flagged as likely scams, aiming for high precision. Chrome sends the copied text to Safe Browsing for a verdict. If you can't monitor the clipboard, fall back to command-line logging at the point of execution [16f4d4ed3995f549].

## Pitfalls
- **CONFLICT on parent process:** the Amatera card's rules require a browser parent [b4ee93999dd0655a]. The Chrome post's flow (paste into Run or a terminal) gives explorer.exe, or no browser link at all [16f4d4ed3995f549]. Run both rules.
- The Chrome card is a defender product post. Its "investigation" was about warning UX: one red interstitial was too severe for lower-confidence verdicts, so a two-tier suspicious/dangerous scheme was added. LLM page analysis only runs once cheaper signals have fired. Copy that pattern for your own alert tiers. It isn't something to hunt [16f4d4ed3995f549].
- Family attribution from telemetry rankings is vendor-specific; LATAM ranking ≠ your estate [b4ee93999dd0655a].

## Sources
- b4ee93999dd0655a-hunter: https://www.welivesecurity.com/en/malware/amatera-how-prolific-infostealer-works-spreads/
- 16f4d4ed3995f549-hunter: https://blog.google/security/our-latest-defenses-against-evolving-web-scams/
