---
agent: threat
version: 1
updated: '2026-12-15'
last_confirmed: '2026-12-15'
sources: 1
claims: 83
single_source_claims: 41
uncited_claims: 42
confidence: low
from_proposal: 20261114-012223.json
---

# ClickFix attacks: LOLBin abuse via clipboard-based command injection and detection via browser clipboard monitoring

## When it applies
- Investigations of phishing or social engineering campaigns instructing users to copy/paste commands into terminals (PowerShell, cmd.exe, Terminal.app).
- Scam sites displaying fake error messages or system issues prompting manual command execution disguised as fixes.
- Detection of attacks that bypass browser download protections by shifting payload delivery to OS-native tools (LOLBins).
- Browser-based defenses against social engineering that exits the browser security sandbox.
- Analysis of fake browser update, fake antivirus, or tech support scam campaigns with command execution components.

## Triage signals
- Scam pages with copy-to-clipboard functionality containing command strings, especially those invoking PowerShell, cmd.exe, wscript, mshta, regsvr32, rundll32, or other LOLBins. [16f4d4ed3995f549]
- Fake error messages or system issues on web pages with instructions to open terminal/command prompt and paste provided commands. [16f4d4ed3995f549]
- Copy-to-clipboard JavaScript where displayed command differs from actual clipboard payload (obfuscation or misdirection). [16f4d4ed3995f549]
- Commands containing network fetch operations (Invoke-WebRequest, curl, wget), base64-encoded payloads, or encoded commands. [16f4d4ed3995f549]
- Scam sites impersonating legitimate brands (Chrome update, antivirus vendors, Microsoft support) with command execution instructions. [16f4d4ed3995f549]
- QR codes on scam pages as alternative payload delivery (users scan and execute from mobile devices, bypassing clipboard monitoring). [16f4d4ed3995f549]
- Browser clipboard access followed by terminal/command prompt launches within short time windows (seconds to minutes). [16f4d4ed3995f549]

## Investigation path
1. **When investigating suspected ClickFix campaigns, collect the scam page URL and preserve the full page source.** Capture: HTML, JavaScript (especially copy-to-clipboard functions), displayed command text, and any network requests triggered by page load. [16f4d4ed3995f549]
2. **Test the copy-to-clipboard functionality to extract the actual payload.** Do not trust what's rendered in HTML—ClickFix pages often display benign commands while copying malicious payloads. Use browser developer tools to inspect clipboard content after clicking copy buttons or following on-page instructions. [16f4d4ed3995f549]
3. **Analyze the clipboard payload for LOLBin invocation patterns.** Look for: [16f4d4ed3995f549]
   - PowerShell with Invoke-WebRequest, Invoke-Expression, DownloadString, or base64-encoded commands
   - cmd.exe with curl, certutil, bitsadmin, or PowerShell invocation
   - mshta with remote URL execution
   - regsvr32 with /s /u /i flags and remote scriptlet URLs
   - rundll32 with JavaScript or URL arguments
   - wscript/cscript with remote VBS/JS fetching
4. **Decode and defang the payload.** For base64-encoded PowerShell, decode with `[System.Text.Encoding]::Unicode.GetString([System.Convert]::FromBase64String('<payload>'))`. For URL-encoded or hex-encoded payloads, decode with CyberChef or equivalent. Extract: [16f4d4ed3995f549]
   - C2 domains or IPs
   - Downloaded file names and extensions
   - Execution methods (direct execution, scheduled task, persistence registry keys)
   - Follow-on payloads or multi-stage loading
5. **Pivot on C2 infrastructure.** Check: domain registration (WHOIS, creation date, registrar), passive DNS (historical resolutions), certificate transparency logs (crt.sh for TLS certs), Shodan/Censys for hosting infrastructure, and urlscan.io/VirusTotal for other pages hosted on same infrastructure. [16f4d4ed3995f549]
6. **Identify brand impersonation patterns.** ClickFix campaigns often masquerade as: [16f4d4ed3995f549]
   - Fake Chrome or browser updates
   - Fake antivirus warnings
   - Microsoft/Apple support pages
   - System error messages requiring 'fixes'
   Catalog impersonated brands, error message templates, and linguistic patterns (urgency language, fake error codes, specific call-to-action phrases) that might trigger LLM-based scam detection.
7. **Check for QR code delivery as clipboard bypass vector.** When ClickFix infrastructure is identified, search for QR codes on scam pages. Users who scan codes on mobile devices may manually type or auto-execute commands, sidestepping browser clipboard monitoring. [16f4d4ed3995f549]
8. **Hunt for evasion techniques targeting LLM-based detection.** Check for: [16f4d4ed3995f549]
   - Heavily obfuscated page content (JavaScript packing, HTML entity encoding, CSS hiding)
   - Dynamically loaded malicious content after initial page analysis (time-delayed injection, user interaction triggers)
   - Legitimate compromised domains with good reputation hosting malicious pages
   These patterns may evade server-side LLM scam analysis.
9. **Correlate with victim telemetry if available.** Pull endpoint logs for: [16f4d4ed3995f549]
   - Browser (Chrome, Edge, Firefox) visits to suspected scam URLs
   - Terminal/command prompt launches within 1-10 minutes of browser activity
   - PowerShell, cmd.exe, or LOLBin execution with parent process = browser or user shell
   - Network connections to C2 infrastructure from endpoints that visited scam pages
   - Process execution chains: browser → terminal → LOLBin → network connection
10. **Reconstruct the social engineering narrative.** Document: [16f4d4ed3995f549]
    - How users arrive at the scam page (search results, malvertising, phishing emails, compromised sites)
    - The fake error or problem presented
    - Instructions provided to users (step-by-step command execution)
    - Trust-building techniques (fake technical details, brand impersonation, urgency language)
    This helps security awareness training and user reporting mechanisms.

## Detection ideas
- **Browser-side clipboard monitoring (Chrome Enhanced Protection model):** When user copies text from web page, scan clipboard content for suspicious command patterns (PowerShell, cmd.exe, curl, wget, LOLBin invocations, base64-encoded strings, Invoke-Expression, DownloadString). If verdict = dangerous, display warning before user pastes into terminal. Scrub PII from clipboard before analysis. Requires high precision to avoid disrupting legitimate developer workflows. [16f4d4ed3995f549]
- **Endpoint behavioral detection:** Alert on terminal/command prompt launches within 1-10 minutes of browser activity, especially when followed by: [16f4d4ed3995f549]
  - LOLBin execution (PowerShell, cmd.exe, mshta, regsvr32, rundll32, wscript, cscript)
  - Network connections to non-corporate IPs
  - File downloads to user-writable directories
  - Scheduled task creation or registry persistence modifications
  Baseline this by user role (developers vs. non-developers) to minimize false positives.
- **Network-based detection:** Flag outbound connections from PowerShell, cmd.exe, or LOLBins to newly registered domains (<30 days), hosting providers known for abuse, or IPs with low reputation scores. Correlate with recent browser activity from same endpoint. [16f4d4ed3995f549]
- **LLM-based scam page detection (server-side):** When site exhibits high-confidence scam indicators (specific trigger heuristics), extract page text and analyze with LLM for: brand impersonation, page intent (fake error, fake update, fake support), and scam likeliness score. Combine LLM analysis with domain reputation and security signals for final verdict (suspicious vs. dangerous site). [16f4d4ed3995f549]
- **Two-tier warning system:** For lower-confidence scam indicators, display 'suspicious site' warning (distinct format, iconography, color) allowing user continuation. For high-confidence/high-risk sites, display full-page dangerous site interstitial (red warning). This enables broader coverage with lower user friction for uncertain cases. [16f4d4ed3995f549]
- **Hunt for QR code usage:** Scan suspected scam pages for embedded QR codes. If present, decode QR content and check for commands or URLs that bypass clipboard detection. [16f4d4ed3995f549]

## Response checks
- When ClickFix campaigns are identified, immediately block scam page URLs and C2 infrastructure at perimeter (proxy, DNS, firewall).
- Issue security awareness alerts describing the ClickFix technique, showing screenshots of fake error pages, and emphasizing: 'Never paste commands from web pages into terminals without understanding what they do.'
- For organizations using Chrome Enhanced Protection, validate that the feature is enabled and users understand clipboard warnings.
- Hunt retrospectively for endpoints that visited known ClickFix URLs. Pull logs for terminal launches, LOLBin execution, and network connections within 10 minutes of visits. Assume compromise if full execution chain is present.
- If ClickFix payload execution is confirmed, immediately contain affected endpoints, reset credentials accessible from compromised hosts, and hunt for persistence mechanisms (scheduled tasks, registry run keys, startup folder items).
- Review perimeter and endpoint telemetry for successful C2 connections from PowerShell/cmd.exe and investigate all endpoints with matching behavior, not just those that visited known scam pages (infrastructure may be broader than identified URLs).
- For developers who legitimately copy commands from web sources, implement workflow alternatives: internal documentation repositories, approved script-sharing platforms, or code review processes before execution.

## Pitfalls
- **The command displayed on a ClickFix page often differs from the actual clipboard payload.** Do not trust rendered HTML—test the copy-to-clipboard JavaScript to extract the real payload. [16f4d4ed3995f549]
- **ClickFix completely sidesteps browser-based download protections by shifting payload delivery to OS-native tools.** Traditional browser security (Safe Browsing, download scanning, SmartScreen) cannot inspect commands pasted into terminals. Detection must occur at clipboard or endpoint behavioral level. [16f4d4ed3995f549]
- **Clipboard monitoring must balance security and usability.** High false-positive rates for legitimate developer activity (copying curl commands, deployment scripts) will cause user friction and tool abandonment. Baseline legitimate interpreter use by user role before deploying alerts. [16f4d4ed3995f549]
- **QR code delivery bypasses clipboard monitoring entirely.** Users scan QR codes on mobile devices and may manually type or auto-execute commands, sidestepping browser-based interception. When investigating ClickFix infrastructure, check for QR codes as alternative delivery vector. [16f4d4ed3995f549]
- **LLM-based scam detection has known evasion paths:** heavily obfuscated page content, dynamically loaded malicious content after initial analysis, and legitimate compromised domains with good reputation. Do not rely solely on content analysis; correlate with domain reputation, certificate patterns, and behavioral signals. [16f4d4ed3995f549]
- **Non-standard LOLBins beyond PowerShell/cmd.exe:** mshta, regsvr32, rundll32, wscript, cscript, certutil, bitsadmin. When building detection rules or analyzing ClickFix payloads, test against this expanded LOLBin set, not just PowerShell/cmd.exe. [16f4d4ed3995f549]
- **Two-tier warning systems (suspicious vs. dangerous) enable broader coverage but require careful calibration.** If 'suspicious site' warnings have high click-through rates, they provide minimal protection. Monitor user response metrics (continuation rates, feedback) and adjust thresholds. [16f4d4ed3995f549]
- **LOLBin abuse blends with legitimate system activity.** PowerShell and cmd.exe are ubiquitous in enterprise environments. Detection requires parent process context, user role baselines, and timing correlation with browser activity—not just presence of LOLBin execution. [16f4d4ed3995f549]

## Open questions
- What specific command patterns trigger Chrome's ClickFix detection? Are there known regex patterns or signatures used? [16f4d4ed3995f549]
- How does the system differentiate between legitimate developer clipboard usage (copying curl commands, deployment scripts) and malicious ClickFix payloads? What are the false positive rates? [16f4d4ed3995f549]
- What are the 'high-confidence scam indicators' that trigger page text extraction for Gemini LLM analysis? [16f4d4ed3995f549]
- What is the latency impact of server-side Gemini analysis on page load experience? [16f4d4ed3995f549]
- How do attackers currently evade suspicious site detection? Are there known bypasses for Gemini-based classification? [16f4d4ed3995f549]
- Are there observable infrastructure patterns in ClickFix campaigns (registrars, hosting providers, TLS cert patterns) that could enable proactive blocking? [16f4d4ed3995f549]
- How does the system handle obfuscated clipboard payloads (base64, hex-encoded commands)? Does it decode before analysis? [16f4d4ed3995f549]
- What percentage of scam sites are categorized as 'suspicious' vs 'dangerous' and what are user continuation rates for each warning type? [16f4d4ed3995f549]
- What is the prevalence of QR code usage in ClickFix campaigns as a clipboard bypass? [16f4d4ed3995f549]
- Are there ClickFix campaigns targeting mobile devices where terminal access is less common? [16f4d4ed3995f549]

## Sources
- 16f4d4ed3995f549-threat: https://blog.google/security/our-latest-defenses-against-evolving-web-scams/