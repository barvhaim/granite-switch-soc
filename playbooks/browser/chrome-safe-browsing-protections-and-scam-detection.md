---
agent: browser
version: 1
updated: '2026-12-15'
last_confirmed: '2026-12-15'
sources: 1
claims: 115
single_source_claims: 67
uncited_claims: 48
confidence: low
from_proposal: 20261114-095226.json
---

# Chrome Safe Browsing Enhanced Protection: phishing warnings, Gemini scam detection, and ClickFix defense

## When this applies
- You're investigating a phishing or social-engineering campaign and need to understand whether Chrome's protections will catch it.
- You need to predict how attackers will adapt to Chrome's ClickFix clipboard interception or Gemini-powered scam detection.
- You're assessing a suspicious site and want to know what signals trigger Safe Browsing warnings (suspicious vs. dangerous tiers).
- You're analyzing a tech-support scam, fake-antivirus page, or fake-browser-update page and need to understand detection coverage.
- You're investigating a ClickFix campaign (social engineering that tricks users into pasting malicious commands into terminals/PowerShell).

## Triage signals
**ClickFix campaigns:**
- Page displays fake error messages, update prompts, or CAPTCHA-solve instructions that tell the user to copy and paste a command. [16f4d4ed3995f549-browser]
- The command shown on screen differs from what's actually in the clipboard. [16f4d4ed3995f549-browser]
- Clipboard payload invokes Windows LOLBins: `PowerShell`, `cmd.exe`, `mshta`, `regsvr32`, `rundll32`, `certutil`, `wscript`. [16f4d4ed3995f549-browser]
- Command includes download and execute patterns: `Invoke-WebRequest` + `Invoke-Expression`, `curl` + pipe to `bash`, `certutil -urlcache`, `mshta http://...`. [16f4d4ed3995f549-browser]

**Scam pages (tech support, fake AV, fake updates):**
- Page impersonates Chrome, Windows, antivirus brands with error/warning UI. [16f4d4ed3995f549-browser]
- Fake urgency: "Your system is infected," "Update required immediately," "Call this number." [16f4d4ed3995f549-browser]
- Page displays phone numbers or instructions to download "support tools." [16f4d4ed3995f549-browser]
- Minimal legitimate content; primarily fake UI images or text. [16f4d4ed3995f549-browser]

**Safe Browsing warning bypass attempts:**
- Newly registered domains or domains with no prior Safe Browsing reputation.
- Cloaking by browser fingerprint, referrer, geo, or user-agent (serve benign content to crawlers, malicious to victims).
- Content that loads dynamically after initial page load (JavaScript-based scam UI injection).
- QR codes delivering payloads instead of clipboard copy (evades ClickFix detection). [16f4d4ed3995f549-browser]
- Instructions to manually type commands instead of copy-paste (evades clipboard interception). [16f4d4ed3995f549-browser]

## Chrome Enhanced Protection architecture (what you're up against)

### 1. Two-tier warning system
**Dangerous (high-confidence):**
- Full-page red interstitial warning.
- Site is known to be malicious (Safe Browsing has high-confidence verdict). [16f4d4ed3995f549-browser]
- Blocks access unless user explicitly clicks through.

**Suspicious (lower-confidence):**
- Distinct warning format (not full-page red interstitial; different color, icon, text). [16f4d4ed3995f549-browser]
- Triggered by deceptive patterns associated with known malicious sites, but not confirmed dangerous. [16f4d4ed3995f549-browser]
- Allows higher volume of protective alerts without warning fatigue. [16f4d4ed3995f549-browser]
- **Attacker adaptation:** expect campaigns to probe the boundary between "suspicious" and "dangerous" by testing minimal scam indicators. [16f4d4ed3995f549-browser]

**Investigation note:** When analyzing a phishing kit, document which UI elements and content patterns might push it from "suspicious" to "dangerous" tier. Test with a Chrome Enhanced Protection profile if possible.

### 2. Gemini-powered scam detection
**Trigger:** Page exhibits "high-confidence scam indicators" (not publicly specified). [16f4d4ed3995f549-browser]

**Process:**
1. Chrome extracts page text content. [16f4d4ed3995f549-browser]
2. Sends to server-side Gemini LLM for analysis (Enhanced Protection only). [16f4d4ed3995f549-browser]
3. Gemini analyzes:
   - **Brand represented:** Chrome, Windows, antivirus, other software. [16f4d4ed3995f549-browser]
   - **Page intent:** tech-support scam, fake antivirus, fake browser update. [16f4d4ed3995f549-browser]
   - **Scam likeliness score.** [16f4d4ed3995f549-browser]
4. Safe Browsing combines Gemini analysis with domain reputation and other signals to produce final verdict (suspicious or dangerous). [16f4d4ed3995f549-browser]
5. Data is processed ephemerally (no logging, retention, or model training). [16f4d4ed3995f549-browser]

**Coverage:** tech-support scams, fake antivirus, fake browser updates. [16f4d4ed3995f549-browser]

**Attacker adaptation strategies to test:**
- **Minimal text content:** use images for scam UI instead of text, so Gemini has little to analyze. [16f4d4ed3995f549-browser]
- **Dynamic content loading:** serve benign content initially, inject scam UI after page load (post-Gemini analysis). [16f4d4ed3995f549-browser]
- **DOM obfuscation:** hide scam text in CSS, SVG, canvas, or heavily nested elements that may not be extracted. [16f4d4ed3995f549-browser]
- **Brand avoidance:** impersonate lesser-known software or avoid explicit brand mentions. [16f4d4ed3995f549-browser]
- **Legitimate content mixed in:** embed real articles or legitimate site mirrors to dilute scam signals. [16f4d4ed3995f549-browser]

**Pivot:** When you capture a scam page that Safe Browsing flagged, inspect its text content, brand mentions, and call-to-action language to infer what triggered Gemini analysis.

### 3. ClickFix clipboard interception (Enhanced Protection)
**Attack pattern:** ClickFix campaigns display fake error messages or update prompts that instruct users to copy and paste commands into PowerShell or cmd.exe. The pasted command invokes LOLBins to download and execute malware, bypassing browser download protections. [16f4d4ed3995f549-browser]

**Chrome defense (reconstructed from card 16f4d4ed3995f549):**
1. **Monitor clipboard copy events** in Enhanced Protection mode. [16f4d4ed3995f549-browser]
2. **Pattern-match copied text** for command-line invocation signatures (PowerShell, cmd.exe, mshta, regsvr32, rundll32, wscript, certutil, etc.). [16f4d4ed3995f549-browser]
3. If suspicious command detected:
   a. Scrub PII from clipboard payload. [16f4d4ed3995f549-browser]
   b. Send to Safe Browsing for verdict. [16f4d4ed3995f549-browser]
   c. Check for LOLBin abuse patterns: `Invoke-WebRequest`, `Invoke-Expression`, `curl`, `certutil -urlcache`, download + execute chains. [16f4d4ed3995f549-browser]
4. If dangerous verdict returned, display warning **before paste/execution**. [16f4d4ed3995f549-browser]
5. High precision threshold to minimize false positives on legitimate developer activity. [16f4d4ed3995f549-browser]

**Attacker adaptation strategies to test:**
- **QR codes:** deliver the command via QR code instead of clipboard; user scans with phone and manually types the command on their PC. Bypasses clipboard interception entirely. [16f4d4ed3995f549-browser]
- **Non-standard LOLBins:** use less-common utilities that Chrome may not flag (e.g., `bitsadmin`, `desktopimgdownldr`, `esentutl`). [16f4d4ed3995f549-browser]
- **Obfuscated commands:** base64 encoding, string concatenation, variable splitting, PowerShell aliases (e.g., `iwr` instead of `Invoke-WebRequest`). Test if these evade pattern matching. [16f4d4ed3995f549-browser]
- **Delayed clipboard swap:** instruct user to copy benign text first, then dynamically replace clipboard content with malicious command after copy event (via JavaScript `navigator.clipboard.writeText`). Not clear if Chrome detects this. [16f4d4ed3995f549-browser]
- **Multi-stage instructions:** "Copy this, paste into Notepad, then copy from Notepad and paste into PowerShell." Adds a user step that may break detection. [16f4d4ed3995f549-browser]
- **Manual typing:** tell user to manually type the command instead of copy-paste. Slow but bypasses clipboard detection entirely. [16f4d4ed3995f549-browser]
- **Developer Tools console abuse:** instruct user to paste into browser DevTools console instead of terminal. Not clear if Chrome monitors DevTools clipboard. [16f4d4ed3995f549-browser]

**Pivot:** When you capture a ClickFix campaign, test its clipboard payload against Chrome Enhanced Protection. Document which obfuscation or delivery techniques evade detection, then share with Chrome security team.

## Investigation path

### When analyzing a scam or phishing page
1. **Determine if Enhanced Protection would catch it:**
   - Open the page in a Chrome Enhanced Protection profile (or simulate by checking Safe Browsing API manually).
   - Note if you see "suspicious" or "dangerous" warning, or no warning.
2. **Extract and analyze page text:**
   - What brand is impersonated? (Chrome, Windows, antivirus, Adobe, etc.) [16f4d4ed3995f549-browser]
   - What is the call to action? (Call number, download tool, execute command.) [16f4d4ed3995f549-browser]
   - How much legitimate vs. scam content is present? (Ratio may affect Gemini score.) [16f4d4ed3995f549-browser]
3. **Check for dynamic/delayed content loading:**
   - Does scam UI appear immediately, or after user interaction or timer?
   - If delayed, does it load after Safe Browsing initial scan window?
4. **Test cloaking:**
   - Fetch the page with Safe Browsing user-agent and Google crawler user-agent.
   - Compare content served to each. Cloaking is common for evading Safe Browsing.
5. **Domain reputation:**
   - Check domain age (WHOIS), certificate transparency logs, passive DNS.
   - Newly registered domains have no Safe Browsing reputation, making initial detection harder.

### When analyzing a ClickFix campaign
1. **Capture the clipboard payload:**
   - Open the page, follow instructions, and copy the command.
   - Inspect clipboard content (don't paste into terminal; paste into text editor). [16f4d4ed3995f549-browser]
2. **Identify LOLBin invocations:**
   - PowerShell: `Invoke-WebRequest`, `Invoke-Expression`, `IEX`, `iwr`, `curl`, `wget` aliases.
   - cmd.exe: `certutil -urlcache -split -f`, `bitsadmin /transfer`.
   - Other: `mshta http://`, `regsvr32 /u /n /s /i:http://`, `rundll32 url.dll,OpenURL`. [16f4d4ed3995f549-browser]
3. **Deobfuscate the command:**
   - Base64 decoding: `-EncodedCommand` flag in PowerShell.
   - String concatenation, variable expansion, aliases.
4. **Extract payload URL and stage2:**
   - Where does the command download from?
   - What does it execute? (Infostealer, RAT, ransomware.)
5. **Test against Enhanced Protection:**
   - If possible, copy the clipboard payload in a Chrome Enhanced Protection profile and observe if Chrome warns before paste.
   - Document which obfuscation techniques evade detection.
6. **Check for alternative delivery:**
   - Does the campaign offer a QR code option? (Clipboard bypass.) [16f4d4ed3995f549-browser]
   - Does it instruct manual typing? (Clipboard bypass.) [16f4d4ed3995f549-browser]

### Mapping Safe Browsing coverage gaps
1. **Build a test corpus:**
   - Collect known scam pages (tech support, fake AV, fake updates) and ClickFix samples.
2. **Test each against Enhanced Protection:**
   - Note which trigger "suspicious" vs. "dangerous" vs. no warning.
3. **Analyze patterns in undetected samples:**
   - What do they have in common? (Image-based UI, minimal text, dynamic loading, cloaking, etc.)
4. **Document evasion techniques that work:**
   - Share findings with Chrome security team or use for threat intelligence.

## Detection ideas (for defenders building their own protections)
**Proxy/gateway level:**
- Flag pages with phone numbers + "support" or "error" or "virus" keywords (tech-support scam heuristic). [16f4d4ed3995f549-browser]
- Flag pages with commands in text or code blocks + download URLs (ClickFix heuristic). [16f4d4ed3995f549-browser]
- Alert on newly registered domains serving pages with Chrome/Windows/antivirus branding. [16f4d4ed3995f549-browser]

**Endpoint/EDR level:**
- Monitor clipboard content for LOLBin invocation patterns (PowerShell, cmd.exe, mshta, certutil, etc.). [16f4d4ed3995f549-browser]
- Alert on process trees: `powershell.exe` → `Invoke-WebRequest` → `Invoke-Expression` from user-initiated paste action. [16f4d4ed3995f549-browser]
- Flag browser process (chrome.exe, msedge.exe) spawning PowerShell or cmd.exe with suspicious command-line arguments. [16f4d4ed3995f549-browser]

**User training:**
- Teach users to recognize ClickFix patterns: "If a website tells you to open PowerShell or Command Prompt and paste something, stop and report it." [16f4d4ed3995f549-browser]
- Show examples of fake Chrome error pages vs. real Chrome warnings (real warnings are full-page, not in-page images). [16f4d4ed3995f549-browser]

## Pitfalls
- **Enhanced Protection is opt-in.** Most Chrome users are on Standard Protection, which has 10x lower phishing protection coverage. [16f4d4ed3995f549-browser] Don't assume all users are protected.
- **Gemini analysis is triggered only when "high-confidence scam indicators" are present.** The triggers are not public, so you can't rely on Gemini catching every scam page. [16f4d4ed3995f549-browser]
- **ClickFix clipboard detection has a "high precision threshold to minimize false positives."** [16f4d4ed3995f549-browser] This means some malicious commands may not trigger warnings to avoid flagging legitimate developer workflows. Test your samples.
- **QR codes and manual typing bypass clipboard interception entirely.** [16f4d4ed3995f549-browser] Attackers are already adapting; watch for these delivery methods in new campaigns.
- **Dynamic content loading post-initial-scan may evade Gemini analysis.** [16f4d4ed3995f549-browser] Safe Browsing scans at page load; delayed scam UI may appear after the scan window.
- **Cloaking is extremely common.** [16f4d4ed3995f549-browser] Always test with realistic user-agents and referrers, not just crawler/scanner IDs.

## Open questions (from card 16f4d4ed3995f549)
- What are the specific "high-confidence scam indicators" that trigger Gemini page content analysis? [16f4d4ed3995f549-browser]
- What is the exact pattern matching logic for ClickFix clipboard detection—what command signatures are flagged? [16f4d4ed3995f549-browser]
- How does Safe Browsing weight Gemini's scam likeliness score vs. domain reputation vs. other signals in the final verdict? [16f4d4ed3995f549-browser]
- What is the false positive rate for ClickFix detection, and how does it distinguish between malicious commands and legitimate developer workflows? [16f4d4ed3995f549-browser]
- Are there specific LOLBin invocation patterns or obfuscation techniques that evade the ClickFix detection? [16f4d4ed3995f549-browser]
- What data is included in the PII scrubbing process before clipboard payloads are sent to Safe Browsing? [16f4d4ed3995f549-browser]
- How long is the ephemeral processing window for Gemini page content analysis? [16f4d4ed3995f549-browser]
- Can attackers fingerprint Enhanced Protection users by observing when Gemini analysis is triggered? [16f4d4ed3995f549-browser]

## Pivots summary
| From | To | Data source | Notes |
|------|----|--------------|---------||
| Scam page URL | Safe Browsing verdict | Chrome Enhanced Protection, Safe Browsing API | Test if page triggers warning |
| Scam page | Brand impersonated, page intent, scam score | Page text content, Gemini analysis (inferred) | Understand what triggers Gemini |
| ClickFix campaign | Clipboard payload | Browser DevTools, text editor | Capture command without executing |
| Clipboard payload | LOLBin identified, payload URL, stage2 | Command deobfuscation, IOC extraction | Map attack chain |
| LOLBin command | Enhanced Protection detection result | Test in Chrome Enhanced Protection | Check if Chrome warns |
| Undetected scam/ClickFix | Evasion technique | Pattern analysis across samples | Document what bypasses defenses |
| Domain in scam page | Registration date, cert history, pDNS | WHOIS, CT logs, passive DNS | Check domain reputation |

## Sources
- 16f4d4ed3995f549-browser: https://blog.google/security/our-latest-defenses-against-evolving-web-scams/
