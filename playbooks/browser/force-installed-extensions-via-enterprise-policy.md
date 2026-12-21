---
agent: browser
version: 1
updated: '2026-12-15'
last_confirmed: '2026-12-15'
sources: 3
claims: 114
single_source_claims: 61
uncited_claims: 32
confidence: medium
from_proposal: 20261210-090013.json
---

# Force-installed extensions via enterprise browser management

## When this applies

- A personal browser (Chrome/Edge/Firefox) suddenly shows "managed by your organization" when the user has no corporate MDM or policy management.
- An infostealer or dropper is suspected of persisting via a browser extension that cannot be removed by the user.
- Registry or policy artifacts reference `ExtensionInstallForcelist`, `CloudManagementEnrollmentToken`, `ExtensionSettings`, or MDM enrollment on a consumer device.
- You're investigating SYS010, Remus Stealer, or similar families known to abuse enterprise browser management.

## Triage signals

**High confidence:**
- "Managed by your organization" message in a personal browser with no legitimate enterprise enrollment [34599e7b6c56f4b3-browser, b95f4961ec79e02c-browser, b7f4cd06e8908ead-browser]
- Extensions installed outside the Chrome Web Store or Firefox Add-ons store that cannot be disabled or removed [34599e7b6c56f4b3-browser, b7f4cd06e8908ead-browser]
- Developer Mode suddenly enabled in Chrome (required for unpacked extensions in Chrome 134+) [b95f4961ec79e02c-browser]
- UAC prompts repeating every few seconds (SYS010 displays up to 99 prompts, Remus uses similar spam techniques) [34599e7b6c56f4b3-browser, b7f4cd06e8908ead-browser]
- Backup `.bak` files in Chrome profile directories alongside modified `Preferences` or `Secure Preferences` files [b95f4961ec79e02c-browser]

**Medium confidence:**
- Recent changes to registry keys under `HKLM\SOFTWARE\Policies\Google\Chrome`, `\Mozilla\Firefox`, or `\Microsoft\Edge` by non-system processes [34599e7b6c56f4b3-browser, b95f4961ec79e02c-browser, b7f4cd06e8908ead-browser]
- Scheduled tasks with PHP, PowerShell, or VBScript execution targeting browser policy writes [b7f4cd06e8908ead-browser]
- Extensions with generic productivity names ("Docs Helper", "Document Hub", "Google Sheets") and `<all_urls>` host permissions [34599e7b6c56f4b3-browser, b95f4961ec79e02c-browser, b7f4cd06e8908ead-browser]

## Architecture patterns

### SYS010 / SYS01 (Meta ad → Electron dropper → PHP loader → eclient.php)

1. **Delivery:** Malvertising on Meta promoting fake wallpaper apps → ZIP download → legitimately signed Electron binary (e.g., MeisterTask v3.0.10 renamed) with malicious `app.asar` [34599e7b6c56f4b3-browser, b7f4cd06e8908ead-browser]
2. **Unpacking:** JavaScript in `app.asar` extracts password-protected archive using bundled 7zr.exe to `%LOCALAPPDATA%\<folder>` (folder names: Quorion, Preciona, Resonimur observed) [b7f4cd06e8908ead-browser]
3. **Persistence:** `bootstrap.php` creates two scheduled tasks (`StandardUpdate-<SID>`, `TaskService-<SID>`) to run SourceGuardian-encoded `base.php` bot [b7f4cd06e8908ead-browser]
4. **Extension install:** Bot downloads `eclient.php` from C2, which writes:
   - **Chrome:** `CloudManagementEnrollmentToken` registry key pointing to attacker Google admin console (e.g., schools-account.com) [34599e7b6c56f4b3-browser, b7f4cd06e8908ead-browser]
   - **Firefox:** `ExtensionSettings` policy with extension ID and update URL, disables DevTools and abuse reporting [34599e7b6c56f4b3-browser, b7f4cd06e8908ead-browser]
   - **Edge:** Windows MDM enrollment [34599e7b6c56f4b3-browser, b7f4cd06e8908ead-browser]
5. **Extension activation:** Extensions remain dormant until bot writes identity into managed storage [b7f4cd06e8908ead-browser]

### Remus Stealer (dynamic module delivery → native DLL → Chrome preferences tampering)

1. **Delivery:** Core Remus binary with ChaCha20-encrypted dynamic configuration split into parts; email interception module only present in premium tiers [b95f4961ec79e02c-browser]
2. **Module execution:** DLL manually mapped into Remus address space; extension bundled as unencrypted ZIP in `.rdata` section [b95f4961ec79e02c-browser]
3. **Extension install (Chrome-only):**
   - Extracts extension to `%TEMP%` with 32-character alphanumeric directory name (extension ID format) [b95f4961ec79e02c-browser]
   - Parses `Local State` to enumerate all Chrome profiles [b95f4961ec79e02c-browser]
   - Modifies `Preferences` and `Secure Preferences` files: registers extension under `extensions.settings.<extension_id>`, enables Developer Mode (`extensions.ui.developer_mode:true`) [b95f4961ec79e02c-browser]
   - Recomputes HMAC-SHA-256 `protection.macs` and `super_mac` values to maintain Chrome's integrity checks [b95f4961ec79e02c-browser]
   - Terminates `chrome.exe`, writes modified preferences, relaunches Chrome with `--restore-last-session` [b95f4961ec79e02c-browser]
4. **Technique note:** This method uses a documented Chrome preferences bypass from 2015 research (Kaimi, later analyzed by Synacktiv 2025), not a vulnerability [b95f4961ec79e02c-browser]

## Investigation path (ordered)

### 1. Identify the installation mechanism

**Start with the "managed by your organization" message.** This is the primary user-facing indicator. [34599e7b6c56f4b3-browser, b95f4961ec79e02c-browser, b7f4cd06e8908ead-browser]

**Check registry keys first:**

- **Chrome:** `HKLM\SOFTWARE\Policies\Google\Chrome\ExtensionInstallForcelist` or `CloudManagementEnrollmentToken` [34599e7b6c56f4b3-browser, b7f4cd06e8908ead-browser]
- **Firefox:** `HKLM\SOFTWARE\Policies\Mozilla\Firefox\ExtensionSettings` [34599e7b6c56f4b3-browser, b7f4cd06e8908ead-browser]
- **Edge:** `HKLM\SOFTWARE\Policies\Microsoft\Edge\ExtensionInstallForcelist` or MDM enrollment artifacts [34599e7b6c56f4b3-browser, b7f4cd06e8908ead-browser]

Note the extension IDs, update URLs, and any attacker-controlled admin console or MDM server domains. For SYS010, the Chrome enrollment token points to domains like `schools-account.com` [b7f4cd06e8908ead-browser].

**For Chrome preferences tampering (Remus pattern):**

- Check Chrome profile directories for `.bak` files alongside `Preferences` or `Secure Preferences` [b95f4961ec79e02c-browser]
- Look for Developer Mode enabled (`extensions.ui.developer_mode:true`) in `Preferences` when the user didn't enable it [b95f4961ec79e02c-browser]
- Hunt for PowerShell `Expand-Archive` commands targeting `%TEMP%` with 32-character directory names, followed by Chrome termination and relaunch with `--restore-last-session` within seconds [b95f4961ec79e02c-browser]

### 2. Reverse the installer script or module

**For SYS010:**

- Locate `eclient.php` (SourceGuardian-encoded) in the bot's install directory (e.g., `%LOCALAPPDATA%\Quorion`, `Preciona`, etc.) [b7f4cd06e8908ead-browser]
- Decode using the bundled `ext\php_pdo.win` loader [b7f4cd06e8908ead-browser]
- Extract: attacker admin console domain (Chrome), extension ID and update URL (Firefox), MDM server endpoint (Edge) [b7f4cd06e8908ead-browser]
- Note that `eclient.php` does NOT contain extension code; it only writes policies and requests extension IDs from a separate domain (e.g., `rarer.top`) [b7f4cd06e8908ead-browser]

**For Remus:**

- Obtain the email interception module DLL from dynamic configuration [b95f4961ec79e02c-browser]
- Extract the bundled extension ZIP from `.rdata` section [b95f4961ec79e02c-browser]
- Reverse the preferences-tampering workflow: `Local State` parsing → profile enumeration → `Preferences`/`Secure Preferences` modification → HMAC recomputation [b95f4961ec79e02c-browser]
- Key detail: Module compares `%USERDOMAIN%` with `GetComputerNameA()` output to decide between `Secure Preferences` vs. `Preferences` (edge-case handling, purpose unclear) [b95f4961ec79e02c-browser]

### 3. Analyze extension capabilities

**Obtain the extension package:**

- **SYS010 Chrome:** Download from attacker-controlled static subdomain (e.g., `static.docs-helper.top`) or extract from Google admin console if you can access it [b7f4cd06e8908ead-browser]
- **SYS010 Firefox:** Download `.xpi` using extension ID from Mozilla (if still available) or extract from local profile [b7f4cd06e8908ead-browser]
- **Remus Chrome:** Extract from `%TEMP%` or `.rdata` section of module DLL [b95f4961ec79e02c-browser]

**Deobfuscate and analyze:**

1. **Manifest inspection:**
   - Permissions: `<all_urls>`, `cookies`, `storage`, `alarms`, `scripting`, `webRequest` [34599e7b6c56f4b3-browser, b95f4961ec79e02c-browser, b7f4cd06e8908ead-browser]
   - Target sites from `host_permissions`: `mail.google.com`, `outlook.live.com`, `facebook.com` [34599e7b6c56f4b3-browser, b95f4961ec79e02c-browser, b7f4cd06e8908ead-browser]

2. **Background script / service worker:**
   - **Activation gating:** SYS010 extensions check for bot identity in `chrome.storage.managed` or `browser.storage.managed`; they do nothing without it [b7f4cd06e8908ead-browser]
   - **C2 communication:** Contact intervals (every 1 minute for Remus Gmail polling, every 5 minutes for SYS010 task requests) [b95f4961ec79e02c-browser, b7f4cd06e8908ead-browser]
   - **Cookie theft:** All cookies read and uploaded to C2 [34599e7b6c56f4b3-browser, b7f4cd06e8908ead-browser]
   - **Facebook/Meta data:** Obtain access token from existing session, query Graph API for ad accounts, Business Managers, Pages, spending, payment details [34599e7b6c56f4b3-browser, b7f4cd06e8908ead-browser]
   - **Email interception (Remus Chrome, SYS010 Chrome):** 
     - Remus: Polls Gmail Atom feed (`/mail/u/[0-9]/feed/atom`) for all 10 account indexes every minute, downloads full messages via attachment view endpoint (`?view=att&th=<id>&attid=0`), parses MIME, exfiltrates subject/body/sender [b95f4961ec79e02c-browser]
     - SYS010: Injects scripts into Gmail/Outlook webmail tabs only during tasks, captures session tokens, reads up to 50 recent messages (including Spam), uploads to C2, then **permanently deletes** selected messages (bypassing Trash in Gmail, no Deleted Items in Outlook) [34599e7b6c56f4b3-browser, b7f4cd06e8908ead-browser]
     - SYS010 can wait until no Chrome window has focus to avoid detection [b7f4cd06e8908ead-browser]

3. **Configuration downloads:**
   - SYS010 downloads Facebook-specific API calls in a digitally signed config file from C2, keeping targeting logic server-side [b7f4cd06e8908ead-browser]

4. **C2 fallback channels:**
   - SYS010: ECDSA-signed domain lists from Telegram bots and Cloudflare R2 files; extensions verify signatures with embedded public key [b7f4cd06e8908ead-browser]
   - PHP loader uses separate HMAC-SHA256 authenticated messages from Telegram, Google Docs, Google Sites, R2 [b7f4cd06e8908ead-browser]

### 4. Pivot on infrastructure

**For Chrome admin console enrollment (SYS010):**

- The `CloudManagementEnrollmentToken` points to an attacker-controlled Google admin console (e.g., `schools-account.com`) [b7f4cd06e8908ead-browser]
- If the console is still active, enumerate all extensions it pushes and other victim organizations [b7f4cd06e8908ead-browser]
- Search for other extensions or campaigns using the same console domain

**For Firefox ExtensionSettings:**

- Mozilla signature date often matches campaign start (e.g., Oct 16, 2026 for SYS010) [b7f4cd06e8908ead-browser]
- Search Mozilla's signing queue and AMO review history for other extensions signed on the same date or by the same developer account [b7f4cd06e8908ead-browser]

**For extension static hosting:**

- SYS010 Chrome extension hosted at `static.docs-helper.top` with specific SHA256 [b7f4cd06e8908ead-browser]
- Write proxy/CDN/passive-DNS rules for `static.*` subdomains under attacker TLD set (`.top` for SYS010) [b7f4cd06e8908ead-browser]

**For C2 fallback sources:**

- Monitor Telegram bot descriptions and Cloudflare R2 files for new signed domain lists [b7f4cd06e8908ead-browser]
- Track Google Docs, Google Sites URLs embedded in loader code [b7f4cd06e8908ead-browser]

### 5. Check for persistence artifacts

**SYS010:**

- Scheduled tasks named `StandardUpdate-<SID>-<hash>` (runs at logon, 1 min delay) and `TaskService-<SID>-<hash>` (every 3 minutes via VBScript launcher `php.vbs`) [b7f4cd06e8908ead-browser]
- Task names include user SID and SHA-1 hash of install path [b7f4cd06e8908ead-browser]
- Check `%LOCALAPPDATA%\Packages\m.txt` for machine ID (old SYS01 location reused by SYS010) [b7f4cd06e8908ead-browser]
- Decoy wallpaper app contacts `best-pc-softs.top` for catalog, revealing additional infrastructure [b7f4cd06e8908ead-browser]

**Remus:**

- No scheduled tasks; relies on Remus core binary execution and dynamic module delivery [b95f4961ec79e02c-browser]

## Detection ideas

### Registry monitoring

**High confidence:**

```sigma
title: Browser Enterprise Policy Modification on Personal Device
status: experimental
logsource:
  category: registry_set
  product: windows
detection:
  selection_chrome:
    TargetObject|contains:
      - '\\SOFTWARE\\Policies\\Google\\Chrome\\ExtensionInstallForcelist'
      - '\\SOFTWARE\\Policies\\Google\\Chrome\\CloudManagementEnrollmentToken'
  selection_firefox:
    TargetObject|contains: '\\SOFTWARE\\Policies\\Mozilla\\Firefox\\ExtensionSettings'
  selection_edge:
    TargetObject|contains: '\\SOFTWARE\\Policies\\Microsoft\\Edge\\ExtensionInstallForcelist'
  filter:
    Image|contains:
      - '\\System32\\'
      - '\\Program Files\\Group Policy\\'
  condition: (1 of selection_*) and not filter
falsepositives:
  - Legitimate enterprise browser management
level: high
```
[34599e7b6c56f4b3-browser, b7f4cd06e8908ead-browser]

### Chrome preferences tampering (Remus pattern)

```sigma
title: Chrome Preferences File Modification by Suspicious Process
status: experimental
logsource:
  category: file_event
  product: windows
detection:
  selection:
    TargetFilename|contains:
      - '\\Google\\Chrome\\User Data\\Default\\Preferences'
      - '\\Google\\Chrome\\User Data\\Default\\Secure Preferences'
      - '\\Google\\Chrome\\User Data\\Profile'
    TargetFilename|endswith:
      - 'Preferences'
      - 'Secure Preferences'
  filter:
    Image|contains:
      - '\\chrome.exe'
      - '\\setup.exe'
  condition: selection and not filter
falsepositives:
  - Legitimate Chrome updates or configuration tools
level: medium
```
[b95f4961ec79e02c-browser]

### UAC spam detection

```sigma
title: Repeated UAC Elevation Prompts - Potential Policy Abuse
status: experimental
logsource:
  product: windows
  service: security
detection:
  selection:
    EventID: 4688
    ParentProcessName|endswith: 'consent.exe'
  timeframe: 5m
  condition: selection | count() > 10
falsepositives:
  - Software installers with multiple legitimate elevation requests
level: medium
```
[34599e7b6c56f4b3-browser, b7f4cd06e8908ead-browser]

### Process creation for extension extraction and Chrome relaunch

```kql
DeviceProcessEvents
| where ProcessCommandLine has_all("Expand-Archive", "%TEMP%", ".zip", "-DestinationPath")
| where ProcessCommandLine matches regex @"[a-z]{32}\.zip"
| project Timestamp, DeviceName, ProcessCommandLine, InitiatingProcessFileName
```
[b95f4961ec79e02c-browser]

```sigma
title: Chrome Relaunch with Restore Session After Termination
status: experimental
logsource:
  category: process_creation
  product: windows
detection:
  selection:
    Image|endswith: '\\chrome.exe'
    CommandLine|contains: '--restore-last-session'
  timeframe: 30s
  condition: selection and chrome_terminated_recently
falsepositives:
  - User manually relaunching Chrome after crash
level: low
```
[b95f4961ec79e02c-browser]

### Scheduled task creation (SYS010)

```sigma
title: SYS010 Scheduled Task with PHP Execution
status: experimental
logsource:
  category: process_creation
  product: windows
detection:
  selection:
    Image|endswith: '\\schtasks.exe'
    CommandLine|contains|all:
      - '/Create'
      - 'php.exe'
  selection_names:
    CommandLine|contains:
      - 'StandardUpdate-'
      - 'TaskService-'
  condition: selection and selection_names
falsepositives:
  - Legitimate PHP scheduled tasks
level: high
```
[b7f4cd06e8908ead-browser]

### Extension artifact hunting

**YARA for known extension IDs:**

```yara
rule ForceInstalled_Malicious_Extensions {
  meta:
    description = "Detects known malicious extensions from SYS010 and Remus campaigns"
  strings:
    // SYS010 Chrome
    $ext_sys010_chrome1 = "ikpkhjechdnnfjedponpfmigmgcjgabi" ascii
    $ext_sys010_chrome2 = "pmhmgkohdaacioooendcjcibkefifjja" ascii
    // SYS010 Firefox
    $ext_sys010_firefox = "{8819e3bb-599d-4c03-a958-402237346b01}" ascii
    // Remus Chrome
    $ext_remus1 = "cfmepkojgnkahbmgablgdahdomjdppgf" ascii
    $ext_remus2 = "mgggekjcdcdaiagafcbdhcdapifehhmc" ascii
    // Common capabilities
    $gmail = "mail.google.com" ascii
    $outlook = "outlook.live.com" ascii
    $fb_graph = "graph.facebook.com" ascii
  condition:
    1 of ($ext_*) or (2 of ($gmail, $outlook, $fb_graph))
}
```
[34599e7b6c56f4b3-browser, b95f4961ec79e02c-browser, b7f4cd06e8908ead-browser]

**OSQuery for installed extensions:**

```sql
SELECT * FROM chrome_extensions 
WHERE identifier IN (
  'ikpkhjechdnnfjedponpfmigmgcjgabi',
  'pmhmgkohdaacioooendcjcibkefifjja',
  'cfmepkojgnkahbmgablgdahdomjdppgf',
  'mgggekjcdcdaiagafcbdhcdapifehhmc'
) OR name IN ('Docs Helper', 'Document Hub', 'Google Sheets');
```
[b7f4cd06e8908ead-browser]

### Network detection

- **Extension C2 contact patterns:** HTTPS POST to `.top` domains at fixed intervals (1 min for Remus, 5 min for SYS010) [b95f4961ec79e02c-browser, b7f4cd06e8908ead-browser]
- **Gmail Atom feed polling:** Unusual access to `/mail/u/[0-9]/feed/atom` for all 10 account indexes in rapid succession [b95f4961ec79e02c-browser]
- **Fallback channel monitoring:** Telegram bot API calls, Cloudflare R2 file fetches, Google Docs/Sites access from browser extension contexts [b7f4cd06e8908ead-browser]

## Pitfalls

- **"Managed by your organization" alone is not proof of malice.** Legitimate enterprise management also displays this message. Always confirm registry keys point to attacker infrastructure, not your organization's actual MDM. [34599e7b6c56f4b3-browser, b7f4cd06e8908ead-browser]
- **Valid digital signatures do not mean safe.** Both SYS010 (MeisterTask Electron binary, Docker-signed 7zr.exe) and legitimate Firefox extension signatures can be present on malicious code. Check for mismatched app name vs. certificate subject and functionality. [b7f4cd06e8908ead-browser]
- **Extensions dormant on initial inspection.** SYS010 extensions require managed storage values written by the installer before they activate. Static analysis alone may show benign code; dynamic analysis after the full infection chain is needed. [b7f4cd06e8908ead-browser]
- **Chrome preferences tampering is not a vulnerability.** The Remus technique uses a documented bypass from 2015 research. Do not report it as a zero-day; it's a known integrity limitation. [b95f4961ec79e02c-browser]
- **Email deletion is counter-forensics.** If you find Gmail/Outlook read permissions in a suspicious extension, assume 2FA codes and security alerts are being intercepted and erased. Check Trash/Deleted Items for bulk deletions around infection time. [34599e7b6c56f4b3-browser, b7f4cd06e8908ead-browser]
- **Uninstalling the extension may not be enough.** The installer may still be running (SYS010 scheduled tasks, Remus core binary). Remove persistence mechanisms and reset browser policies. [b7f4cd06e8908ead-browser]
- **Factory reset or extension removal may not persist.** SYS010 scheduled tasks will reinstall the extension and re-enroll the browser. Kill tasks, remove registry keys, and optionally create a legitimate enterprise enrollment to block attacker enrollment. [b7f4cd06e8908ead-browser]

## Pivots summary

| From | To | Data source | Notes |
|------|----|--------------|---------|
| "Managed by your organization" message | Registry keys for policies | Registry inspection | First step |
| `CloudManagementEnrollmentToken` domain | Google admin console, other extensions pushed | Google Workspace admin, passive DNS | SYS010 Chrome pivot |
| Extension ID in Firefox policy | Mozilla AMO, signing date, developer account | Mozilla Add-ons, signing records | Find sibling extensions |
| Extension static host (e.g., static.docs-helper.top) | Other variants, campaign infrastructure | Passive DNS, CDN logs | Write detection rules for `static.*` pattern |
| Developer Mode enabled + `.bak` files | Preferences tampering workflow | File system timestamps, process lineage | Remus technique indicator |
| Scheduled task name pattern (`StandardUpdate-<SID>`) | PHP loader directory, bot C2 | Task scheduler, file system | SYS010 persistence |
| Bot machine ID in `m.txt` | Old SYS01 infections | File system, telemetry | Retrospective hunting |
| C2 fallback sources (Telegram, R2, Google Docs) | New domains, campaign updates | Telegram API, R2 files, Google Docs | Monitor for signed messages |
| Email deletion capability | Exfiltrated 2FA codes, security alerts | Gmail/Outlook message logs | Counter-forensics indicator |
| Extension permissions (`<all_urls>`, `scripting`) | Injection targets, data theft scope | Manifest analysis | Capability assessment |

## Open questions

- What is the exact hardware fingerprint and blocklist criteria used by SYS010 C2 to decide which victims receive `eclient.php` and extensions? [b7f4cd06e8908ead-browser]
- How do attackers operate Google admin consoles (e.g., schools-account.com) and Windows MDM servers without detection and takedown by Google/Microsoft? [b7f4cd06e8908ead-browser]
- What is the full schema of SYS010's digitally signed Facebook configuration file? Understanding this could predict new targeting. [b7f4cd06e8908ead-browser]
- Why does Remus module compare `%USERDOMAIN%` with `GetComputerNameA()` to decide between `Secure Preferences` vs. `Preferences`? What edge case does this handle? [b95f4961ec79e02c-browser]
- How common is Remus email interception module in the wild? Is it actually exclusive to premium tiers or deployed more broadly? [b95f4961ec79e02c-browser]
- What determines when SYS010 Chrome extension opens "attacker-controlled time windows" for email reading? [b7f4cd06e8908ead-browser]
- Why doesn't Remus extension exfiltrate attachment contents despite parsing their names? Bandwidth, opsec, or future placeholder? [b95f4961ec79e02c-browser]

## Sources

- 34599e7b6c56f4b3-browser: https://www.bleepingcomputer.com/news/security/sys010-malware-abuses-browser-management-to-spy-on-gmail-outlook/
- b95f4961ec79e02c-browser: https://www.gendigital.com/blog/insights/research/remus-stealer-email-interception-analysis
- b7f4cd06e8908ead-browser: https://www.bitdefender.com/en-au/blog/labs/sys010-reloaded-malvertising-campaign-targeting-meta-business-accounts
