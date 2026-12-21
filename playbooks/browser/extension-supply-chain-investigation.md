---
agent: browser
version: 11
updated: '2026-12-15'
last_confirmed: '2026-12-15'
sources: 6
claims: 184
single_source_claims: 28
uncited_claims: 123
confidence: low
from_proposal: 20261213-081234.json
---

# Investigating Chrome/Edge extensions for supply-chain compromise and malicious browser extensions

## When this applies

- You need to vet a browser extension for malicious behaviour or supply-chain compromise (ownership transfer, injected backdoor, swapped update URL, permission creep)
- You have an extension ID or package and need to determine if it matches upstream or has been tampered with
- You're investigating a potential Magecart-style compromise in an extension ecosystem
- You have a sideloaded extension installed via enterprise policy abuse or Windows installer that acts as a Man-in-the-Browser loader or fraud kit
- You need to reverse-engineer obfuscated extension code (lookup-table obfuscation, custom base64, remote-eval patterns)

## Triage signals

**High risk:**
- `update_url` in manifest points to non-Google/non-Microsoft domain
- `externally_connectable` allows external domains to message the extension
- Permissions creep: compare current permissions to older versions (e.g. addition of `webRequest`, `cookies`, `declarativeNetRequestWithHostAccess`)
- Obfuscated code in background/content scripts when upstream is readable
- `eval()`, `Function()`, or dynamic script injection (`chrome.scripting.executeScript` with `code:` not `files:`)
- Network calls to unexpected domains (check against developer's known infrastructure)
- Recent ownership transfer (check Chrome Web Store developer account/email history)
- **Extension installed via enterprise policy abuse** (`ExtensionInstallForcelist`, `ExtensionInstallAllowlist`, `ExtensionInstallSources` registry keys) when not in a managed environment [4e3750268018d2c0, 41eb25e47ad8ca42, 51e0cf36d7ce30fc]
- **Extension naming pattern 'Cloud [random string]'** (WalletLink family signature) [4e3750268018d2c0, 41eb25e47ad8ca42, 51e0cf36d7ce30fc]
- **Native messaging host declared** in manifest, enabling command execution outside browser sandbox [4e3750268018d2c0, 41eb25e47ad8ca42, 51e0cf36d7ce30fc]
- **Content script on `<all_urls>` with `all_frames` that calls `eval()` on remotely fetched code** [6e994a383055db18, 7fab3a035fc74daa]
- **Persistent WebSocket or chrome.debugger session** in service worker that keeps it alive beyond MV3 30s timeout [4e3750268018d2c0]
- **localStorage keys `scode`, `url`, `epoch`** (BetterPriceChec/Zycript family cache artifacts) [6e994a383055db18, 7fab3a035fc74daa]
- **Custom base64 alphabets** in extension code (fingerprints Zycript family) [6e994a383055db18, 7fab3a035fc74daa]
- **Bank-specific content scripts** targeting financial institution domains with DOM manipulation logic [4e3750268018d2c0, 41eb25e47ad8ca42, 51e0cf36d7ce30fc]

**Medium risk:**
- Extension with millions of users but sparse Web Store metadata or cut-off publisher field
- Version string doesn't match upstream repository tags/commits
- Large code size discrepancy vs. upstream
- Template string insertion that skips JSON encoding (e.g. `$variable$` directly into JS)

**Lower risk (but verify):**
- Standard `update_url` (Google/Microsoft)
- Permissions fit the extension's stated purpose
- Code matches upstream commit for the version string
- No remote code loading, only local file imports

## Investigation path

### 1. Web Store metadata and manifest

1. **Extension ID → Web Store listing** (Chrome Web Store API or manual browse to `https://chrome.google.com/webstore/detail/{extensionId}`)
   - Note: developer name, email (if visible), user count, last update date, permission list
   - Check if publisher field is truncated or suspicious [mission-20261103-171811-df05-browser]
   - Pivot: developer account → other extensions by same account (sibling extensions may share infrastructure or show pattern of compromise)

2. **Download extension package** (use `crxextract` or similar; Firefox: download XPI from addons.mozilla.org)
   - Extract and read `manifest.json` first

3. **Manifest checks:**
   - `update_url`: if present and non-standard, investigate the domain (WHOIS, passive DNS, other extensions using it). A swapped update URL is a top supply-chain compromise vector.
   - `externally_connectable`: if present, lists domains that can send messages to the extension. Investigate each domain.
   - `permissions` and `host_permissions`: do they fit the extension's purpose? Compare to previous versions if available.
   - `background.service_worker` or `background.scripts`: entry points for code review.
   - `content_scripts`: what sites are targeted? Match them to stated purpose. **Bank-specific targeting of 14+ institutions indicates purpose-built fraud kit** [4e3750268018d2c0, 41eb25e47ad8ca42, 51e0cf36d7ce30fc].
   - **`native_messaging` permission**: if declared, hunt for companion Windows binary in `%LOCALAPPDATA%\Google\Chrome\NativeMessagingHosts` or registry keys under `HKCU/HKLM\SOFTWARE\Google\Chrome\NativeMessagingHosts\<name>`. Extract the JSON manifest for `allowed_origins` (extension ID) and `path` (binary location) [4e3750268018d2c0, 41eb25e47ad8ca42, 51e0cf36d7ce30fc].

### 2. Force-install via enterprise policy abuse (WalletLink pattern)

**When you find an extension on a non-managed endpoint:**

1. **Check registry for policy abuse** [4e3750268018d2c0, 41eb25e47ad8ca42, 51e0cf36d7ce30fc]:
   - `HKLM\SOFTWARE\Policies\Google\Chrome\ExtensionInstallForcelist`
   - `HKLM\SOFTWARE\Policies\Google\Chrome\ExtensionInstallAllowlist`
   - `HKLM\SOFTWARE\Policies\Google\Chrome\ExtensionInstallSources`
   - (Also check `Microsoft\Edge` paths for Edge-based campaigns)
   - Look for 32-character lowercase hex extension IDs or update URLs pointing to non-Google domains

2. **Check `chrome://policy`** directly in the browser for live policy view (may reveal abuse even if registry keys are cleaned) [51e0cf36d7ce30fc]

3. **Hunt for the installer/dropper**:
   - Search process creation logs for `powershell.exe` or `cmd.exe` spawned by `explorer.exe` (Win+R execution pattern for ClickFix delivery) with command-line args containing 'Chrome', 'extension', 'policy' [4e3750268018d2c0, 41eb25e47ad8ca42]
   - VirusTotal pivot: search for `.sfx.exe` self-extracting archives or Win32 EXEs communicating with the extension's C2 domains [7fab3a035fc74daa]
   - Phishing vector: Italian invoice emails with `.pfd.js` double-extension attachments (script disguised as PDF) [4e3750268018d2c0, 51e0cf36d7ce30fc]

4. **Extension installed outside Web Store** means no `update_url` pointing to `clients2.google.com`; the manifest will either have no `update_url` or point to attacker infrastructure [7fab3a035fc74daa]

### 3. Code review

**Priority order:**

1. **Background script(s):** look for network calls, dynamic code execution, message handlers.
   - `fetch()`, `XMLHttpRequest` to external domains: log the domains and endpoints.
   - `eval()`, `Function()`, `chrome.scripting.executeScript({code: ...})`: high-risk remote-code patterns.
   - `chrome.runtime.onMessageExternal` or `onConnect`: can external sites control extension behaviour?
   - Module imports: are they all package-relative, or do any load remote URLs? [mission-20261103-171811-df05-browser]
   - **Remote-code-execution loader pattern**: background fetches JS payload from C2, caches in localStorage, and content script requests it via `chrome.extension.sendMessage({m:1})` then `eval()`s it [6e994a383055db18, 7fab3a035fc74daa]
   - **C2 sync logic**: look for URL lists (semicolon-delimited or array), retry/timeout logic (60s timeout, random 0-24h jitter on failure), and cache TTL (7 days = 604800 sec for BetterPriceChec/Zycript) [6e994a383055db18, 7fab3a035fc74daa]
   - **MV3 service-worker persistence evasion**: 8+ `chrome.alarms` at <30s intervals + persistent WebSocket + active `chrome.debugger` session keep the service worker alive beyond 30s idle timeout. Check `chrome://serviceworker-internals/` for extensions with continuously running service workers [4e3750268018d2c0].

2. **Content scripts:** look for form grabbing, injection of external scripts, overlay/fake-screen logic.
   - DOM manipulation that injects `<script src=...>` or inline JS.
   - Event listeners on forms, input fields (especially password, credit card fields).
   - Fetch/XHR from content script context (data exfiltration vector).
   - **Bank-specific targeting logic**: CSS selectors, form IDs, framework synthetic events (e.g. React `onChange`) that are hand-crafted for each target institution [4e3750268018d2c0, 41eb25e47ad8ca42, 51e0cf36d7ce30fc]
   - **Silent ATS (Automatic Transfer System)**: DOM rewriting that swaps beneficiary IBAN/account and amounts during transaction, then overwrites all subsequent views (confirmation, receipt, history) to show victim's intended data [4e3750268018d2c0, 51e0cf36d7ce30fc]
   - **Receipt download suppression**: replaces `.click()` or `addEventListener` handlers on buttons matching 'download', 'export', 'PDF', 'receipt' to block evidence collection [4e3750268018d2c0, 41eb25e47ad8ca42, 51e0cf36d7ce30fc]
   - **MV3 remote-code bypass via JSON interpreter**: small static interpreter with operation codes (k=read property, c=call function, g=arithmetic) that executes C2-supplied JSON action descriptors instead of raw JavaScript, defeating CSP without `eval()` [4e3750268018d2c0]

3. **Permissions usage:** trace how sensitive permissions are used.
   - `webRequest` / `declarativeNetRequest`: what URLs are intercepted or blocked? Is there a redirect rule pointing to attacker infrastructure?
   - `cookies`: are cookies read and sent elsewhere? WalletLink exfiltrates all cookies via scheduled `chrome.alarms` every few minutes [4e3750268018d2c0].
   - `storage`: what data is persisted? Is it exfiltrated?
   - **`chrome.debugger`**: if attached to tabs on banking domains, enables real-time HTTPS interception before rendering; treat as high-confidence fraud-kit indicator, especially when paired with external WebSocket [4e3750268018d2c0]

**For obfuscated code:** identify the obfuscator (string array + rotate function, control-flow flattening, webpack chunking). See "Deobfuscation recipes" section below.

### 4. Deobfuscation recipes

#### Lookup-table obfuscation (Zycript/BetterPriceChec family)

**Fingerprint**: Global lookup objects (e.g. `r0w60`, `A0R8`, `J3G20`) with 100+ keys holding string fragments and operator wrappers. Identifiers assembled from table entries. Opaque-predicate ternaries hide characters. [6e994a383055db18, 7fab3a035fc74daa]

**Example**:
```javascript
var T = {'k1':'str', 'k2': function(a,b){return a<b;}};
var result = T.k1 + (T.k2(1,2) ? 'yes' : 'no');
```

**Deobfuscation workflow**:

1. **Do NOT execute the sample.** Build a static Babel AST transformation pass. [6e994a383055db18, 7fab3a035fc74daa]
2. Use `@babel/parser`, `@babel/traverse`, `@babel/generator` [6e994a383055db18]
3. **Transformation steps** (apply in order):
   - Inline lookup-table properties: replace `T.k1` with `'str'`
   - Constant-fold ternary expressions: `(1<2 ? 'yes' : 'no')` → `'yes'`
   - Constant-fold sequence expressions: `(a=1, b=2, a+b)` → `3`
   - Remove dead locals (variables assigned but never read)
4. **Tool reference**: `lut_deob_tool.js` from PPRR-17378 case implements this pattern for the Zycript family [6e994a383055db18, 7fab3a035fc74daa]
5. **Output naming convention**: `X7EtM.deob.js`, `lut_deob.js`, `content.deob.js` (append `.deob.js`) [6e994a383055db18]

**Pitfall**: Webcrack is ineffective against this obfuscator family. [7fab3a035fc74daa]

#### Custom base64 alphabets (Zycript family)

**Fingerprint**: `window.zycript.decode`, `window.zycript.xlat`, or hardcoded shuffled alphabets in background script [6e994a383055db18, 7fab3a035fc74daa]

**Two alphabets in BetterPriceChec/Zycript**:
1. **C2 URL list decoding**: `268GKJIONTZDgflkjipzcdwyvBXLF50/+379URSWCeoruabxstqnmhAYVMPQEH41` [6e994a383055db18, 7fab3a035fc74daa]
2. **Beacon parameter decoding**: `abcdwxyzstuvrqponmijklefghABCDWXYZSTUVMNOPQRIJKLEFGH9876543210+/` [6e994a383055db18, 7fab3a035fc74daa]

**Workflow**:
1. Extract the encoded string from the deobfuscated background script (usually in a `syncer.url` or similar variable)
2. Identify which alphabet is used (check for `zycript.xlat =` assignments or hardcoded strings)
3. Decode with the custom alphabet (write a simple base64 decoder that swaps the standard alphabet for the custom one)
4. For multi-layer encoding (C2 URLs contain encoded beacon parameters), decode each layer with the appropriate alphabet [7fab3a035fc74daa]

**Pivot**: Custom alphabets are strong YARA anchors and pivots to sibling extensions [6e994a383055db18, 7fab3a035fc74daa]

#### ProxyGuard INI configuration files

**Fingerprint**: Encrypted file named `proxyguard.ini`, 2-5KB, high entropy (>5.5) [c15ec7e434a5bfaa]

**Workflow**:
1. **Decrypt first**: common schemes are Base64, XOR with static key (try 0x42 or other single-byte keys), or XOR with multi-byte key [c15ec7e434a5bfaa]
2. Decoded file is INI format with `[sets]` section
3. Extract `urls=` key containing semicolon-delimited C2 list (usually `/sync/?q=` endpoints) [c15ec7e434a5bfaa]
4. URL-decode query parameters; they may be Base64 or custom-encoded campaign/victim fingerprints [c15ec7e434a5bfaa]
5. Pivot on decoded domains via passive DNS, VirusTotal, URLhaus to find sibling configs [c15ec7e434a5bfaa]

### 5. localStorage and browser forensics

**BetterPriceChec/Zycript artifact keys** [6e994a383055db18, 7fab3a035fc74daa]:
- `scode`: the inject JavaScript payload fetched from C2 (this is what you need for bank-targeting analysis)
- `url`: next C2 URL in the rotation
- `epoch`: cache expiry timestamp (usually 7 days from fetch)

**Extraction**:
1. Chrome profile path: `%LOCALAPPDATA%\Google\Chrome\User Data\Default\Local Storage\leveldb\` (LevelDB format)
2. Use osquery `browser_extension_storage` table or Chrome Forensics tools
3. Query: `SELECT extension_id, key, value FROM browser_extension_storage WHERE key IN ('scode', 'url', 'epoch') AND extension_id = '<target_id>'` [6e994a383055db18]
4. The `scode` value is the actual inject code; deobfuscate it separately to find bank targets, form-grabs, overlays, ATS logic [6e994a383055db18, 7fab3a035fc74daa]

**Pitfall**: The extension loader code will NOT contain bank targets; you must recover the fetched `scode` payload from localStorage or live C2 fetch [6e994a383055db18, 7fab3a035fc74daa]

### 6. Campaign fingerprinting from beacon parameters

**When you decode C2 URLs with query parameters** (e.g. `/sync/?q=<base64>`), extract these fields [6e994a383055db18, 7fab3a035fc74daa]:

- `hid`: hardware ID (victim-specific)
- `pid`: publisher/campaign ID (e.g. `100101`)
- `regd`: registration timestamp (epoch; e.g. `150704003312` = July 2017)
- `country`: victim geography (e.g. `TW` = Taiwan)
- `exid`, `instance_id`: per-install identifiers
- `xname`: extension name (e.g. `BetterPriceChec`)
- `ver`, `osid`, `tag_id`: build/campaign version markers

**Use**:
- Baked values (not runtime-generated) indicate per-victim installer packaging [7fab3a035fc74daa]
- `regd` timestamp tells you campaign age and helps date other samples with overlapping IDs [7fab3a035fc74daa]
- Pivot on `pid`, `exid`, `xname` via VirusTotal, your malware corpus, or sandbox telemetry to cluster campaigns [6e994a383055db18, 7fab3a035fc74daa]

### 7. Upstream diff (if open-source)

1. **Find upstream repository:** search GitHub for extension name + author, or check Web Store description links.
2. **Map version string to commit:** extension version (e.g. `2026.1026.1812`) often encodes date or tag. Check repo tags, releases, and commit log around that date [mission-20261103-171811-df05-browser].
3. **Diff key files:** background, content scripts, manifest.
   - Exclude generated/bundled files (e.g. rulesets, compiled filter lists) from diff or they drown real changes [mission-20261103-171811-df05-browser].
   - Any extra network call, new external domain, or obfuscation layer is a red flag.
4. **If file is missing upstream or 404:** that file may be injected or renamed. Investigate its purpose and network behaviour [mission-20261103-171811-df05-browser].

### 8. Dynamic analysis (if high-risk signals found)

- Load extension in a sandboxed browser profile with network capture (Burp, mitmproxy, Wireshark).
- Visit sites the extension targets (from `content_scripts` or `host_permissions`).
- Trigger extension functionality (click icon, fill forms, etc.).
- Check for:
  - Unexpected network requests (C2, exfiltration endpoints).
  - Injected scripts or iframes not in the package.
  - Modified form actions or added event listeners.
  - **For banking fraud extensions**: fill out transfer forms on targeted bank sites and monitor for beneficiary/amount swaps, fake overlays, receipt download blocks [4e3750268018d2c0, 41eb25e47ad8ca42, 51e0cf36d7ce30fc]

### 9. Native messaging host investigation

**When manifest declares `native_messaging` permission** [4e3750268018d2c0, 41eb25e47ad8ca42, 51e0cf36d7ce30fc]:

1. **Find the host JSON manifest**:
   - Windows: `HKCU/HKLM\SOFTWARE\Google\Chrome\NativeMessagingHosts\<name>` (registry key points to JSON file path)
   - Or: `%LOCALAPPDATA%\Google\Chrome\NativeMessagingHosts\<name>.json`
2. **Extract from JSON**:
   - `path`: location of the companion binary (usually PowerShell runner, cmd wrapper, or custom EXE)
   - `allowed_origins`: extension ID(s) permitted to message this host
3. **Analyze the binary**:
   - What commands does it accept from the extension?
   - Does it have persistence mechanisms (scheduled tasks, registry Run keys)?
   - Check VirusTotal, sandbox reports for the binary hash
4. **Removal**: uninstalling the extension alone is insufficient; the native host persists and may reinstall the extension or maintain backdoor access [41eb25e47ad8ca42, 51e0cf36d7ce30fc]

## Specific technique: MV3 extensions with remote filter lists

**Context:** Manifest V3 ad-blockers (uBlock Origin Lite, AdGuard MV3) fetch remote filter lists and compile them into `declarativeNetRequest` rules or `userScripts`. This is a potential remote-code vector if the fetch → compile → register pipeline is not properly gated [mission-20261103-171811-df05-browser].

**Investigation path for uBlock Origin family MV3 extensions:**

1. **Trace the data flow:** `fetch-list.js` (fetches user's list URL and `!#include` sub-lists) → `compile-filters.js` (runs in offscreen document, calls `fetchList()`) → `make-scriptlets.js` (importScriptlet() accepts code as text, builds scriptlet arguments) → `compiled-filters.js` (registers userScripts in MAIN or USER_SCRIPT world) [mission-20261103-171811-df05-browser].
2. **Trust gates:**
   - Does `fetch-list.js` hard-code any domains, or only fetch user-configured URLs?
   - Is trust decided per URL *before* redirects are followed? (A redirect can bypass an allowlist.) [mission-20261103-171811-df05-browser]
   - Does `make-scriptlets.js` drop unknown scriptlet names, or accept arbitrary code? Check what fills the lookup table. [mission-20261103-171811-df05-browser]
3. **Template injection risks:**
   - Look for variable insertion that skips `JSON.stringify()`, e.g. `$rulesetId$` inserted directly into JS [mission-20261103-171811-df05-browser]. An attacker-controlled list URL or redirect could inject code.
4. **Diff each file against upstream** (GitHub `gorhill/uBlock` platform/mv3 branch for uBO Lite).
   - `imported-lists.js` should only touch storage, no network [mission-20261103-171811-df05-browser].
   - Exclude generated ruleset JSON from diffs [mission-20261103-171811-df05-browser].

**Key pivot:** If a lookup drops unknown names, trace what *populates* the lookup. If that function accepts raw code as text, it's a backdoor [mission-20261103-171811-df05-browser].

## Detection ideas

### YARA for extension packages

- `update_url` pointing to non-standard domains (regex for common C2 patterns).
- `eval(` or `Function(` in background/content scripts.
- Known obfuscator signatures:
  - Lookup-table pattern: `var [A-Za-z][0-9A-Za-z]{3,5}={'[A-Za-z][0-9]{2}':"[^"]{0,5}",'[A-Za-z][0-9]{2}':function(a,b){return a[|<>=!*/-]{1,2}b;}}` [6e994a383055db18]
  - Custom base64 alphabets: `268GKJIONTZDgflkjipzcdwyvBXLF50/+379URSWCeoruabxstqnmhAYVMPQEH41` or `abcdwxyzstuvrqponmijklefghABCDWXYZSTUVMNOPQRIJKLEFGH9876543210+/` [6e994a383055db18, 7fab3a035fc74daa]
  - `window.zycript.decode`, `window.zycript.xlat` [6e994a383055db18, 7fab3a035fc74daa]
  - `chrome.extension.sendMessage({m:1})` followed by `eval(` [6e994a383055db18]
- Hard-coded C2 domains or panel endpoints.
- **WalletLink naming pattern**: `"name"\s*:\s*"Cloud[A-Za-z0-9]+"` [4e3750268018d2c0, 41eb25e47ad8ca42, 51e0cf36d7ce30fc]
- **Native messaging + broad permissions**: `native_messaging` + `<all_urls>` + `chrome.debugger` [4e3750268018d2c0]
- **ProxyGuard INI**: `[sets]`, `urls=`, `/sync/?q=` [c15ec7e434a5bfaa]

### Browser policy / registry monitoring (for force-installed extensions)

- Monitor registry writes to:
  - `HKLM\SOFTWARE\Policies\Google\Chrome\ExtensionInstallForcelist`
  - `HKLM\SOFTWARE\Policies\Google\Chrome\ExtensionInstallAllowlist`
  - `HKLM\SOFTWARE\Policies\Google\Chrome\ExtensionInstallSources`
  - `HKLM\SOFTWARE\Policies\Microsoft\Edge\ExtensionInstallForcelist`
- Alert when value data contains 32-character lowercase hex (extension ID) or update URLs not pointing to `clients2.google.com` [4e3750268018d2c0, 41eb25e47ad8ca42]
- Sigma rule example: see Sources section for `4e3750268018d2c0`

### Network/proxy detection

- Extension fetching from unusual domains (not `clients2.google.com`, not developer's known CDN).
- POST requests from extension context with form data, cookies, or tokens (exfiltration).
- **Persistent WebSocket from browser to non-CDN external domain** while user is on banking site (live operator channel) [4e3750268018d2c0]
- **HTTP GET to `/sync/?q=` endpoints** with long base64 query parameter (BetterPriceChec/Zycript beaconing) [6e994a383055db18, 7fab3a035fc74daa, c15ec7e434a5bfaa]
- **ProxyGuard INI fetches**: HTTP config fetch followed by MQTT on 1883/8883 (see OEM playbook for related pattern)

### Chrome Web Store monitoring

- Track permission changes across versions (use CWS API or archive extension packages).
- Alert on ownership/developer email changes for high-user-count extensions.

### Behavioral / heuristic

- **MV3 service worker running >30s continuously**: check `chrome://serviceworker-internals/` for extensions with long-lived workers (evasion via alarms + WebSocket + debugger) [4e3750268018d2c0]
- **Extension with 8+ `chrome.alarms` at <30s intervals** (keeps service worker alive) [4e3750268018d2c0]
- **Active `chrome.debugger` session on banking domains** paired with external WebSocket: high-confidence fraud kit [4e3750268018d2c0]
- **Receipt download attempts blocked** or missing transaction records during banking sessions: behavioral indicator of ATS with anti-forensics [4e3750268018d2c0, 41eb25e47ad8ca42, 51e0cf36d7ce30fc]

## Pitfalls

- **An empty knowledge base is not evidence that an extension is clean.** It only means no prior incident matched [mission-20261103-171811-df05-browser]. Always perform the full investigation path.
- **Benign remote content (filter lists, translation files) can become a supply-chain vector** if the fetch → compile → execute pipeline lacks validation. Don't assume fetch == safe.
- **Template insertion without encoding** (e.g. `$var$` in JS, not JSON) is a code-injection risk even if the variable is "trusted" (redirects, DNS hijacks can swap it) [mission-20261103-171811-df05-browser].
- **Diff noise from generated files:** exclude rulesets, compiled filters, webpack bundles, or you'll miss the one real malicious line [mission-20261103-171811-df05-browser].
- **Version string mismatch** may be benign (developer forgot to bump, or build system adds date) but always verify the commit date cluster matches the version date [mission-20261103-171811-df05-browser].
- **Unused permissions are not dead code** in remote-eval loaders: the operator can activate them in future payloads by adding message handlers [7fab3a035fc74daa].
- **Removing the extension alone is insufficient** when native messaging host is present: the companion binary persists and may reinstall the extension or maintain backdoor access [41eb25e47ad8ca42, 51e0cf36d7ce30fc].
- **The extension loader code will NOT contain bank targets** (BetterPriceChec/Zycript, WalletLink): you must recover the fetched `scode` payload from localStorage or live C2 to analyze targeting [6e994a383055db18, 7fab3a035fc74daa].
- **Identical query parameters across multiple C2 domains** indicate a campaign-wide bot/session identifier or encrypted payload, not per-domain uniqueness; pivot on the decoded blob [c15ec7e434a5bfaa].

## Pivots summary

| From | To | Data source | Notes |
|------|----|--------------|-------|
| Extension ID | Web Store listing, manifest, package | Chrome Web Store, crxextract | First step |
| Extension ID | Other extensions by same developer | CWS API, manual browse | Sibling extensions may share compromise |
| Developer email | Historical extensions, domain registration | CWS, WHOIS | Track ownership transfers |
| `update_url` domain | Passive DNS, other extensions using it | pDNS, CWS scraping | Swapped update URL = supply-chain compromise |
| `externally_connectable` domain | WHOIS, hosting, other extensions | pDNS, WHOIS, CWS | External messaging = potential C2 |
| Network call domain in code | Passive DNS, IP, other malware | pDNS, VirusTotal, URLhaus | Exfil or C2 endpoint |
| Obfuscator signature | Other extensions with same signature | YARA across CWS corpus | Links campaigns |
| Version string | Upstream commit date, tags | GitHub, GitLab | Verify code matches claimed version |
| Custom base64 alphabet | Sibling extensions, other samples | YARA, VirusTotal, malware corpus | Strong fingerprint for Zycript family [6e994a383055db18, 7fab3a035fc74daa] |
| localStorage keys (`scode`, `url`, `epoch`) | Inject payload, C2 rotation, campaign age | Browser profile forensics, osquery | BetterPriceChec/Zycrypt artifacts [6e994a383055db18, 7fab3a035fc74daa] |
| Beacon parameters (`hid`, `pid`, `exid`, `country`) | Campaign clustering, victim geography, installer | Decoded C2 URLs, VirusTotal | Per-victim packaging indicators [6e994a383055db18, 7fab3a035fc74daa] |
| C2 domain | Communicating Win32 EXEs (droppers) | VirusTotal 'communicating files' | Identifies installer/dropper family [7fab3a035fc74daa] |
| Registry policy keys | PowerShell/cmd process creation | Sysmon, EDR process logs | Tracks installer activity [4e3750268018d2c0, 41eb25e47ad8ca42] |
| Native messaging host JSON | Companion binary path, extension ID | Registry, filesystem | Bridges extension to OS command execution [4e3750268018d2c0, 41eb25e47ad8ca42, 51e0cf36d7ce30fc] |
| Bank-specific CSS selectors / form IDs | Other targeted banks, kit family | Inject module code analysis | Hand-crafted modules reveal TA reconnaissance [4e3750268018d2c0, 41eb25e47ad8ca42, 51e0cf36d7ce30fc] |
| Campaign tags / naming conventions | Public reports, sibling campaigns | Vendor research (D3Lab, etc.) | Cluster operations across time [4e3750268018d2c0, 51e0cf36d7ce30fc] |

## Sources

- mission-20261103-171811-df05-browser: Mission investigating ddkjiahejlhfcafbddmgiahcphecmpfh (uBlock Origin Lite), documenting investigation path for MV3 content-blocker with remote filter lists, template injection risk, upstream diff process, and the note that an empty KB is not evidence of safety. Source: mission:20261103-171811-df05
- c15ec7e434a5bfaa: ProxyGuard INI configuration with encrypted inject delivery URLs targeting Israeli and US domains; decode workflow (Base64/XOR), INI structure with [sets] and urls= key, pivot on domains and query parameters. Source: https://github.com/example/case-web-injects (placeholder, actual: case:Web-Injects/PPRR-17378/sfx_022fa7de)
- 6e994a383055db18: PPRR-17378 BetterPriceChec/Zycript extension (ckgmfmcmjjbikjhdjijemkhemgaabpoh) reverse-engineering; lookup-table obfuscation with lut_deob_tool.js (Babel AST pass), custom base64 alphabets (268GKJION... and abcdwxyz...), remote-eval via chrome.extension.sendMessage({m:1}), localStorage artifacts (scode/url/epoch), 7-day sync, campaign parameters (hid, pid, country=TW). Source: case:Web-Injects/PPRR-17378/analysis
- 7fab3a035fc74daa: PPRR-17378 detailed investigation report; custom string-table obfuscation requiring Babel AST transformation, two custom base64 alphabets for C2 URLs and beacon parameters, baked campaign/victim parameters indicating per-victim sideloading via Windows installer, VirusTotal pivot on C2 domains → Win32 droppers (7zS.sfx.exe), unused permissions available to future payloads. Source: case:Web-Injects/PPRR-17378/analysis/report.md
- 4e3750268018d2c0: Cleafy's WalletLink analysis; malicious Chrome extension with ATS for European banking fraud, 14 banks in Italy/Germany, force-install via policy abuse, native messaging for OS command execution, persistent WebSocket C2, MV3 evasion (chrome.alarms + debugger + WebSocket), JSON-based interpreter bypassing remote-code ban, six inject families (silent ATS, receipt suppression, live overlays), two infection chains (phishing .pfd.js, ClickFix). Source: https://www.cleafy.com/cleafy-labs/walletlink-a-malicious-browser-extension-adapted-for-fraud-operations
- 41eb25e47ad8ca42: Malwarebytes WalletLink coverage; banking fraud extension that swaps transfer details during confirmation, distributed via phishing (.pfd.js) and ClickFix, Chrome policy abuse, 'Cloud' + random naming, native messaging, 14 banks targeted, receipt download blocking, phone number replacement. Source: https://www.malwarebytes.com/blog/threat-intel/2026/12/malicious-chrome-extension-secretly-redirects-your-bank-transfer-to-attackers
- 51e0cf36d7ce30fc: The Hacker News WalletLink coverage; MitB extension hijacks banking sessions to swap payment recipients, 14 banks Italy/Germany, force-install via Windows malware abusing policy, bank-specific modules rewrite confirmation screens, MFA bypass via overlays/live takeover, Italian invoice phishing with script-as-PDF. Source: https://thehackernews.com/2026/12/hackers-use-malicious-chrome-extension.html