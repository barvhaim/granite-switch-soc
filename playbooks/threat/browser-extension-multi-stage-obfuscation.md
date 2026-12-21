---
agent: threat
version: 1
updated: '2026-12-15'
last_confirmed: '2026-12-15'
sources: 1
claims: 73
single_source_claims: 36
uncited_claims: 37
confidence: low
from_proposal: 20261120-140935.json
---

# Browser extension malware with multi-stage obfuscation, blob injection, and native payload updates

## When it applies
- Browser extension samples with unusually large main.js files (>1MB) and heavy obfuscation.
- Cross-browser Manifest V2 extensions with dangerous permissions (webRequest blocking, cookies, downloads, management).
- Extension distribution via Win32 droppers placing XPI files in Firefox features directory.
- Adware/click-fraud campaigns with C2-delivered modules and native (DLL/EXE) update channels.
- Extensions injecting blob scripts at document_start into every HTTP frame.

## Triage signals
- Cross-browser MV2 extension with Firefox gecko ID and Chrome/Edge/Yandex branches in manifest. [41474933609436d9]
- Main.js file size >1MB with custom XOR decoder functions and dangerous permissions (webRequest blocking, cookies, downloads, management). [41474933609436d9]
- Blob-script injection via content_scripts at document_start on all HTTP top frames. [41474933609436d9]
- Extension installed via Win32 dropper into Firefox features directory (e.g., C:\Program Files\Mozilla Firefox\browser\features\{GUID}.xpi), bypassing user install prompts. [41474933609436d9]
- Obfuscated code with multi-layer cipher (custom base64-like + XOR with keys like 33200, 32755, 0x6EBC). [41474933609436d9]
- C2 domains with fresh registration (created within 3 months) and 0 or low VT detections. [41474933609436d9]
- Extension modules with names like fliquor, com.ab.advertising, com.core.upd2, YoutubeDownloader. [41474933609436d9]
- Native payloads (DLL/EXE) encoded as image files (e.g., upd2.jpg) with custom encoding (nibble-pair, XOR). [41474933609436d9]

## Investigation path
1. **When you encounter a large obfuscated main.js in a browser extension, identify the decoder function first.** Look for XOR loops, custom base64 alphabets, or character-substitution ciphers. Extract the decoder key(s) from the script. In the case analyzed, the key was 33200 for the first XOR layer. [41474933609436d9]

2. **Decode the main payload in stages.** Apply each cipher layer in sequence:
   - Custom base64-like cipher (look for character mapping tables)
   - XOR with primary key (e.g., 33200)
   - Additional XOR layers with secondary keys (e.g., 32755, 0x6EBC)
   Document each layer's output hash and size for future pivot points. [41474933609436d9]

3. **Extract module names and campaign identifiers from the decoded payload.** Look for module registration, campaign IDs (e.g., wrtzr_yt_a_1), and C2 domain lists protected by additional ciphers. Decode C2 URLs using any remaining cipher layers. [41474933609436d9]

4. **Query C2 domains for registration date and reputation.** Fresh domains (registered within 3 months) with 0 VT detections indicate new campaign infrastructure. Older domains with >10 detections are burned infrastructure being reused. Track both generations to map infrastructure migration patterns. [41474933609436d9]

5. **Fetch C2 configs from an isolated sandbox environment.** The extension may load nothing until C2 responds. Request each C2 endpoint documented in the decoded config:
   - Module delivery endpoints (e.g., /api/fetch, /get_stat_options, /get_update_options)
   - Task queue endpoints (e.g., /api/fyliks/, /api/fypf/)
   - Update channels for native payloads
   Document all delivered modules (JS, images, config files) with hashes. [41474933609436d9]

6. **Analyze delivered modules for capabilities.** Look for:
   - Ad/affiliate hijack modules with webRequest manipulation
   - Click-fraud bots with captcha-solving service integration (e.g., api.anti-captcha.com)
   - Installed-extension enumeration and exfiltration
   - Native payload downloaders (DLL/EXE update channels)
   [41474933609436d9]

7. **For native payload updates, decode the downloaded file.** Common encodings:
   - Nibble-pair encoding: each byte encoded as two ASCII chars via formula like (0x72 - byte)
   - XOR with static key
   - Base64 with custom alphabet
   Use file magic bytes after decoding to confirm PE32 DLL/EXE. [41474933609436d9]

8. **Analyze the native payload for next-stage capabilities.** Check:
   - Internal name, compile timestamp, PDB path
   - Imports (CreateNamedPipeA, IsDebuggerPresent, VirtualProtect suggest IPC, anti-debug, code injection)
   - Exports (high export count suggests plugin architecture)
   - Mixed-mode indicators (mscoree.dll imports suggest .NET interop)
   Submit hash to VT and check if previously seen. [41474933609436d9]

9. **Hunt for page-world detectable artifacts.** Blob-script injection leaves observable traces:
   - `<script src="blob:...">` tags injected at document_start (not removed)
   - `document.referrer` redefined as non-configurable own property
   - Window properties or event listeners with campaign-specific names (e.g., window.ytdl_core_sig, _246376009_myfrompagemessage)
   - Campaign identifiers in blob script body (e.g., C9423817_5DA7_494E_87E4_111F1B46A1FD)
   These artifacts enable passive detection even when the extension's background context is hidden. [41474933609436d9]

10. **Check customer telemetry for real-world deployment.** Query logs (OpenSearch, Splunk, etc.) for:
    - C2 domains
    - Campaign identifiers
    - Extension GUIDs
    - Page-world artifact strings
    Zero hits in production may indicate geographic targeting, demographic filtering, or pre-deployment testing phase. [41474933609436d9]

11. **Map infrastructure migration patterns.** Extract deprecated C2 domains from config migration logic. Older domains help build a timeline and may reveal previous campaigns, targeting, or actor tradecraft evolution. [41474933609436d9]

## Detection ideas
- Browser extension with main.js >1MB and XOR decoder functions combined with dangerous permissions (webRequest blocking, cookies, downloads). [41474933609436d9]
- Blob-script injection at document_start on all HTTP frames with campaign identifiers (e.g., C9423817_5DA7_494E_87E4_111F1B46A1FD) in script body. [41474933609436d9]
- `document.referrer` redefined as non-configurable own property (Object.defineProperty with configurable: false). [41474933609436d9]
- Firefox extensions installed via features directory (C:\Program Files\Mozilla Firefox\browser\features\*.xpi) rather than user profile. [41474933609436d9]
- Extension processes making requests to captcha-solving services (api.anti-captcha.com) for ImageToTextTask. [41474933609436d9]
- Installed-extension enumeration POSTed to external endpoints (e.g., /scripts/exu/upl.php) with JSON payload containing extension names and IDs. [41474933609436d9]
- Extension downloading image files (e.g., upd2.jpg) that decode to PE32 DLL/EXE using nibble-pair or XOR encoding. [41474933609436d9]
- Connections to fresh C2 domains (registered <3 months, 0 VT detections) from browser extension processes. [41474933609436d9]

## Response checks
- When multi-stage obfuscation is confirmed, always fetch C2 configs from isolated sandbox before relying on static analysis alone. The case delivered 6 live modules (131KB ad engine, 172KB click-fraud bot, DLL updater) that static analysis missed. [41474933609436d9]
- For cross-browser extensions, check all platform-specific branches (Firefox gecko ID, Chrome/Edge/Yandex user-agent checks) to understand full distribution scope. [41474933609436d9]
- Hunt for Win32 droppers associated with extension deployment. Extensions not on official stores require alternative distribution; droppers placing XPI in Firefox features/ bypass user prompts. [41474933609436d9]
- When native payload update channels are identified, isolate and analyze the DLL/EXE separately. The update loop may close from C2 → browser → native payload → dropper refresh, enabling persistent reinfection. [41474933609436d9]
- Validate all page-world detection signatures in both background and content-script contexts before deploying passive detections. Some module names (e.g., window.fliquor) are background-only and will false-negative in page-world monitoring. [41474933609436d9]

## Pitfalls
- Module names like "fliquor" or "exchgId" visible in background context may NOT be exposed in page world. Always validate which artifacts are observable from page scripts versus extension background/content scripts. [41474933609436d9]
- Fresh C2 domains (0 VT detections) are not false positives; they indicate new campaign infrastructure before detection rules propagate. Use registration date + NS/registrar clustering to track infrastructure generations. [41474933609436d9]
- Blob-script injection context split: HTTP top frames get blob script in page world; child frames receive eval() code from background via chrome.runtime.sendMessage. Telemetry must cover both DOM artifacts (blob script) and extension messaging channels. [41474933609436d9]
- Native DLL payloads are stored by the extension but NOT executed by it; likely consumed by the Win32 dropper that installed the extension, closing the update loop. Correlate extension artifacts with dropper forensics. [41474933609436d9]
- Previous-generation C2 domains may be explicitly deprecated in code. Check for migration logic to map full infrastructure timeline and catch mid-migration samples. [41474933609436d9]
- Zero customer telemetry hits may reflect geographic/demographic targeting, not campaign inactivity. Validate coverage for regions and user populations matching attacker objectives. [41474933609436d9]

## Open questions
- How is the Win32 DLL consumed after the extension stores it? Likely by the original dropper/native component, but no loader analysis provided. [41474933609436d9]
- What is the distribution vector for the initial Win32 dropper? No delivery mechanism described; extension not on Chrome Web Store. [41474933609436d9]
- Why does the DLL have 56 exports and mixed-mode C++/CLI (mscoree.dll)? Suggests .NET interop or plugin architecture; not reverse-engineered. [41474933609436d9]
- What do older C2 domains (check-data.xyz, datasyncapi.com, rq-rp.com) reveal about previous campaign generations? Migration logic implies infrastructure rotation; historical pivots not traced. [41474933609436d9]
- Is the campaign active in regions not covered by telemetry? Zero customer hits may indicate geographic or demographic targeting gaps. [41474933609436d9]

## Sources
- 41474933609436d9-threat: (my-case) case:Web-Injects/PPRR-17402/REPORT.md
