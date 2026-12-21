---
agent: browser
version: 1
updated: '2026-12-15'
last_confirmed: '2026-12-15'
sources: 2
claims: 27
single_source_claims: 24
uncited_claims: 0
confidence: medium
from_proposal: 20261206-035452.json
---

# Probing and fingerprinting web-inject / MitB C2 admin panels

> First-hand analyst playbook (my-case). Weight these steps above third-party posts. This is how to go from a single anomaly domain in telemetry to victim counts, mule accounts, panel framework, and sibling campaigns.

## When this applies
- Telemetry (Trusteer/Kaspersky OpenSearch, proxy logs) surfaces an anomaly domain inside a banking session and you suspect a web-inject / Man-in-the-Browser extension is the vector. [32f729b5350b785a-browser]
- You have an extension ID or an inject fingerprint and a C2 endpoint and want to characterise the panel, enumerate victims/mules, and pivot to siblings. [b82725a7afc7ea02-browser]

## Triage signals
- Anomaly domain appears in telemetry field `data.dry_insights.domains_anomaly.payload` and the C2 URL recurs inside `performance[]` timing arrays (appeared twice per event here). [32f729b5350b785a-browser]
- A `js.crx###`-style fingerprint (e.g. js.crx133) in telemetry `data[].key` on a bank origin = a Chrome extension is the injection vector; the crx# does NOT directly give the extension ID. [32f729b5350b785a-browser]
- Per-event artefacts: 4 injected `<script>` elements with random 6-7 char lowercase IDs (change per session) + 1 hidden `about:blank` iframe; ~10 hooked native functions (XMLHttpRequest.open, Array.push, performance.getEntriesByType, canvas getContext, attachShadow, XMLSerializer, unescape, etc.). [32f729b5350b785a-browser]
- Cloudflare + Let's Encrypt + parameterized SQL + non-dictionary admin password = [redacted: credential-like value, kept in the IOC store] operator; assume anti-analysis and raise priority. [32f729b5350b785a-browser]

## Investigation path (ordered)
1. **Scope in telemetry first.** Query the events index for the anomaly domain over a 30-day window; record region, target app/pages, event count per victim IP, OS/browser. Page diversity (e.g. /business/, /smallbusiness/, /auth/signon/) tells you the actor is after both retail and business accounts. [32f729b5350b785a-browser]
2. **Passive recon = threat-currency, not a dead end.** WHOIS/RDAP registration + expiry gives the operational window (a 1-year NameCheap reg = disposable purpose-built C2); crt.sh for cert issuance/expiry; wafw00f + DNS for fronting; check CF PoP and `cf-cache-status: DYNAMIC` (all payloads hit origin). No MX/subdomain history = single-purpose C2. [b82725a7afc7ea02-browser, 32f729b5350b785a-browser]
3. **Enumerate endpoints from a non-datacenter egress.** Direct datacenter IPs get CF 403/1020 blocks; a residential/regional VPN (Amsterdam, or in-region Mexico City) bypasses them. gobuster/ffuf to find /index.php (panel), exfil receiver (/report.php), authenticated API (/action.php), flat-file lures (/text.txt). A directory that 403s on listing but 404s on files = files ARE reachable if you know the name; pivot names from telemetry, not from the random DOM script IDs (those are element IDs, not filenames). [32f729b5350b785a-browser]
4. **Flag response-size anomalies.** A non-standard 403 size on a common filename (e.g. 4555-byte vs 284-byte wp-config.php) = possible backup/config leak or operator mistake; inspect body and headers. [32f729b5350b785a-browser]
5. **Get the real crypto/protocol from the deobfuscated extension source, not the protocol doc.** Protocol docs often contain truncated/placeholder public keys; extract the actual RSA/NaCl SPKI from content.js to speak to the C2. [b82725a7afc7ea02-browser]
6. **Fingerprint the backend via forced errors.** Probe unauth GET and malformed POST first to see error handling before burning valid keys (a 401 'Decryption failed' before business logic confirms the backend validates the encryption envelope first). Then schema-fuzz with wrong field names/types to trigger HTTP 500 — PHP panels in debug mode leak full stack traces revealing framework (here 'Medusa' by 'Timored', Symfony/Doctrine, /var/www/app/, brand-specific ApiRestPlugin). [b82725a7afc7ea02-browser]
7. **Drive the drop/mule logic to extract actionable intel.** Send an 'accounts'/balance action with an artificially high balance to trigger drop-account assignment; mule CLABE/IBAN numbers are the highest-priority LE output. Mexican CLABE = 18 digits, first 3 = bank code (0021 Citibanamex, 0720 Banorte). The drop 'mark'/banco field identifies target banks and the drop ID hints at pool size. [b82725a7afc7ea02-browser]
8. **Test for IDOR.** Sequential integer UIDs + no secondary auth = enumerate victim count and credentials across arbitrary UIDs. Prefer a read-only 'direct' action for bulk enumeration (returns username + full name) over 'accounts' which mutates victim state and leaves forensic traces. The max UID observed ≈ total victim records. [b82725a7afc7ea02-browser]
9. **Pivot to siblings via shared markers.** Brand-specific plugin directories in stack traces (ApiRestPlugin/Actions/<BRAND>/) imply multi-campaign infra; a CORS wildcard on the exfil endpoint lets the inject POST from any origin and is a hunt signature across bank targets; reuse of panel HTML SHA256, TLS cert pattern, or Cyrillic panel strings links deployments. [b82725a7afc7ea02-browser, 32f729b5350b785a-browser]
10. **Handle out-of-band lures.** A flat file (text.txt) with per-victim Session UUID/HostAccessToken and 0 telemetry hits = delivered by SMS/email; hunt the delivery channel separately (email templates, SMS gateway, compromised accounts). A second-stage domain that is not CF-fronted and returns empty/blocked responses is likely geo- or IP-allowlisted to victim regions — retry from in-region residential IPs. [32f729b5350b785a-browser]

## Detection ideas
- Telemetry: anomaly domain on a bank origin (`domains_anomaly.payload`), and the crx# extension fingerprint in `data[].key` scoped to the bank app. [32f729b5350b785a-browser]
- DOM/behavioural: 4+ injected scripts with random 6-7 char lowercase IDs + a hidden zero-size `about:blank` iframe on banking pages; or runtime hooking of the ~10 native functions listed above. [32f729b5350b785a-browser]
- Network: POST to the exfil path with JSON `{url, creds}`; TLS SNI / HTTP Host to the C2; CORS wildcard on exfil endpoints as a hunt pivot. [32f729b5350b785a-browser]
- Host: extension-ID folder present under Chrome/Edge Extensions; C2 domain in DeviceNetworkEvents joined to the extension folder. [b82725a7afc7ea02-browser]
- Panel fingerprints: Cyrillic login/error strings ('Вход в панель', 'Неверный') survive obfuscation and are rare in legit apps; panel HTML SHA256; stable API response envelopes ({status:pending}, {ok:false,error:Forbidden}). [32f729b5350b785a-browser]

## Pitfalls
- News/index posts rarely carry the usable crypto; always pull the public key and protocol from the extension source. [b82725a7afc7ea02-browser]
- Random script-element IDs in telemetry are DOM IDs, not server filenames — don't waste probes on them. [32f729b5350b785a-browser]
- Mutating actions (balance overwrite, 'accounts') corrupt victim records and tip off operators; prefer read-only enumeration. [b82725a7afc7ea02-browser, 32f729b5350b785a-browser]
- A crx# fingerprint is a lead, not the extension ID; you still have to recover the CWS ID / distribution mechanism. [32f729b5350b785a-browser]

## Open questions carried forward
- Distribution/sideloading mechanism and actual CWS extension ID behind crx fingerprints. [32f729b5350b785a-browser]
- How many other brands/C2 domains share the Medusa framework; who 'Timored' is. [b82725a7afc7ea02-browser]

## Sources
- 32f729b5350b785a-browser: case:Web-Injects/citinuohvamchin_investigation_report.md (my-case)
- b82725a7afc7ea02-browser: case:Web-Injects/blackstink/MalExtJuly26/.../C2_PROBE_REPORT.md (my-case)
