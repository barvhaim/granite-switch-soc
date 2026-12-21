---
agent: hunter
version: 1
updated: '2026-12-15'
last_confirmed: '2026-12-15'
sources: 1
claims: 24
single_source_claims: 24
uncited_claims: 0
confidence: low
from_proposal: 20261205-164427.json
---

# Mobile watering holes via injected JavaScript and compromised third-party analytics scripts

## When it applies
- Legitimate sites (or a third-party script they all load) serve injected JS that profiles visitors and delivers mobile exploit chains. APT29, Oct 2026: compromised sites, fake look-alike domains, and a compromised Ukrainian analytics tracker (Plerdy) serving the profiler to thousands of sites from 27 Aug to 3 Sep 2026 [2913263c4b24cb80].
- Payloads are n-day iOS/Android chains (iOS 16.7, iOS 18.5, Chrome 139–145) dropping DarkSword (iOS) or AndroSnitch (Android) to steal cookies, credentials, messages and Wi-Fi keys [2913263c4b24cb80].

## Triage signals
- Site JS that does not match the site's legitimate code, often a very large (~2.3 MB) file that is 98% minified AngularJS with profiling code hidden inside [2913263c4b24cb80].
- Profiler collects hundreds of fields (394 from 61 collectors) but gates delivery on only a few (implausible screen size, zero touch points) [2913263c4b24cb80].
- POSTs of large fingerprint blobs to telemetry-looking endpoints on non-vendor domains; exfil to a `/telemetry/vNN` path on a non-standard port [2913263c4b24cb80].
- Repeated exploit attempts from one visitor because of a buggy reinfection cookie (1 min instead of 24 h) [2913263c4b24cb80].
- Look-alike domains (here a London hotel) activated around diplomatic events [2913263c4b24cb80].

## Investigation path
1. Inspect page source and every loaded script on the suspected site; diff against a known-good copy or archive snapshot [2913263c4b24cb80].
2. Statically analyse the injected script: strip the bundled library, read the collectors, find the fingerprint endpoint and the gating logic [2913263c4b24cb80].
3. Actively probe the fingerprint endpoint with different browser/device profiles (iOS versions, Android Chrome versions) from a sandbox to retrieve each exploit chain [2913263c4b24cb80].
4. Correlate retrieved payloads with VirusTotal and vendor reports (DarkSword on VT; AndroSnitch resembles Google TAG's 2024 AndroSnatch) [2913263c4b24cb80].
5. For third-party scripts, build a timeline of the script's content from archives/telemetry to get the compromise window [2913263c4b24cb80].
6. Work with the CERT/site owner for backend forensics; backend traces linked this to earlier APT29 campaigns (2025 private, 2024 Mongolia) [2913263c4b24cb80].
7. In your fleet: find unpatched iOS (<18.6) and Android Chrome 139–145 devices, then check their proxy/DNS logs for the campaign infrastructure during the window [2913263c4b24cb80].

## Detection ideas (reconstructed)
- **Third-party script integrity**: for high-value sites you own, baseline hashes and sizes of third-party scripts; alert on size jumps >500 KB or new serving subdomains; enforce SRI/CSP. The Plerdy change would have tripped both [2913263c4b24cb80].
- **Fingerprint-POST hunt (SPL)**: large POST bodies from mobile browsers to non-baseline analytics domains. FP: legitimate fingerprinting/anti-fraud vendors - baseline known vendors [2913263c4b24cb80].
```spl
index=proxy method=POST bytes_out>10000 (uri_path="*/telemetry/v*" OR uri_query="*fingerprint*")
| search NOT dest_domain IN (known_analytics_vendors)
| stats count min(_time) as first max(_time) as last by src_ip, dest_domain, uri_path
| where count > 2
```
- **Reinfection loop**: same source POSTing to the same telemetry endpoint repeatedly within 5 min [2913263c4b24cb80].
- **Mobile exposure**: MDM query for OS/browser versions in the exploited ranges; patching removes the risk because no zero-days were used [2913263c4b24cb80].
- What breaks it: actors switch analytics provider or keep payloads small; keep the integrity baseline generic, not provider-specific [2913263c4b24cb80].

## Pitfalls
- Large benign-library padding may be meant to defeat LLM or automated script review; extract non-library code before analysis [2913263c4b24cb80].
- Victim sites look unrelated (chemical association, far-right party, gas company); targeting is per visitor, so hunt visitor IPs/VIPs, not sectors [2913263c4b24cb80].
- Supply-chain windows are short (~7 days); historical script hashes are needed to scope [2913263c4b24cb80].
- Device exclusions (AndroSnitch skips Galaxy S25 Ultra; Chrome 143 skipped) shape the exposed cohort [2913263c4b24cb80].
- Infrastructure names stay in the IOC store [2913263c4b24cb80].

## Sources
- 2913263c4b24cb80-hunter: https://securityaffairs.com/202473/apt/russian-apt29-targets-mobile-users-with-watering-hole-attacks.html
