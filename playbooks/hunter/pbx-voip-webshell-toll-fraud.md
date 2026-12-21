---
agent: hunter
version: 2
updated: '2026-12-15'
last_confirmed: '2026-12-15'
sources: 1
claims: 30
single_source_claims: 30
uncited_claims: 0
confidence: low
from_proposal: 20261129-125421.json
---

# PBX/VoIP compromise for toll fraud and SIP-trunk credential theft (FreePBX / Issabel / Elastix / Asterisk)

## When it applies
- Internet-exposed Asterisk-based PBXs (FreePBX, Issabel, Elastix) compromised via a web CVE or brute force, then webshelled for toll fraud. Example: INJ3CTOR3 with the JOMANGY/ZenharR webshells and EncystPHP. The post names CVE-2019-19006 and CVE-2025-57819 but does not say which one caused the current infections [7af69cf4aa56d0e6].
- Fraud no longer has to run through the victim's PBX: the September 2026 build exfiltrates SIP trunk, AMI, database and mail-relay credentials every minute. With those, the operator can register the trunk from anywhere [7af69cf4aa56d0e6].

## Triage signals
- Premium-rate or international calls outside the baseline, calls during off-hours, or call concurrency spikes in the CDRs [7af69cf4aa56d0e6].
- Many cron entries running every 1–3 minutes in root's crontab that wget/curl a script and pipe it to bash. Hidden crontab backups in dot-paths. A watchdog line that re-runs a cached copy [7af69cf4aa56d0e6].
- Base64 stagers in /root/.bash_profile, /root/.bashrc and /etc/rc.local [7af69cf4aa56d0e6].
- Roughly 12 PHP webshell copies under /var/www/html, locked with `chattr +i/+a` and timestomped from a legitimate file (touch -r) [7af69cf4aa56d0e6].
- An .htaccess file under /admin/views/ that no package owns. Unexpected UID-0 accounts or a shared MD5-crypt hash set across accounts. An unknown admin row in the FreePBX ampusers table [7af69cf4aa56d0e6].
- Truncated or deleted web, Asterisk, cron, secure and audit logs. iptables drop rules aimed at rival actors [7af69cf4aa56d0e6].

## Investigation path
1. **If operator staging servers or open directories are reachable, collect every build** (takeover script, installer, callback script, webshells) [7af69cf4aa56d0e6].
2. **Compare the new build side by side with earlier published builds** (here April vs September 2026). The comparison exposed the new capability: 17 curl POSTs uploading config files each minute. It also showed the staging hosts splitting into plain-text and base64 variants. Comparing builds tells you what changed, which is what your detections need to cover [7af69cf4aa56d0e6].
3. **Peel off the obfuscation layer by layer** (base64 → base64 → ROT13 here) until the hardcoded commands are plain text. Then list exactly which files are read. For this actor that is sip*.conf, pjsip*.conf, manager.conf, amportal.conf and postfix sasl_passwd, covering FreePBX, Issabel and Elastix layouts [7af69cf4aa56d0e6].
4. **Pull out the webshell gate hash and watermark from each build and compare them.** The gate hash rotated between builds, and the watermarks went from campaign-wide to per-build. This tells you atomic IOC rules will expire every build, so lean on behaviour [7af69cf4aa56d0e6].
5. **Test suspicious rewrite rules in a lab.** A request to `/dir/%20zzz` (encoded space) returned 200 and served the config.php webshell, but the access log only shows the requested path. To see what really answered, replay the requests in a lab rather than trusting the logs [7af69cf4aa56d0e6].
6. **Diff Asterisk config files against the GUI.** A trunk written straight into `pjsip_custom.conf` carried calls while the FreePBX Trunks page showed nothing. Run `asterisk -rx` / `pjsip show endpoints` and compare with the GUI [7af69cf4aa56d0e6].
7. **Check whether cleanup actually worked** using external scan data (Shadowserver). More than 700 of 900 instances compromised in February were still compromised in May, because the persistence repairs itself [7af69cf4aa56d0e6].
8. Carrier side: check trunk registrations from outside your IP ranges, and set spend caps and destination blocks [7af69cf4aa56d0e6].

## Detection ideas (all reconstructed from prose)
- crond → sh → wget/curl → bash. Catches the first run before persistence is in place. Needs process telemetry, which PBX appliances rarely have [7af69cf4aa56d0e6].
- Web server (httpd/apache/nginx) spawning bash/sh. High fidelity on a PBX [7af69cf4aa56d0e6].
- A process reads 5 or more files under /etc/asterisk or /etc/amportal.conf, then makes an outbound HTTP POST within 60 s. Also: any outbound POST from the PBX to a non-vendor host [7af69cf4aa56d0e6].
- `chattr +i|+a` on /var/www or on a dot-directory path. FP: rare. Baseline package postinstall scripts first [7af69cf4aa56d0e6].
```kql
DeviceProcessEvents
| where ProcessCommandLine contains "chattr" and (ProcessCommandLine contains "+i" or ProcessCommandLine contains "+a")
| where ProcessCommandLine contains "/var/www" or ProcessCommandLine matches regex @"\/\.[^\/]+\/"
```
- 12 or more .php files created in /var/www/html within one second (webshell fan-out) [7af69cf4aa56d0e6].
- Access log: a request with %20/%09/%0A right after a slash that returns 200 [7af69cf4aa56d0e6].
- A file created in /etc/asterisk by anything other than rpm/dpkg/yum/apt, asterisk or fwconsole [7af69cf4aa56d0e6].
- Decoy SIP/AMI credential files in non-standard paths. Any read of them is malicious by design (zero FP) [7af69cf4aa56d0e6].
- Carrier/CDR: trunk registration from an unknown IP; concurrency above the historical 95th percentile; calls originated via AMI/CLI with no matching dialplan context [7af69cf4aa56d0e6].
- What breaks these: hashes, watermarks, gate values and staging hosts rotate every build. The process tree and minute-level timing have stayed the same [7af69cf4aa56d0e6].

## Pitfalls
- Cleaning the host without rotating credentials leaves you exposed. Stolen trunk secrets allow off-host fraud that never shows in your CDRs. Rotate all 17 config-file secrets, but only after the host is verified clean, otherwise they are uploaded again within a minute [7af69cf4aa56d0e6].
- Removing one artifact at a time fails because the watchdog rebuilds everything within minutes. Order: cut the network, clear all cron in one atomic step, kill processes, then unlock (chattr -i) and delete files in dependency order [7af69cf4aa56d0e6].
- Don't trust web logs when rewrite rules are present [7af69cf4aa56d0e6].
- One source only for all of the above (Cyble). Treat the specific file counts and timings as leads [7af69cf4aa56d0e6].

## Sources
- 7af69cf4aa56d0e6-hunter: https://cyble.com/blog/hijacked-pbx-to-stolen-trunk-inj3ctor3s-campaign/
