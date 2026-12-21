---
agent: threat
version: 7
updated: '2026-12-15'
last_confirmed: '2026-12-15'
sources: 4
claims: 33
single_source_claims: 19
uncited_claims: 12
confidence: medium
from_proposal: 20261206-083624.json
---

# Web-app RCE leading to a Linux shell dropper, Go RAT and PHP webshell, with a DNS beacon confirming success

## When it applies
- Mass exploitation of e-commerce or PHP platforms (e.g. Magento/Adobe Commerce StyleSmuggler) where the injected PHP pulls a shell script with curl piped to bash.
- Matters for card-skimming and store-compromise investigations, because the RAT or webshell gives persistent access to checkout servers.
- **Any Linux web-server compromise where you need to sweep for persistence and privilege escalation after initial RCE (PHP shells, Python startup hooks, capability abuse).** [692dcf944154340f, f9ef1f0f04ecc4d7, 7242f5d03cec6a05]

## Triage signals
- PHP code in query strings sent to payment-callback endpoints. For StyleSmuggler, stage 1 hits `/paypal/transparent/response/`, then stage 2 is a `/graphql` styles request that loads a poisoned report file under `var/report/`. [0ee60e952db42aee]
- A PHP fallback chain (shell_exec → system → exec → passthru) with errors suppressed and output buffered. [0ee60e952db42aee]
- Web-server processes (php-fpm/apache/nginx) spawning sh/bash/curl/wget. [0ee60e952db42aee]
- Processes masquerading as kworker, fc-cache or chronyd from unusual paths. UDP/123 traffic shaped like NTP from web servers to non-NTP hosts. [0ee60e952db42aee]
- **PHP shells appearing on several servers within about 15 minutes of the first command (13 minutes across three servers in a Microsoft ISP case). This suggests pre-mapped topology or automated spread.** [692dcf944154340f]

## Investigation path
1. **Cluster exploit requests by source IP and payload similarity.** Count how often each delivery URL appears across variants (here one URL appeared 96× across 12 variants). Stable delivery infrastructure means automated mass exploitation. [0ee60e952db42aee]
2. **Analyse the dropper.** Look for logic that searches for writable+executable directories ($HOME, /tmp, /var/tmp, /dev/shm) and download fallbacks (curl/wget/python2/python3), then setsid/nohup. Comments in the operator's native language are a clue but not proof. [0ee60e952db42aee]
3. **Analyse the RAT.** chi_down is a stripped, obfuscated Go binary with shell, host info, SOCKS5 and encrypted channels. Collect its launch flags and how it persists (cron/systemd). [0ee60e952db42aee]
4. **Decode the DNS success beacon.** The victim hostname plus hex is embedded as a label under a dynamic-DNS zone. Logs from the authoritative zone, or passive DNS on it, list compromised hosts without any endpoint access. [0ee60e952db42aee]
5. **Look for the webshell.** Search for PHP file managers in publicly reachable media directories. zer4.php uses AES-256-CBC with a hardcoded key shared across samples, which clusters them, and falls back to PHP FFI libc calls. [0ee60e952db42aee]
6. **Sweep sibling servers and the data layer.** Check every server reachable from the first one for new PHP files. Pull database query logs for customer or subscriber tables read by web service accounts within minutes of the first PHP write. [692dcf944154340f]
7. **Sweep Python startup hooks (T1546.018).** Look for `.pth` files created or modified in `/usr/{local/,}lib/python*/{dist,site}-packages/`, `/home/*/.local/lib/python*/site-packages/` and `/opt/*/lib/python*/site-packages/`. Lines in a .pth file run at every interpreter start, so read the file contents directly. Check the creating process and its parent: pip, poetry, uv, dnf or pacman under a user shell is normal; a web server or cron is not. [f9ef1f0f04ecc4d7]
8. **Check capability-based privilege escalation.** Run `getcap -r / 2>/dev/null`. Any interpreter (python, perl, ruby) with `cap_setuid+ep` gives root through setuid(0). Also flag cap_dac_override and cap_sys_admin on user-writable binaries. [7242f5d03cec6a05]
9. **Pivot on infrastructure** (certificates, JARM/JA4, hosting) to connect C2 domains labelled as "related". The vendor post shows no such evidence. [0ee60e952db42aee]

## Detection ideas
- WAF/log rule: payment-callback endpoints with PHP function names or base64/eval in the query string; `/graphql` requests that reference report files.
- EDR: web-server parent → shell/curl child; egress from web servers to dynamic-DNS domains.
- DNS: labels containing a hostname plus a hex blob under dynamic-DNS zones.
- File hunts: executable dropper/RAT names in temp/shm directories; new PHP files in `pub/media/`.
- **PHP file written to a web-accessible directory, then requested over external HTTP within 15 minutes, repeated across hosts.** [692dcf944154340f]
- **Elastic "Python Path File (pth) Creation" EQL rule:**
  - Fires on .pth creation in the paths above.
  - Excludes package managers and agents: dnf/dnf5, pacman, podman, dockerd (including nix/snap paths), crio, kaniko, restic, SolarWinds, Splunk, Tanium.
  - Treats distutils-precedence.pth and _virtualenv.pth as benign only when written by platform-python, cp or uv.
  - Ships at low severity (risk 21), running every 5 minutes with a 9-minute lookback.
  - Add `modification` events to catch tampering with legitimate .pth files.
  [f9ef1f0f04ecc4d7]
- **getcap enumeration followed by execution of a capability-flagged binary in a non-standard directory, or setuid(0) calls from interpreters.** [7242f5d03cec6a05]

## Pitfalls
- The dropper had 0% detection on VirusTotal, so file reputation will not catch it; use process-tree and egress telemetry. [0ee60e952db42aee]
- Patching does not remove persistence. Hunt webshells, rotate Magento keys and credentials, and check cron, systemd, **.pth hooks and file capabilities**. [0ee60e952db42aee, f9ef1f0f04ecc4d7, 7242f5d03cec6a05]
- .pth persistence runs on every Python start. Isolate the host before running Python-based triage tools on it. [f9ef1f0f04ecc4d7]
- The "Chinese-speaking" attribution rests only on comments and naming (moderate confidence); no group is named. [0ee60e952db42aee]

## Sources
- 0ee60e952db42aee-threat: https://www.imperva.com/blog/stylesmuggler-exploitation-deploys-psk-agent-rat-against-magento-stores/
- 692dcf944154340f-threat: https://www.bleepingcomputer.com/news/security/ai-pentest-tool-used-to-breach-isps-linux-servers-steal-customer-data/
- f9ef1f0f04ecc4d7-threat: https://www.elastic.co/guide/en/security/8.19/python-path-file-pth-creation.html
- 7242f5d03cec6a05-threat: https://infosecwriteups.com/tryhackme-kiba-from-a-forgotten-dashboard-to-root-97014bcb7802?source=rss----7b722bfd1b8d---4
