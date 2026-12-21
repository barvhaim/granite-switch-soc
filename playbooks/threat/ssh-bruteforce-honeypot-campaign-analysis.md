---
agent: threat
version: 1
updated: '2026-12-15'
last_confirmed: '2026-12-15'
sources: 2
claims: 28
single_source_claims: 24
uncited_claims: 3
confidence: medium
from_proposal: 20261206-083130.json
---

# SSH brute-force campaigns: honeypot session analysis, username-list clustering and honeypot-fingerprint probes

## When it applies
- New usernames appear in SSH brute-force rankings (e.g. AI-agent account names such as `claude` and `openclaw`). [27076f3a4b4bf084]
- Your honeypot (Cowrie) records sessions that probe shell behaviour before dropping a payload, often an XMRig miner uploaded over SFTP. [dd307607f7cac9c1]
- You need to cluster many source IPs into a few operators or toolkits. Monetisation is usually mining or proxy resale, and sometimes a pivot into corporate networks. [27076f3a4b4bf084, dd307607f7cac9c1]

## Triage signals
- **A username jumping in DShield's top-100 with almost no history.** `claude` reached rank 20 (1.4M attempts) and `openclaw` rank 84 (445K), both near zero before 2026. [27076f3a4b4bf084]
- **Many IPs sharing the exact same username/password list.** 44+ IPs used one list of 421 usernames, with 11 passwords for `claude` and 6 for `openclaw`. [27076f3a4b4bf084]
- **Sudo attempts straight after a successful honeypot login.** [27076f3a4b4bf084]
- **Shell-feature probes before any payload:** arithmetic expansion, `$$`, positional arguments after `set --`, function definitions, each wrapped in unique markers and repeated over several rounds. This is honeypot detection, not generic recon. [dd307607f7cac9c1]
- **SFTP upload with no wget/curl in the terminal log, then chmod +x with several fallbacks (including sudo with an echoed password).** [dd307607f7cac9c1]
- **SSH-2.0-Go client banner on many sessions.** It is common, so use it only alongside other signals. [dd307607f7cac9c1]

## Investigation path
1. **Ranking and time series first (cheapest).** Pull the DShield top-100 and the history for the username. Find the spike date (`claude`: ~100 attempts on 2 Jan 2026, then ~32k from 2,000+ IPs on 3 Jan) and the sustained level afterwards (70-120K/month). [27076f3a4b4bf084]
2. **Line the first appearance up against project events.** `openclaw` first appeared on 21 Feb 2026, 23 days after the project was renamed. That suggests bot operators watch GitHub and docs. Use the lag to predict when new names will be added. [27076f3a4b4bf084]
3. **Rebuild honeypot sessions and extract the full credential lists.** Cluster source IPs by exact list match; this is a better operator signal than IP reputation. Group usernames by theme (AI tools: clawdbot, cursor, codex, hermes, aiuser, agent, nvidia; databases; IoT) to predict the next wave. [27076f3a4b4bf084]
4. **Read the public setup guides as the attacker would.** All 5 reviewed AI-agent guides create a named account and add it to sudo; only 2 of 5 turn off SSH password auth. Predictable name + password auth + sudo is the target profile. [27076f3a4b4bf084]
5. **When probes appear, test the honeypot-detection idea yourself.** Replay the probe sequence against real shells (Bash, Dash, BusyBox ash in both batch and interactive modes) and against your Cowrie version. Use 3+ trials with different markers and operands. In the ISC test the pattern (control works, `$$` comes back literally, wrong arithmetic, wrong positional args) matched 12/12 Cowrie rounds and 0/48 real-shell rounds. [dd307607f7cac9c1]
6. **Pivot from SFTP file_upload events in the structured logs (not the terminal transcript).** Take the payload hash and search all sessions for it. Six sessions from five IPs uploaded the same hash with the same probe structure, the same Go banner and the same chmod pattern, which points to a shared deployment tool. Cluster on probe structure, not marker strings. [dd307607f7cac9c1]
7. **Triage the payload statically before detonating it.** Look for stratum+tcp/ssl strings, cron @reboot entries, a systemd service and timer, an ld.so.preload reference, and a `crontab` shell function that hides entries. Then check MalwareBazaar and Joe Sandbox. [dd307607f7cac9c1]
8. **Profile source infrastructure as a layer, not as the actor.** Check RIPE ASN (hosting providers), Shodan services and scanner tags. To tell a compromised server from a rented VPS, look for reuse patterns, shared certificates and panels; poor reputation alone does not decide it. [dd307607f7cac9c1]

## Detection ideas
- **Sigma/KQL on sshd auth for AI-agent usernames, aggregated by source IP over a time window (e.g. >5 attempts in 10 minutes).** Rank sources by the number of distinct usernames tried (horizontal spread) above raw count. Parse unstructured syslog with regex for source IP and user first. [27076f3a4b4bf084]
- **Proactive sweep: list local accounts across the fleet that match AI-tool names, and check whether they have sudo and password auth.** [27076f3a4b4bf084]
- **Session heuristic: 4+ shell-feature tests with unique markers, then SFTP upload and multi-fallback chmod within 60 seconds.** [dd307607f7cac9c1]
- **Static-string rule for the miner (stratum strings + /var/tmp/snap-style cron paths + systemd helper unit + crontab-hiding function or ld.so.preload).** [dd307607f7cac9c1]

## Pitfalls
- **This fingerprint needs logs of what the shell returned (terminal responses), not just execve audit logs.** [dd307607f7cac9c1]
- **If actors can detect your honeypot, your payload collection is biased. A session that probes and then leaves is not benign; you may simply have been recognised.** Rotate or harden the emulation and compare against high-interaction sensors. [dd307607f7cac9c1]
- **Words like `ai`, `agent` and `bot` in the username list will match legitimate logins; tune them per environment.** [27076f3a4b4bf084]
- **The setup-guide survey covers only 5 guides (one source); treat the percentages as indicative.** [27076f3a4b4bf084]

## Open questions
- What triggered the 3 Jan 2026 `claude` spike (a guide, a botnet update, a forum post)?
- Do the 44+ IPs sharing one credential list fall into a few ASN or botnet clusters?
- Does the miner ELF contain the probe logic and any SSH propagation code, and does a failed probe change which payload is sent?

## Sources
- 27076f3a4b4bf084-threat: https://isc.sans.edu/diary/rss/33570
- dd307607f7cac9c1-threat: https://isc.sans.edu/diary/rss/33546
