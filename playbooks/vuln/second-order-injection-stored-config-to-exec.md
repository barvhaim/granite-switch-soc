---
agent: vuln
version: 1
updated: '2026-12-15'
last_confirmed: '2026-12-15'
sources: 2
claims: 19
single_source_claims: 13
uncited_claims: 0
confidence: medium
from_proposal: 20261205-220743.json
---

# Second-order injection: low-privilege stored settings → SQL → privileged command sink

## When it applies
- Web apps (especially network monitoring and automation tools) where guest, demo or low-privilege users can save preferences or settings that are later read back into SQL queries or into background jobs. [27f1645ed04a4e7e, 9064d3864e250d50]
- An advisory mentions "stored SQL injection" plus "poller", "scheduler", "cron" or "real-time" execution. [27f1645ed04a4e7e, 9064d3864e250d50]

## Root cause pattern
A setting documented as numeric is stored without type validation at write time. It is later concatenated into SQL (here a LIMIT clause) because it is treated as trusted stored data. Stacked statements let the injection rewrite a configuration table, and a privileged consumer passes that table's values to popen() without an allowlist. [27f1645ed04a4e7e]
Cacti 1.2.31 case: four HTTP requests take a guest session to RCE as the Cacti user. [27f1645ed04a4e7e, 9064d3864e250d50]

## Investigation path
1. **Scope exposure first.** Is the guest account enabled? Check the users table, then the user_settings rows for username='guest'. [9064d3864e250d50]
2. **Enumerate every write the guest role can make.** In Cacti the vulnerable write is `auth_profile.php?action=update_data`, which saves `preview_graphs_per_page`. Check numeric and boolean fields alike; the webapp view notes type validation failures across all typed fields. [27f1645ed04a4e7e]
3. **Test type confusion at write.** Submit a string where an integer is expected and confirm it is persisted unchanged. That is the storage vector. [27f1645ed04a4e7e]
4. **Find every read sink for each stored field.** In Cacti, `graph_view.php` with default filters reads the value into a LIMIT clause. Map every sink, not only the one in the published exploit. [27f1645ed04a4e7e]
5. **Check for stacked queries.** PHP PDO with emulated prepares accepted stacked statements through the LIMIT injection, turning a read-only spot into an UPDATE. One source, so verify it on your target. [27f1645ed04a4e7e]
6. **Find the database-to-exec flow.** Grep for popen/exec/system/proc_open/eval fed by DB columns. In Cacti, `graph_realtime.php` reads a poller table row into popen() without an allowlist. Configuration tables read by pollers are the prize. [27f1645ed04a4e7e, 9064d3864e250d50]
7. **Reproduce the full chain** on a lab instance (write, trigger SQLi, modify the poller, trigger the real-time poller) and capture command execution before calling it confirmed. [27f1645ed04a4e7e]

## Variant hypotheses
- Other numeric settings in Cacti, or in sibling monitoring tools (Zabbix, LibreNMS, Observium, Nagios web UIs), that the guest role can write and that reach SQL or exec sinks. [27f1645ed04a4e7e, 9064d3864e250d50]
- Any table that a background process reads and executes (pollers, data input methods, scheduled scripts). Once you have any SQLi that can write, enumerate those tables. [9064d3864e250d50]
- Grep for database writes from guest or unauthenticated contexts, then trace which privileged processes read the same tables. Compare validation on the write path with sanitisation on the read path. [9064d3864e250d50]

## Detection ideas
- Settings rows with non-numeric values for numeric names, e.g. `preview_graphs_per_page NOT REGEXP '^[0-9]+$'`. [27f1645ed04a4e7e]
- Poller commands containing shell metacharacters, or changed without an admin login. [27f1645ed04a4e7e, 9064d3864e250d50]
- Sequence: a guest hits auth_profile.php update_data, then graph_view.php, then graph_realtime.php within a short window. [27f1645ed04a4e7e]
- PHP or poller parents spawning sh/curl/wget/nc. Baseline legitimate poller commands first. [9064d3864e250d50]

## Pitfalls
- "Display preference" fields look harmless. Their impact comes from where they are read back, not where they are written. [9064d3864e250d50]
- Guest access is disabled by default, so exposure depends on configuration. Report it with that precondition. [27f1645ed04a4e7e]
- The exact payload and the range of affected versions were not published (open questions on both cards). [27f1645ed04a4e7e, 9064d3864e250d50]

## Sources
- 27f1645ed04a4e7e: https://thehackernews.com/2026/11/unpatched-cacti-zero-day-enables-rce-in.html
- 9064d3864e250d50: https://www.bleepingcomputer.com/news/security/unpatched-cacti-zero-day-with-public-poc-gives-remote-code-execution/
