---
agent: webapp
version: 1
updated: '2026-12-15'
last_confirmed: '2026-12-15'
sources: 1
claims: 44
single_source_claims: 24
uncited_claims: 20
confidence: low
from_proposal: 20261202-090744.json
---

# Second-Order SQL Injection via Stored Settings and Scheduler Tables

Second-order SQL injection occurs when user input is stored in a database field (settings, configuration, scheduler/poller tables) without proper validation, then later retrieved and used unsanitized in SQL queries or command execution contexts. This pattern is especially dangerous when guest or low-privilege accounts can write to settings that privileged features later read.

## When this applies

- Applications with user-configurable settings stored in database (display preferences, pagination limits, themes)
- Network monitoring and infrastructure management tools with polling/scheduling features
- Applications where guest or demo accounts can modify configuration values
- Features using database-stored values for command execution (pollers, schedulers, job queues)
- PHP applications using PDO with emulated prepared statements

## Triage signals

- Settings update endpoints accepting numeric or typed fields that allow arbitrary string values
- Configuration parameters named with display/preview/per-page/limit patterns
- Database tables storing commands, scripts, or executable paths (poller, scheduler, cron, jobs tables)
- PDO-based applications where LIMIT clauses or other numeric contexts use user-influenced input
- Guest account or low-privilege access to profile/settings update features
- Monitoring tools with realtime or polling endpoints accessible to guests

## Investigation path

1. **Identify writable settings accessible to low-privilege accounts** → Enumerate profile/settings update endpoints available to guest or basic user *(via auth_profile.php, /settings/update, configuration APIs)* → Test which fields accept input and whether type validation is enforced [27f1645ed04a4e7e-webapp]
2. **Test type validation on numeric fields** → Submit arbitrary string values to fields documented or expected to be integers *(via settings update form/API with preview_graphs_per_page='malicious' or limit='injection')* → If strings are accepted without rejection, field lacks server-side type enforcement [27f1645ed04a4e7e-webapp]
3. **Trace stored value usage** → Identify where the stored setting is read and used in application *(via code review or feature trigger)* → Common sinks: SQL LIMIT clauses, page rendering logic, display loops, command construction [27f1645ed04a4e7e-webapp]
4. **Craft SQL payload for second-order injection** → Create SQL payload targeting stacked statements through numeric context *(via graph_view.php page load or similar feature that reads the setting)* → PHP PDO with emulated prepared statements can accept multiple statements in LIMIT and other contexts [27f1645ed04a4e7e-webapp]
5. **Target scheduler/poller tables for command injection** → Craft UPDATE statement modifying poller, scheduler, or job queue table *(via SQL injection through stored setting)* → These tables often store command strings executed by background processes [27f1645ed04a4e7e-webapp]
6. **Analyze command execution flow** → Review how poller/scheduler records are processed *(via code review of poller execution, job processing)* → Check if commands from database are passed to exec(), system(), popen() without validation or allowlist [27f1645ed04a4e7e-webapp]
7. **Trigger command execution** → Invoke the feature that reads and executes modified scheduler/poller commands *(via graph_realtime.php, /poller/run, background job trigger)* → Realtime or manual poller invocations often accessible to guest accounts in monitoring tools [27f1645ed04a4e7e-webapp]
8. **Verify guest account permissions** → Confirm entire attack chain works from guest session *(via unauthenticated or guest-authenticated testing)* → Guest access to settings write + command trigger = highest severity [27f1645ed04a4e7e-webapp]

## Common vulnerable patterns

- **Numeric settings without type enforcement**: Fields documented as integers but stored without validation, enabling arbitrary string injection [27f1645ed04a4e7e-webapp]
- **PDO stacked statements**: PHP PDO emulated prepared statements accept multiple SQL statements through numeric contexts like LIMIT [27f1645ed04a4e7e-webapp]
- **Poller/scheduler tables without allowlist**: Command strings stored in database passed directly to exec/system/popen without validation [27f1645ed04a4e7e-webapp]
- **Guest write to privileged-read settings**: Low-privilege accounts can write values that privileged features later use unsafely [27f1645ed04a4e7e-webapp]

## Proof of impact

- **Second-order SQL execution**: Show SQL payload stored in setting field, then demonstrate SQL execution when privileged feature reads it [27f1645ed04a4e7e-webapp]
- **Command injection via modified table**: Demonstrate modified poller/scheduler table entry containing attacker command [27f1645ed04a4e7e-webapp]
- **Unauthenticated RCE**: If entire chain works from guest account, show command execution as server user (often root in monitoring tools) from unauthenticated state [27f1645ed04a4e7e-webapp]
- **Privilege escalation**: Document effective user running commands; infrastructure tools often run as root [27f1645ed04a4e7e-webapp]

## Detection ideas

```heuristic
Alert on database writes to settings/configuration tables where numeric field values contain SQL keywords (UPDATE, INSERT, SELECT, UNION) or special characters (; -- /*) that shouldn't appear in legitimate integers
```

```heuristic
Monitor for modifications to poller, scheduler, cron, or job queue tables from web application sessions, especially when modified command fields differ from known-good baseline commands
```

```heuristic
Detect when settings update requests from guest or low-privilege sessions target fields later used in privileged operations (detected via code flow analysis or runtime correlation)
```

```heuristic
Flag SQL queries with LIMIT clauses where the limit value contains semicolons or SQL keywords, indicating stacked statement injection attempt
```

## Pitfalls

- Not all stored values are used in SQL contexts; trace data flow to confirm the sink before reporting
- PDO with real prepared statements (not emulated) may not accept stacked statements; test on target's actual configuration
- Some applications allow administrator settings changes but validate guest input; privilege level matters for severity
- Command execution may require specific timing (cron schedule) or manual trigger (realtime polling); document trigger path
- Monitoring tools with root privileges amplify impact; always document effective user in reports

## Related techniques

- Classic first-order SQL injection
- Stored XSS (similar delayed execution pattern)
- Command injection in background job processing
- Mass assignment leading to privilege escalation

## Takeaways

- On profile or settings update endpoints, test whether numeric or typed fields (integers, booleans) accept arbitrary string values - lack of type validation can enable second-order injection [27f1645ed04a4e7e-webapp]
- When finding a writable setting accessible to low-privilege or guest accounts, trace where that setting is read and used - check if it flows into SQL queries, command execution, or other dangerous sinks without re-validation [27f1645ed04a4e7e-webapp]
- In PHP applications using PDO, test for stacked SQL statements through LIMIT clauses and other numeric parameters - PDO can accept multiple statements where developers expect only one [27f1645ed04a4e7e-webapp]
- On network monitoring and infrastructure management tools, check if guest or demo accounts can reach configuration endpoints - these tools often have powerful command execution features for polling and monitoring [27f1645ed04a4e7e-webapp]
- When a database-stored value is used for command execution (poller, scheduler, job queue), test if you can modify that stored value through any writeable interface, even if it seems unrelated [27f1645ed04a4e7e-webapp]
- Second-order injection patterns: write malicious payload to a setting/field that bypasses validation, then trigger a different feature that reads and uses that stored value unsafely [27f1645ed04a4e7e-webapp]
- On applications with preview or display-per-page settings, test if these numeric parameters are properly validated before storage and usage in queries [27f1645ed04a4e7e-webapp]

## Real-world cases

- Cacti 1.2.31 zero-day (no CVE assigned yet): Guest account could write arbitrary strings to preview_graphs_per_page numeric setting via auth_profile.php, enabling second-order SQL injection through graph_view.php LIMIT clause. Stacked UPDATE statement modified poller table command field, which was executed unsanitized via popen() when graph_realtime.php invoked realtime poller. Four unauthenticated HTTP requests achieved RCE on monitoring servers often running as root. [27f1645ed04a4e7e-webapp]

## Sources

- [27f1645ed04a4e7e-webapp](https://thehackernews.com/2026/11/unpatched-cacti-zero-day-enables-rce-in.html)
