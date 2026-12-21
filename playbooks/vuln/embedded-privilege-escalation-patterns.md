---
agent: vuln
version: 2
updated: '2026-12-15'
last_confirmed: '2026-12-15'
sources: 3
claims: 44
single_source_claims: 24
uncited_claims: 19
confidence: low
from_proposal: 20261130-045207.json
---

# Privilege Escalation Patterns in Embedded and Appliance Software

## When it applies
- Auditing embedded devices, appliances, or purpose-built Linux systems (home automation, medical devices, network appliances)
- Investigating how service account compromise escalates to root
- Reviewing privilege helper scripts that wrap sudo or system administration commands
- Analyzing daemons and services that dynamically load libraries or modules

## Root cause patterns

### 1. TOCTOU races in sudoers helper functions
Privilege helper scripts write configuration to temp files, validate them, then install with root privileges. An attacker with local access can substitute malicious content between validation and installation. The classic pattern:
```
temp_file = create_temp()
write_config(temp_file)
if validate(temp_file):
    sudo_install(temp_file)  # Race window here
```
[3690d355be126012-vuln]

### 2. Service accounts with passwordless sudo
Service accounts configured with `ALL=(ALL) NOPASSWD: ALL` in sudoers provide immediate root escalation upon compromise. Similarly, membership in the `docker` group allows trivial container-escape to root. [3690d355be126012-vuln]

### 3. Root processes handling untrusted external data
Services running as root that parse network messages (HL7, MQTT, HTTP APIs), deserialize objects, or process user-supplied config files create direct paths from untrusted input to root-level code execution. [24173a7618a313d7-vuln]

### 4. World-readable or group-writable config files for root services
Configuration files containing credentials or service parameters that are readable by low-privileged accounts, or writable by service accounts for daemons running as root. [3690d355be126012-vuln, 24173a7618a313d7-vuln]

### 5. Untrusted library loading in privileged daemons
Daemons running as root that load libraries from paths specified in databases, configuration files, or other writable locations without validating the library path is in a trusted directory. The daemon uses dlopen() (Linux), LoadLibrary() (Windows), or require (Perl/Ruby) with paths from untrusted sources, allowing arbitrary code execution when the library is loaded. [bb55859f8c592326-vuln]

## Investigation path

### TOCTOU in sudoers helpers
1. **Find privilege helper functions**: Grep source code for `sudoers`, `mkstemp`, `NamedTemporaryFile`, `/tmp/` paths, functions that call `sudo` or `os.system()` with elevated privileges. [3690d355be126012-vuln]
2. **Trace temp file lifetime**: For each helper, identify where the temp file is created, written, validated, and installed. Map the window between validation and privileged read/install. [3690d355be126012-vuln]
3. **Check predictability**: Is the temp file path predictable? Does it use a secure creation function (mkstemp with restrictive mode) or a predictable name? [3690d355be126012-vuln]
4. **Exploit PoC**: Write a script that monitors for temp file creation, then immediately replaces it with a malicious sudoers rule or symlinks it to a target file. Confirm the malicious content is installed with root privileges.

### Service account privilege auditing
1. **Enumerate service accounts**: List all non-root accounts that run daemons or application services (`ps aux`, systemd unit files).
2. **Check sudo configuration**: `sudo -l -U <account>` or inspect `/etc/sudoers` and `/etc/sudoers.d/*` for NOPASSWD rules. [3690d355be126012-vuln]
3. **Check group memberships**: `groups <account>` and look for `docker`, `wheel`, `admin`, `lxd`, or other privilege-granting groups. [3690d355be126012-vuln]
4. **Document escalation paths**: For each privileged service account, document that any compromise of that account (RCE, credential theft) immediately yields root.

### Root processes with untrusted input
1. **Identify root-running services**: `ps aux | grep root` and filter for network-facing or message-processing daemons.
2. **Map trust boundaries**: For each root process, identify where external/untrusted data enters: network sockets, message queues (RabbitMQ, MQTT), HTTP endpoints, file uploads. [24173a7618a313d7-vuln]
3. **Audit parsers and handlers**: Trace untrusted input through parsers (HL7, XML, JSON deserialization), command construction, and code evaluation points. Check for injection, deserialization gadgets, or buffer overflows. [24173a7618a313d7-vuln]
4. **Ask why root is necessary**: Often these services don't need root; they run as root out of convenience. Recommend privilege separation or capability-based security.

### Insecure file permissions
1. **Find config files for root services**: Locate config files read by root daemons (`lsof -u root`, systemd unit files, application documentation).
2. **Check permissions**: `ls -la /etc/<app>/*.conf`, `/opt/<app>/config/*`, application directories. Look for world-readable files containing passwords, API keys, database credentials. [3690d355be126012-vuln, 24173a7618a313d7-vuln]
3. **Check write permissions**: Files writable by service accounts but read by root processes allow indirect privilege escalation (modify config, wait for root daemon to reload). [24173a7618a313d7-vuln]

### Untrusted library loading
1. **Identify dynamic library loading**: Search for `dlopen`, `LoadLibrary`, `require`, `import` calls in privileged daemon code. [bb55859f8c592326-vuln]
2. **Trace library path origin**: For each library load operation, determine where the path comes from. Is it hardcoded, read from a config file, pulled from a database, or derived from user input? [bb55859f8c592326-vuln]
3. **Check path validation**: Verify whether the daemon validates that library paths are in trusted directories (e.g., /usr/lib, /lib, application installation path) before loading. [bb55859f8c592326-vuln]
4. **Test malicious library injection**: If the path is writable or controllable (database field, config file writable by web server), register a malicious library path and trigger daemon reload or configuration change. Confirm arbitrary code execution. [bb55859f8c592326-vuln]
5. **Example from LMS lmsd**: The lmsd daemon loaded libraries from database without validating path; attacker with database write access (via web server compromise) registered malicious library path, triggered configuration reload, achieved root RCE. [bb55859f8c592326-vuln]

## Variant hypotheses
- If one privilege helper has TOCTOU, check all other helpers in the same codebase (timezone, network config, user management) for the same pattern [3690d355be126012-vuln]
- When a service account has passwordless sudo, check whether any network-facing or user-reachable code runs as that account (web server, API endpoint, cron job)
- Root processes handling one untrusted message type (HL7) likely handle others (FHIR, DICOM); check all external data parsers in the same application [24173a7618a313d7-vuln]
- If one config file is world-readable, check all files in the same directory and related application paths
- When one daemon has untrusted library loading, check all other privileged daemons in the same product for similar patterns. Applications often reuse dynamic loading patterns across components. [bb55859f8c592326-vuln]
- If library path comes from a database, check all other daemon configuration parameters pulled from that database—database compromise may control multiple attack surfaces. [bb55859f8c592326-vuln]

## Detection ideas
- Monitor for writes to `/etc/sudoers.d/` from non-root users (should never happen)
- Alert on execution of `sudo` by service accounts, especially if the command spawns shells or writes to sensitive paths
- Flag process execution trees where a low-privileged web server or application process spawns `sudo`, `docker`, or other privilege-escalation tools
- Log file permission changes on sensitive config directories; alert when world-read or group-write is added
- Monitor dynamic library loading operations by privileged daemons. Alert when dlopen() or LoadLibrary() calls reference paths outside standard system library directories (/usr/lib, /lib) or application installation paths, especially when library path originates from database or user-controlled input. [bb55859f8c592326-vuln]
- Alert on database modifications to daemon configuration tables followed by daemon reload or restart events within a short time window. [bb55859f8c592326-vuln]

## Pitfalls
- TOCTOU races require precise timing and are sometimes marked as "difficult to exploit" or "theoretical." However, on slow embedded systems or under load, race windows widen significantly.
- Passwordless sudo for service accounts is often dismissed as "requires local access," but any RCE in the service (web endpoint, deserialization bug) provides that local access.
- Not all root processes are security bugs; focus on those that handle untrusted external data or are reachable from lower-privilege contexts.
- Systemd unit files that don't set User= or Group= cause services to run as root by default; this turns code execution bugs in the service into immediate root compromises—audit service configurations alongside code vulnerabilities. [bb55859f8c592326-vuln]

## Takeaways
- When auditing daemon or privileged service code, trace all dynamic library loading (dlopen, LoadLibrary, require) back to their source; if library paths come from a database, configuration file, or any writable location, it's a privilege escalation vector if the daemon runs elevated. [bb55859f8c592326-vuln]
- To find variants of untrusted library loading: search for dlopen/LoadLibrary calls in privileged processes, trace the path argument back to its origin, and check whether the path is validated against a whitelist or restricted to trusted directories before loading. [bb55859f8c592326-vuln]
- Database compromise in applications with privileged daemons can be a privilege escalation vector if daemon configuration is stored in the database. After finding web-to-database access (SQL injection, weak credentials), enumerate what daemon configuration parameters are stored in that database. [bb55859f8c592326-vuln]
- Systemd unit files that don't set User= or Group= cause services to run as root by default; this turns code execution bugs in the service into immediate root compromises—audit service configurations alongside code vulnerabilities. [bb55859f8c592326-vuln]

## Sources
- 3690d355be126012-vuln: https://cert.pl/en/posts/2026/10/CVE-2026-77052/ (boneIO TOCTOU CVE-2026-77059, passwordless sudo CVE-2026-77055)
- 24173a7618a313d7-vuln: https://cert.pl/en/posts/2026/10/CVE-2025-30043/ (CGM CLININET root HL7 handlers CVE-2026-30046, writable config for root service CVE-2025-30054)
- bb55859f8c592326-vuln: https://cert.pl/en/posts/2026/11/CVE-2026-127142/ (LMS lmsd daemon untrusted library loading CVE-2026-127143: daemon loads libraries from database without path validation, runs as root in default systemd unit)