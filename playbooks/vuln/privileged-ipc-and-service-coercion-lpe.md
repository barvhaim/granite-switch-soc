---
agent: vuln
version: 1
updated: '2026-12-15'
last_confirmed: '2026-12-15'
sources: 4
claims: 21
single_source_claims: 15
uncited_claims: 0
confidence: medium
from_proposal: 20261129-130219.json
---

# Local privilege escalation: privileged IPC endpoints and privileged-service coercion

## When it applies
- An appliance or OS ships a root/SYSTEM daemon that accepts requests over a local socket, named pipe or COM/RPC interface. [02c1dcd61c66dc6c-vuln] [69d1a63879fd152b-vuln]
- A privileged service (AV engine, updater, kernel file system driver) can be made to open, sign or create a file at a path the attacker chooses. [e80015773c018662-vuln]
- An advisory says "improper privilege management" in an endpoint client (VPN or secure-access agent) without giving details. Treat it as a lead for these two patterns. [96d21dc534c051cb-vuln]
- Often stage 2 of an appliance chain: web RCE as a service account, then LPE to root. [02c1dcd61c66dc6c-vuln] [69d1a63879fd152b-vuln]

## Pattern A: root daemon on a local socket with no caller authentication
Root cause (Check Point CVE-2026-123039): the Gaia OS DynamicCLI `dynamic_server` daemon runs as root and listens on the world-writable socket `/tmp/dynamic_socket`. It does not authenticate the connecting process, and it executes received commands as root, including through a `system()` sink. [02c1dcd61c66dc6c-vuln] One write to the socket is enough to go from the portal service account to root. [69d1a63879fd152b-vuln]

### Investigation path
1. List root processes and their listening endpoints: `ss -xlp` / `netstat -xlp`, `lsof -U`, plus sockets under /tmp, /var/run and /dev/shm. Check the permissions with `ls -la`. [02c1dcd61c66dc6c-vuln]
2. For each socket the attacker's user can write to, find the accept/recv loop in the binary and check for a peer-credential check (`SO_PEERCRED`, `getpeereid`, `getsockopt(...LOCAL_PEERCRED)`) before dispatch. [02c1dcd61c66dc6c-vuln]
3. Trace the message from recv to its sinks: `system`, `popen`, `exec*`, config writes. Look especially for commands that skip the intended wrapper. In Check Point, malicious commands did not go through the default Clish wrapper. [02c1dcd61c66dc6c-vuln]
4. Confirm by connecting as the low-privilege user that the attacker gets after initial access (e.g. the web portal account), not as an arbitrary local user. Reachability from that account is the exploitability threshold. [69d1a63879fd152b-vuln]
5. Variants: run steps 1-3 on every other root socket in the same product, and on other edge appliances. The actor behind TSGA/TSProxy targets appliance IPC. [02c1dcd61c66dc6c-vuln] [69d1a63879fd152b-vuln]

### Detection / how the vendor found exploitation
- Check Point inspected the commands sent to the socket across customer telemetry. Commands using the `system()` sink, or not going through the Clish wrapper, marked exploitation, which was seen at dozens of customers. [02c1dcd61c66dc6c-vuln] [69d1a63879fd152b-vuln]
- Correlate it with initial access. Here, PHP2Shell in the Mobile Access portal was exploited about one week after patches came out, followed by webshells, the TSGA backdoor (masquerading as `slot_CPconfigdaemon`), TSProxy injected into appliance processes, and SSH pivots to ESXi as `vpxuser`. [69d1a63879fd152b-vuln] [02c1dcd61c66dc6c-vuln]
- Alert on connections to the socket from processes other than the expected management tools. [02c1dcd61c66dc6c-vuln]

## Pattern B: coercing a privileged service so it creates artifacts that carry attacker-controlled security metadata
Root cause (SignDrop, CVE pending, one source): the CLFS authentication mitigation creates a `.cnpf` signature file for log containers. Opening a base log also opens its associated containers, and if a container is empty, clfs.sys signs it even when a signature already exists. The new file is created in the opener's context (SYSTEM) but inherits the DACL of the attacker's original file. [e80015773c018662-vuln]

### Investigation path
1. When a mitigation creates security artifacts (signatures, auth files, logs), ask whose security context creates them and where their DACL and owner come from. If they are inherited from attacker input, that is the bug. [e80015773c018662-vuln]
2. List the exact conditions that trigger creation. Here: the container is empty, and the signature is created regardless of an existing one. Build the minimal attacker-prepared file that meets them. [e80015773c018662-vuln]
3. Test whether different privileged processes opening the file produce the artifact under their own context. Systematically list candidates such as AV engines, indexers and backup agents. [e80015773c018662-vuln]
4. Find a coercion API that a standard user can call and that makes the service open a caller-supplied path. SignDrop used Defender's `ServerMpUpdateEngineSignature` plus Object Manager symbolic-link redirection. The post names Kaspersky, Avast and CrowdStrike as further targets. [e80015773c018662-vuln]
5. Check transition and learning periods of staged mitigations. SignDrop works while `HKLM\SYSTEM\CurrentControlSet\Services\CLFS\Authentication\Mode` is 0 or 1. The 80%-of-installs figure is the researcher's claim. [e80015773c018662-vuln]

### Detection
- `.cnpf` files created by an AV engine process with DACLs that let standard users write. Calls to `ServerMpUpdateEngineSignature` followed by symlink changes pointing at user-writable CLFS paths. [e80015773c018662-vuln]

## Pitfalls
- "Requires local authenticated user" is not low severity on appliances. Web RCE always supplies a local service account. [69d1a63879fd152b-vuln] [02c1dcd61c66dc6c-vuln]
- Vendor advisories such as the Citrix Secure Access Client ones (CVE-2026-118268/118269) give no root cause. Don't put them in this playbook's evidence until they are reverse-patched. [96d21dc534c051cb-vuln]
- The SignDrop details come from a news summary of a public PoC. Reproduce it before you rely on the exact trigger conditions. [e80015773c018662-vuln]

## Sources
- 02c1dcd61c66dc6c-vuln: https://www.bleepingcomputer.com/news/security/check-point-patches-zero-day-that-lets-hackers-get-root-access/
- 69d1a63879fd152b-vuln: https://thehackernews.com/2026/11/hackers-exploit-php2shell-flaws-in.html
- e80015773c018662-vuln: https://securityaffairs.com/202968/hacking/new-signdrop-exploit-can-abuse-windows-defender-to-bypass-security-protections.html
- 96d21dc534c051cb-vuln: https://thehackernews.com/2026/11/citrix-patches-12-netscaler-and-secure.html
