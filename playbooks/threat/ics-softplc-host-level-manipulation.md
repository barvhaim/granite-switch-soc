---
agent: threat
version: 1
updated: '2026-12-15'
last_confirmed: '2026-12-15'
sources: 1
claims: 78
single_source_claims: 27
uncited_claims: 51
confidence: low
from_proposal: 20261121-180026.json
---

# Host-level manipulation of SoftPLC control logic (OpenPLC v3)

## When it applies
- Investigations of unauthorized control-logic changes in Software-based Programmable Logic Controllers (SoftPLCs), particularly OpenPLC deployments.
- Incidents where industrial process anomalies correlate with unexpected runtime restarts, project file modifications, or SSH activity on PLC host systems.
- Security assessments of ICS environments where SoftPLC systems are deployed without host-level hardening.
- Post-exploitation tradecraft analysis where attackers pivoted from IT network access to OT control systems via host operating system compromise.

## Triage signals
- SSH connections to SoftPLC host systems followed by file writes to project directories (e.g., /home/ubuntu/OpenPLC_v3/webserver/st_files/) within minutes. [d1968aeaaf7a547c]
- OpenPLC runtime process termination and restart events not correlated with authenticated web dashboard sessions. [d1968aeaaf7a547c]
- Compilation activity (generation of POUS.c/h, LOCATED_VARIABLES.h, VARIABLES.csv, Config0.c/h) outside normal deployment windows or by non-standard accounts. [d1968aeaaf7a547c]
- Modbus TCP register state changes that do not correspond to expected process logic, especially in registers mapped to located variables (e.g., %MW0 → holding register 1024). [d1968aeaaf7a547c]
- Unexpected network connections from OpenPLC management interface (port 8080) or Modbus TCP service (port 502) to external IPs. [d1968aeaaf7a547c]
- Repeated compilation failures followed by successful compilation, indicating trial-and-error payload development. [d1968aeaaf7a547c]

## Investigation path
1. **When you detect suspicious SoftPLC behavior (process anomalies, unexpected register values, runtime restarts), immediately check host-level access logs.** Look for SSH connections, file modifications in project directories, and process execution patterns. SoftPLC security often depends on host OS integrity rather than industrial protocol security. [d1968aeaaf7a547c]

2. **Enumerate exposed services on the SoftPLC host.** OpenPLC v3 typically exposes: SSH (22), Modbus TCP (502), and Flask management dashboard (8080/HTTP). Identify which services are accessible from IT network, OT network, or internet. [d1968aeaaf7a547c]

3. **Map the OpenPLC deployment structure.** For OpenPLC v3 on Ubuntu:
   - Project files (Structured Text source): /home/ubuntu/OpenPLC_v3/webserver/st_files/
   - Compilation pipeline: invoked via web interface or directly from host shell
   - Runtime binary: managed as host process (core/openplc)
   - Compiler output artifacts: POUS.c/h, LOCATED_VARIABLES.h, VARIABLES.csv, Config0.c/h
   [d1968aeaaf7a547c]

4. **Check for unauthorized project file replacement.** Compare active Structured Text program against known-good baseline. Look for:
   - Recent file modifications in st_files/ directory
   - SCP or SFTP transfer logs showing payloads uploaded to host
   - Syntax errors in compilation logs (e.g., END_CONFIGURATION vs END CONFIGURATION) indicating trial-and-error by attacker
   - Located variables (e.g., AT %MW0 : INT) that do not appear in legitimate logic
   [d1968aeaaf7a547c]

5. **Analyze compilation artifacts for evidence of unauthorized logic changes.** Examine compiler output logs for:
   - Variable recognition (varName, varType entries)
   - Generated source files (POUS.c/h, LOCATED_VARIABLES.h)
   - Timestamp correlation with suspicious SSH activity or runtime restarts
   [d1968aeaaf7a547c]

6. **Verify runtime execution by querying Modbus TCP registers.** Use mbpoll or similar tools to poll holding registers mapped to suspected malicious logic:
   ```
   mbpoll -0 -a 1 -r 1024 -c 2 -t 4 <target_ip>
   ```
   Compare register values before/after suspected compromise. Located variables in Structured Text (e.g., AT %MW0) map to observable Modbus registers (e.g., holding register 1024). Unexpected alternating values or state changes confirm modified logic is executing. [d1968aeaaf7a547c]

7. **Reconstruct the attack timeline.** Correlate:
   - SSH authentication timestamps
   - File modification times in st_files/
   - Compilation invocation logs
   - Runtime process termination and restart events
   - Modbus register state changes
   This full chain establishes unauthorized control-logic modification versus legitimate deployment activity. [d1968aeaaf7a547c]

8. **Check for automated deployment scripts.** Look for Python or shell scripts that automate: file replacement, compiler invocation, runtime termination, and runtime restart. Example pattern:
   - SCP transfer of malicious_*.st to target
   - SSH execution of compiler command
   - SSH execution of kill/restart commands for openplc process
   [d1968aeaaf7a547c]

9. **Hunt for credential compromise that enabled host access.** Pivot through:
   - Phishing campaigns targeting OT engineers
   - Credential stuffing from previous breaches (check HIBP/leak databases)
   - Lateral movement from IT network to OT DMZ
   - Exposed SSH keys or weak passwords on SoftPLC hosts
   [d1968aeaaf7a547c]

10. **Assess impact on downstream industrial processes.** Map the compromised SoftPLC's control outputs to physical equipment:
    - Which actuators, valves, motors are controlled?
    - What safety interlocks or limits were bypassed?
    - Were any sensor readings manipulated?
    Use Modbus register mappings and located variable definitions to trace control logic to physical I/O. [d1968aeaaf7a547c]

## Detection ideas
- Monitor for SSH connections to SoftPLC hosts followed by file writes to OpenPLC project directories (/home/ubuntu/OpenPLC_v3/webserver/st_files/) within short time window (e.g., <5 minutes). Baseline normal deployment cadence and alert on off-hours or unexpected source IPs. [d1968aeaaf7a547c]

- Alert on OpenPLC runtime process termination and restart events not correlated with authenticated web dashboard sessions. Cross-reference runtime stop/start with Flask application logs for legitimate deployment activity. [d1968aeaaf7a547c]

- Flag compilation activity (file creation in compiler output paths) by non-standard accounts or outside normal maintenance windows. Expected artifacts: POUS.c/h, LOCATED_VARIABLES.h, VARIABLES.csv, Config0.c/h. [d1968aeaaf7a547c]

- Detect repeated compilation failures followed by success as potential indicator of trial-and-error payload development. Monitor compiler error logs for syntax errors (e.g., END_CONFIGURATION) that are corrected in subsequent attempts. [d1968aeaaf7a547c]

- Monitor Modbus TCP register access patterns for unexpected state changes. Baseline normal register value ranges and alert on deviations, especially in registers mapped to located variables with no corresponding HMI or control system commands. [d1968aeaaf7a547c]

- Flag unexpected network connections from OpenPLC management interface (port 8080) or Modbus TCP service (port 502), especially to external IPs or unusual OT network segments. [d1968aeaaf7a547c]

## Response checks
- Immediately isolate compromised SoftPLC host from both IT and OT networks. Do not wait for full investigation; host-level compromise enables both logic manipulation and lateral movement.

- Rotate all credentials with access to SoftPLC hosts (SSH keys, web dashboard passwords, database credentials). Assume compromise of any account with file-system write access.

- Restore known-good control logic from version-controlled backup. Compare compiled runtime binary against baseline using file integrity monitoring tools.

- Review and enforce host-level security controls:
  - Restrict SSH access to authorized IP ranges via firewall rules
  - Enforce strong authentication (key-based, MFA where possible)
  - Implement file integrity monitoring on project directories and runtime binaries
  - Enable comprehensive audit logging for SSH sessions, file access, process execution
  - Separate management interface (port 8080) from industrial protocol (port 502) network zones

- Validate process-image state via Modbus TCP queries to all registers before returning to production. Compare against expected baseline for current operational mode.

- Audit EDR and logging coverage on SoftPLC hosts. Many ICS environments lack endpoint visibility; do not rely solely on network-based ICS protocol monitoring.

- Review architectural separation between IT and OT networks. SoftPLC hosts often bridge networks; ensure proper segmentation, firewall rules, and jump-host controls.

- Implement code signing or integrity verification mechanisms for Structured Text programs if not already in place. Track how integrity checks were bypassed in the incident.

## Pitfalls
- Absence of artifacts post-remediation does not equal non-compromise. Attackers can delete project files, compiler outputs, and shell history. Require positive confirmation via logs (SSH authentication, file modification timestamps, process execution) rather than relying on filesystem checks alone. [d1968aeaaf7a547c]

- Session invalidation during web API automation (common with Flask anti-CSRF or session-refresh mechanisms) may push attackers toward alternative access paths. When HTTP automation fails, expect pivot to host-level access (SSH, file-level, process-level) rather than continued attempts at web interface exploitation. [d1968aeaaf7a547c]

- Compiler errors (e.g., END_CONFIGURATION vs END CONFIGURATION) can delay attacker operations but do not prevent compromise. Monitor for repeated compilation failures followed by success as indicator of trial-and-error payload development, not failed attack. [d1968aeaaf7a547c]

- Runtime restart may cause brief Modbus TCP unavailability or process interruption. In safety-critical environments, unauthorized restart can have immediate physical consequences beyond the control-logic change itself. [d1968aeaaf7a547c]

- Located variable mapping to Modbus registers may vary across deployments. The 1024 offset observed in the research (AT %MW0 → holding register 1024) may be configurable or version-dependent. Verify mapping for your specific deployment before building detections. [d1968aeaaf7a547c]

- SoftPLC systems often lack enterprise security tooling (EDR, SIEM integration, file integrity monitoring). Do not assume you have visibility into host-level activity; validate logging and monitoring coverage as first response step. [d1968aeaaf7a547c]

- The research demonstrated the technique with assumed valid SSH credentials. In real incidents, initial access may occur via web application exploitation, credential stuffing, phishing, or lateral movement from IT network. Do not limit investigation to SSH-based entry points. [d1968aeaaf7a547c]

## Open questions
- What session management behavior in Flask caused repeated invalidation during automated compilation attempts? Is this deliberate anti-automation or configuration artifact? [d1968aeaaf7a547c]
- How does OpenPLC map located variables (%MW0) to Modbus register addresses across different deployment configurations? Is the 1024 offset consistent or configurable? [d1968aeaaf7a547c]
- What host-level file integrity monitoring or change detection mechanisms exist in typical OpenPLC production deployments? [d1968aeaaf7a547c]
- Could the same technique work without SSH via other remote access paths (e.g., compromised web application with shell access, RDP on Windows deployments)? [d1968aeaaf7a547c]
- Does OpenPLC maintain any logs or audit trail of compilation invocations, runtime restarts, or project file modifications that could aid detection? [d1968aeaaf7a547c]
- Are there code-signing or integrity verification mechanisms for compiled runtime binaries in OpenPLC that this technique bypasses? [d1968aeaaf7a547c]

## Sources
- d1968aeaaf7a547c-threat: https://hackernoon.com/from-http-to-ssh-finding-a-host-level-attack-path-in-openplc-v3?source=rss
