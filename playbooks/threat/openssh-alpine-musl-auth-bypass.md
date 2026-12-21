---
agent: threat
version: 1
updated: '2026-12-15'
last_confirmed: '2026-12-15'
sources: 2
claims: 93
single_source_claims: 21
uncited_claims: 64
confidence: low
from_proposal: 20261119-161330.json
---

# OpenSSH Alpine Linux authentication bypass via musl libc + PAM-disabled builds: long-password exploitation

## When it applies
- SSH authentication anomalies on Alpine Linux distributions (including Alpine-based container hosts, OpenWrt with OpenSSH, Buildroot/Yocto systems).
- Internet-facing SSH services on musl-based Linux distributions built without PAM.
- Post-exploitation investigations where initial access method is unclear but victim runs Alpine Linux.
- Container infrastructure compromises where Alpine is a common base image.
- Incidents involving passwordless accounts (SSH key-only, service accounts) that accepted password authentication unexpectedly.

## Triage signals
- SSH authentication success for root or alpine usernames on Alpine Linux systems where password authentication should be disabled or accounts are configured for key-only access. [a2cdae2ab06f5524, 90a9e74aa19bf7e0]
- Authentication attempts with very long passwords (257-1,024 bytes) to accounts that have '*' in /etc/shadow password field. [a2cdae2ab06f5524, 90a9e74aa19bf7e0]
- Successful authentication to accounts configured with SSH keys only (no password set) without corresponding key-based authentication events. [90a9e74aa19bf7e0]
- Alpine Linux systems (check /etc/os-release) with openssh-server package installed (not openssh-server-pam variant). [90a9e74aa19bf7e0]
- Active exploitation observed within hours of vulnerability disclosure (Nov 5, 2026). [a2cdae2ab06f5524]
- Cryptocurrency miner deployment as initial payload following SSH authentication on Alpine systems. [a2cdae2ab06f5524]

## Investigation path
1. **Immediately check Alpine Linux asset inventory and exposure.** Query CMDB, asset management, or container registry for:
   - Alpine Linux distributions (grep 'Alpine' in /etc/os-release)
   - Internet-facing SSH services on Alpine hosts
   - Container hosts using Alpine-based images
   - OpenWrt, Buildroot, or Yocto systems with OpenSSH installed
   [a2cdae2ab06f5524, 90a9e74aa19bf7e0]

2. **Verify PAM configuration and openssh-server package variant.** On Alpine systems, check:
   - `apk info openssh-server` vs `apk info openssh-server-pam` to confirm which variant is installed
   - Alpine openssh-server default build is without PAM; vulnerable configuration is default
   - PasswordAuthentication setting in /etc/ssh/sshd_config (defaults to yes)
   [90a9e74aa19bf7e0]

3. **Hunt for exploitation attempts in SSH authentication logs.** Search /var/log/messages (Alpine default) or centralized syslog for:
   - 'Accepted password' events for accounts that should not have password authentication (root, alpine, service accounts)
   - Authentication attempts with password lengths >256 characters (may not be logged, but some implementations log attempt length)
   - Successful authentications to accounts with '*' in /etc/shadow password field
   - Multiple authentication attempts from same source IP targeting root/alpine usernames
   [a2cdae2ab06f5524, 90a9e74aa19bf7e0]

4. **Identify vulnerable account configurations.** Check /etc/shadow for:
   - Accounts with '*' in password field (passwordless accounts)
   - Presence of at least one account with $5$ or $6$ hash (required for salt-borrowing to trigger vulnerability)
   - Alpine default accounts: root has '*' since version 3.16; 'alpine' user in cloud images has '*'
   [90a9e74aa19bf7e0]

5. **Assess privilege escalation paths.** For Alpine tiny-cloud images 3.18.11-3.24.3:
   - Check if 'alpine' user has passwordless doas access (grep alpine /etc/doas.conf)
   - This configuration allows immediate privilege escalation to root after authentication bypass
   - Query for suspicious root-level activity following alpine user authentication
   [90a9e74aa19bf7e0]

6. **Trace the root cause mechanism.** Understand the vulnerability chain:
   - OpenSSH borrows salt from another account (CVE-2016-6210 timing mitigation from July 2016)
   - musl libc crypt() returns '*' for passwords exceeding 256 bytes (DoS protection from August 2012)
   - This '*' matches the '*' stored for passwordless accounts, bypassing authentication
   - Vulnerability exists since 2016 but was only discovered in late 2024
   [90a9e74aa19bf7e0]

7. **Hunt for post-exploitation activity.** For successfully exploited systems:
   - Cryptocurrency miner processes (observed as first payload in honeypot)
   - Unusual CPU/memory usage patterns
   - Outbound connections to mining pools
   - New cron jobs or systemd services
   - SSH key additions to authorized_keys
   - Lateral movement to other Alpine systems or containers
   [a2cdae2ab06f5524]

8. **Check network telemetry for mass scanning.** Look for:
   - Inbound SSH connection attempts from same source IPs across multiple Alpine hosts
   - Scanning patterns targeting port 22 from known exploitation sources
   - Shodan/Censys queries showing Alpine Linux SSH services in results (attackers may be using these to identify targets)
   [a2cdae2ab06f5524]

9. **Test vulnerable configurations in controlled environment.** Set up Alpine Linux test system with:
   - openssh-server package (not PAM variant)
   - At least one account with $5$ or $6$ hash and one account with '*' password
   - Attempt authentication with passwords 257-1,024 bytes to confirm vulnerability
   [90a9e74aa19bf7e0]

10. **Review mitigation deployment and operational impact.** When applying the fix (OpenSSH 10.6p2 or Alpine mitigation):
    - Alpine's mitigation fully breaks legitimate password authentication with SSH
    - Requires coordination with teams using password-based SSH access
    - May require migration to key-based authentication before patching
    - Check /etc/ssh/sshd_config.d/ for drop-in configs (Alpine 3.19+) that may override main config
    [a2cdae2ab06f5524, 90a9e74aa19bf7e0]

## Detection ideas
- **Authentication log monitoring:** Alert on 'Accepted password' for (alpine|root|<key-only-username>) in /var/log/messages on Alpine Linux systems where these accounts should use key-only authentication. [a2cdae2ab06f5524, 90a9e74aa19bf7e0]
- **Network-level detection:** Monitor SSH authentication attempts with password lengths >256 bytes to accounts with '*' in /etc/shadow password field (requires custom SSH server instrumentation or network packet inspection). [a2cdae2ab06f5524, 90a9e74aa19bf7e0]
- **Configuration audit:** Alert when Alpine Linux systems have both: (1) accounts with '*' in /etc/shadow AND (2) accounts with $5$ or $6$ hashes (grep '^[^:]*:\*:' /etc/shadow && grep '^[^:]*:\$[56]\$' /etc/shadow). [90a9e74aa19bf7e0]
- **Container host monitoring:** Flag Alpine-based container hosts with SSH enabled and exposed to internet; these are high-value targets. [a2cdae2ab06f5524]
- **Exploitation attempt detection:** Alert on multiple authentication attempts from same source IP targeting root/alpine usernames on Alpine systems within short time window. [a2cdae2ab06f5524]
- **Post-exploitation indicators:** Monitor Alpine systems for cryptocurrency miner processes, unusual CPU usage, outbound connections to mining pools following recent SSH authentications. [a2cdae2ab06f5524]

## Response checks
- Immediately patch to OpenSSH 10.6p2 or apply Alpine Linux mitigation; coordinate with teams on operational impact (legitimate password auth will break). [a2cdae2ab06f5524, 90a9e74aa19bf7e0]
- Disable PasswordAuthentication in /etc/ssh/sshd_config and enforce key-based authentication for all accounts on Alpine systems. [90a9e74aa19bf7e0]
- Rotate SSH keys and credentials for all accounts on potentially compromised Alpine systems. [a2cdae2ab06f5524]
- For Alpine tiny-cloud images 3.18.11-3.24.3 with passwordless doas for alpine user, immediately review root-level activity and rotate all root credentials if compromise is suspected. [90a9e74aa19bf7e0]
- Hunt for cryptocurrency miners, persistence mechanisms (cron, systemd), and lateral movement from compromised Alpine systems. [a2cdae2ab06f5524]
- Review Alpine-based container images in registry; rebuild and redeploy with patched base images. [a2cdae2ab06f5524]
- Implement network segmentation to limit SSH exposure for Alpine systems; remove from public internet where possible. [a2cdae2ab06f5524]
- Set up honeypots with vulnerable Alpine configurations to capture exploitation attempts and payloads. [a2cdae2ab06f5524]

## Pitfalls
- **Vulnerability existed since 2016 but was only discovered in late 2024.** Do not assume systems are safe because they have been running for years without incident; retroactive exploitation detection is critical. [90a9e74aa19bf7e0]
- **Alpine Linux is a common container base image.** Exposure is broader than traditional server deployments; container hosts and orchestration platforms must be assessed. [a2cdae2ab06f5524]
- **Active exploitation observed within hours of disclosure.** This is a high-value target for opportunistic actors; assume exploitation attempts began immediately. [a2cdae2ab06f5524]
- **Alpine's mitigation breaks legitimate password authentication.** Patching requires operational coordination and may break legitimate workflows; key-based auth migration is prerequisite. [a2cdae2ab06f5524, 90a9e74aa19bf7e0]
- **Detection requires specific log analysis.** Standard 'failed authentication' alerts will not catch this; successful password auth to key-only accounts is the signal. [a2cdae2ab06f5524, 90a9e74aa19bf7e0]
- **The fix (refusing matches when stored field < 4 chars) is a workaround, not a root cause fix.** musl libc itself still returns '*' on overlong input; other musl functions with similar sentinel-value behavior may have similar vulnerabilities. [90a9e74aa19bf7e0]
- **Password length may not be logged by default.** Authentication logs typically show success/failure but not password length; network-level detection or custom SSH instrumentation may be required. [a2cdae2ab06f5524]
- **OpenWrt uses Dropbear by default (not affected).** Only OpenWrt systems with OpenSSH explicitly installed are vulnerable. [90a9e74aa19bf7e0]
- **CVE identifier not assigned at time of initial disclosure (Nov 5, 2026).** Track by technical characteristics and OpenSSH version (10.6p2 fix) until CVE is assigned. [a2cdae2ab06f5524, 90a9e74aa19bf7e0]

## Open questions
- What is the final CVE identifier assigned to this vulnerability?
- What specific cryptocurrency miner family was deployed in honeypot exploitation? What are C2 domains/pools?
- What is the scale of internet-wide scanning activity targeting Alpine Linux SSH services?
- How are attackers identifying Alpine Linux systems versus other distributions prior to exploitation attempts?
- Are there additional payloads beyond cryptocurrency miners being deployed?
- Has exploitation occurred in the wild before the disclosure (retroactive compromise detection)?
- What is the full technical root cause in musl libc crypt() implementation that returns '*' for oversized input?
- Are there other musl libc functions with similar sentinel-value error returns that could be exploited in authentication contexts?
- Were CVE-2016-6210 timing attack tests or automated security scanners triggering this vulnerability inadvertently over the past 8 years?
- Why did the researcher mention AI agents finding bugs within hours in the embargo discussion - was this vulnerability independently rediscovered by AI?
- What proportion of Alpine Linux deployments use openssh-server vs openssh-server-pam?
- What is the attack surface for Alpine-based container orchestration platforms (Kubernetes, Docker Swarm) if SSH is enabled on worker nodes?

## Sources
- a2cdae2ab06f5524-threat: https://cyberplace.social/@GossiTheDog.rss#5e24215357cd (Kevin Beaumont - Mastodon)
- 90a9e74aa19bf7e0-threat: https://thehackernews.com/2026/11/openssh-issues-emergency-fix-for-flaw.html