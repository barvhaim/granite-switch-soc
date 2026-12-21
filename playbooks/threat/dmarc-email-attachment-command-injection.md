---
agent: threat
version: 1
updated: '2026-12-15'
last_confirmed: '2026-12-15'
sources: 1
claims: 36
single_source_claims: 20
uncited_claims: 16
confidence: low
from_proposal: 20261201-043426.json
---

# DMARC Report Processing Command Injection: Unauthenticated RCE via Crafted Attachment Names

## When it applies
- Email server compromises where automated mail processing handles attachments without authentication.
- DMARC report processing, bounce handlers, auto-responders, or any automated email workflow that extracts or processes attachments.
- Containerized mail applications running scripts with elevated privileges (root) that handle user-supplied filenames.
- Incidents involving command injection through email attachment filenames or archive contents.

## Triage signals
- Emails sent to automated processing addresses (dmarc-reports@, bounce@, noreply@) with attachment filenames containing shell metacharacters: semicolon (;), pipe (|), ampersand (&), backtick (`), dollar-paren ($(), newline (\n), or backslash sequences. [bf329098441d4f87]
- Root-privileged container processes spawning unexpected child processes (bash, sh, nc, wget, curl, python, perl) during attachment processing. [bf329098441d4f87]
- SMTP connections on port 25 followed by suspicious process spawns from mail server container processes, especially attachment extraction routines. [bf329098441d4f87]
- Poste.io versions before 2.5.22 (CVE-2026-127027). [bf329098441d4f87]

## Investigation path
1. **When you suspect email server compromise, immediately check for automated mail processing workflows that handle attachments without authentication.** DMARC report processing is a high-value target because it accepts emails from arbitrary senders by design. Other candidates: bounce handlers, vacation auto-responders, ticket systems. [bf329098441d4f87]

2. **Review SMTP logs for emails to automated addresses with suspicious attachment filenames.** Search for attachment filenames containing shell metacharacters (case-insensitive): `;`, `|`, `&`, `` ` ``, `$(`, `\n`. The filename itself is the payload—no email body parsing or archive extraction is required to trigger command injection. [bf329098441d4f87]

3. **Trace attachment processing workflow from email receipt to script execution.** For Poste.io CVE-2026-127027: emails to dmarc-reports@ are saved without sender verification, then a root-privileged script unpacks attachments using unsafe shell commands. Map the equivalent workflow in your environment: which scripts run? What privileges? Are filenames quoted/sanitized before shell invocation? [bf329098441d4f87]

4. **Test the exploitation path with a proof-of-concept attachment filename.** Examples: `report;id.xml`, `report|whoami.zip`, ``report`uname -a`.gz`. If vulnerable, the injected command executes during attachment extraction. For Poste.io, this achieves root RCE within the container from unauthenticated SMTP access. [bf329098441d4f87]

5. **Check container logs for process spawns during DMARC processing.** Look for attachment extraction routines spawning bash/sh with arguments containing email attachment filenames that include shell metacharacters. Baseline normal DMARC processing behavior first, then flag deviations. [bf329098441d4f87]

6. **For confirmed exploitation, assess container escape paths.** If the compromised container runs as root within the container, check: Does it have host volume mounts? Privileged capabilities (CAP_SYS_ADMIN, CAP_NET_ADMIN)? Access to Docker socket? Kubernetes service account tokens? These determine post-exploitation scope. [bf329098441d4f87]

7. **Review the fix or patch to understand the vulnerable code pattern.** For Poste.io version 2.5.22, determine if the fix uses input validation, proper shell quoting, or redesign away from shell commands. Understanding the patch helps hunt for similar vulnerabilities in other mail-processing workflows and check for bypass attempts. [bf329098441d4f87]

## Detection ideas
- **Email filter:** Alert on emails to DMARC report addresses (dmarc-reports@, dmarc@, postmaster@) with attachment filenames containing shell metacharacters: `;`, `|`, `&`, `` ` ``, `$(`, `\n`, `&`, `>`, `<`. [bf329098441d4f87]
- **Process monitoring:** Detect unexpected child processes from mail server containers or DMARC processing scripts. Alert on bash/sh/nc/wget/curl/python/perl spawned by poste, dmarc, or mail-processing parent images, especially with arguments containing special characters. [bf329098441d4f87]
- **Network detection:** Suricata/Snort signature for SMTP traffic on port 25 detecting 'dmarc-reports@' in content combined with PCRE regex for shell metacharacters in filename= headers: `pcre:"/filename=.*[;|&`$()\\]/i"`. [bf329098441d4f87]
- **Version check:** Flag Poste.io instances running versions before 2.5.22. Use banner grabbing, web UI fingerprinting, or package management logs. [bf329098441d4f87]

## Response checks
- Upgrade Poste.io to version 2.5.22 or later immediately if running affected versions.
- Audit all automated email processing workflows (bounce handling, forwarding rules, filters, auto-responders) for similar unsafe shell command patterns.
- Review and enforce email attachment policies: Consider rejecting attachments with filenames containing shell metacharacters at the SMTP gateway before they reach processing scripts.
- If container escape is possible, rotate credentials and secrets accessible from the compromised container, including host system credentials if volume mounts were present.
- Check SMTP logs retroactively for exploitation attempts: search for emails to dmarc-reports@ (or other automated addresses) with suspicious attachment filenames since deployment or last upgrade.
- Implement least-privilege container execution: Run mail-processing containers with non-root users, drop unnecessary capabilities, use read-only root filesystems where possible.

## Pitfalls
- Attachment filename-based command injection requires no email body parsing or archive extraction to trigger—the filename itself is the payload. Do not assume exploitation requires opening or extracting the attachment. [bf329098441d4f87]
- DMARC report processing is a legitimate automated workflow that accepts emails from arbitrary senders by design. This is a trust boundary issue: the application trusts unauthenticated input (attachment filenames) in privileged operations (root shell commands). [bf329098441d4f87]
- Poste.io is open source, so the vulnerable code was publicly accessible before disclosure. Check for signs of in-the-wild exploitation attempts before the CVE was published. [bf329098441d4f87]
- Low complexity exploitation (send one email to port 25) means mass exploitation is viable once a PoC is public. Prioritize patching over waiting for confirmed exploitation in your environment. [bf329098441d4f87]
- Container escape paths vary by deployment. Even if the container runs as root, host compromise depends on volume mounts, capabilities, and kernel/runtime configuration. Do not assume container root = host root without checking these factors. [bf329098441d4f87]

## Open questions
- What specific shell command pattern was vulnerable in Poste.io—unquoted variable expansion, eval, or direct concatenation in system calls?
- Can exploitation be detected retroactively from SMTP logs alone, or are container logs required to confirm successful command execution?
- Were there any in-the-wild exploitation attempts observed before disclosure, given that Poste.io source code was publicly accessible?
- Does the fix in version 2.5.22 use input validation, proper quoting, or a complete redesign away from shell commands?
- Are there other automated email processing features in Poste.io (bounce handling, forwarding rules, filters) that use similar unsafe patterns?
- What are the container escape paths from a compromised Poste.io container running as root within the container—does it have host volume mounts or privileged capabilities by default?

## Sources
- bf329098441d4f87-threat: https://cert.pl/en/posts/2026/11/CVE-2026-127027/