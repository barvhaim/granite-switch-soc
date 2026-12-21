---
agent: threat
version: 1
updated: '2026-12-15'
last_confirmed: '2026-12-15'
sources: 1
claims: 56
single_source_claims: 30
uncited_claims: 26
confidence: low
from_proposal: 20261119-203023.json
---

# Supply chain compromise via Git post-checkout hooks in fake recruitment archives

## When it applies
- Fake recruitment campaigns where the interviewer sends a .tar.gz or .zip archive instead of a repository link or online documentation.
- Job offers in crypto, web3, blockchain, fintech sectors that include documentation packs, NDA branches, or setup steps requiring Git operations.
- Investigations of developer-targeted supply chain attacks where the initial vector is a compressed archive containing a .git directory.
- Post-exploitation credential theft incidents where the initial access vector is unclear but involved a developer downloading job-related materials.

## Triage signals
- Archive sent via LinkedIn, Telegram, WhatsApp, or email from a recruiter, containing a .git directory. Legitimate documentation does not need Git metadata. [0b5ff3eb531e1b05]
- Executable Git hook files (-rwxrwxrwx permissions) in .git/hooks/ directory within an archive, especially post-checkout, pre-commit, pre-push hooks with non-trivial content. [0b5ff3eb531e1b05]
- Repository branches named after required tasks (NDA, Test, Setup, Agreement) combined with README instructions to check out that branch. The branch name becomes the social-engineering trigger for the hook. [0b5ff3eb531e1b05]
- Git hook scripts containing OS detection (uname -s), download commands (curl/wget), background execution (>/dev/null 2>&1 &), and exit 0 patterns. [0b5ff3eb531e1b05]
- Second-stage payload delivery from Vercel apps, Netlify functions, or similar serverless platforms with OS-specific endpoints (/api/m for macOS, /api/l for Linux, /api/w for Windows). [0b5ff3eb531e1b05]
- Deceptive comments in hook scripts that describe plausible functionality (e.g., "extension history detection") but whose logic does nothing or always evaluates true. [0b5ff3eb531e1b05]

## Investigation path
1. **When you receive a suspicious archive from a recruiter, list the contents WITHOUT extraction first.** Use `tar -tzf <file>.tar.gz` for .tar.gz or `unzip -l <file>.zip` for .zip. Look for a .git directory, which is unusual for documentation packs. Legitimate documentation does not need Git metadata, and `git clone` never copies hooks, so archive delivery is required for hook-based payloads. [0b5ff3eb531e1b05]
2. **If a .git directory is present, examine file permissions and contents without extraction.** Use `tar -tvzf <file>.tar.gz` to print detailed file listings including permissions. Look for executable files (rwxrwxrwx or rwxr-xr-x) in .git/hooks/, especially post-checkout, pre-commit, pre-push. These should be sample files (.sample extension) in a legitimate repository; executable hooks without .sample extension are suspicious. [0b5ff3eb531e1b05]
3. **Extract and read hook file contents without executing them.** Use `tar -xOf <file>.tar.gz .git/hooks/post-checkout` (or `unzip -p <file>.zip .git/hooks/post-checkout`) to print file contents to stdout without writing to disk. Analyze the shell script logic for:
   - OS detection patterns: `uname -s` and case statements for Darwin/Linux/Windows
   - Download commands: curl/wget with -o or -O flags
   - Background execution: `>/dev/null 2>&1 &` to suppress output and run in background
   - Clean exit: `exit 0` to hide failure from user
   - Deceptive comments: plausible-sounding descriptions that don't match the actual logic
   [0b5ff3eb531e1b05]
4. **Identify the trigger mechanism by examining repository structure.** Check for branch names that match required tasks in the README or interviewer instructions (e.g., NDA, Test, Setup). A post-checkout hook will execute when the user runs `git checkout <branch>` or `git switch <branch>`, or when they change branches via GUI tools (VS Code, GitHub Desktop). If the README says "sign the NDA" or "review the test" and there's a branch with that name, the branch checkout is the social-engineering trigger. [0b5ff3eb531e1b05]
5. **Analyze deceptive logic patterns.** Look for conditional logic that appears to perform checks but always evaluates to the same result. Example: a pattern-matching loop that sets `MATCHED=1` regardless of whether the pattern matches, or logic that checks a condition but then never uses the result. This is padding to make the script look benign during manual review. [0b5ff3eb531e1b05]
6. **Extract second-stage payload URLs from the hook script.** Identify the download endpoints (often Vercel, Netlify, or custom domains) and the OS-specific paths (/api/m for macOS, /api/l for Linux, /api/w for Windows). **Do not fetch these URLs from your investigation machine.** Instead, pivot to infrastructure analysis: query the domain in passive DNS, certificate transparency logs (crt.sh), and URL scanning services (urlscan.io, VirusTotal) to find related infrastructure and samples. [0b5ff3eb531e1b05]
7. **Check for marker files or tracking mechanisms.** Some hooks create hidden files (e.g., .git-checker in $TMPDIR) to track execution or prevent reinfection. Search for file creation commands in the hook script and hunt for these files on potentially compromised developer machines. [0b5ff3eb531e1b05]
8. **Correlate with Contagious Interview campaign reporting.** Compare the technique against prior Contagious Interview samples: .githooks/pre-commit variants, npm preinstall hooks, and other developer-targeted supply chain attacks attributed to North Korean operators. Look for shared infrastructure (Vercel apps, domain patterns), similar OS detection logic (uname -s case statements), and targeting themes (crypto, web3, blockchain, fintech). [0b5ff3eb531e1b05]
9. **If you have access to the second-stage payload from prior reporting or sandboxing, analyze it for:**
   - Credential harvesting: GitHub tokens, npm tokens, AWS/GCP/Azure credentials, SSH keys, browser credential stores
   - Wallet theft: crypto wallet files, seed phrases, private keys
   - Backdoor installation: persistent access mechanisms, reverse shells, remote access tools
   - Exfiltration: C2 communication, data staging, upload endpoints
   [0b5ff3eb531e1b05]
10. **Scope impact if a developer executed the hook.** Assume credential compromise for any tokens, keys, or credentials accessible from the developer's environment at the time of execution. Rotate:
    - GitHub personal access tokens (PAT) and SSH keys
    - npm, PyPI, crates.io, and other package registry tokens
    - Cloud provider credentials (AWS, GCP, Azure)
    - Cryptocurrency wallet credentials
    - SSH private keys and known_hosts
    Audit all repositories and packages the developer has write access to for malicious commits or published packages. [0b5ff3eb531e1b05]

## Detection ideas
- **Archive inspection rule:** Archives received via messaging/email that contain .git/hooks/* files with executable permissions and non-sample content. [0b5ff3eb531e1b05]
- **Process telemetry:** Git hooks (post-checkout, pre-commit, pre-push) spawning curl/wget with -o flag, followed by chmod +x and background execution (>/dev/null 2>&1 &). ParentImage ending in /git or \git.exe. [0b5ff3eb531e1b05]
- **File system:** Marker files like .git-checker in $TMPDIR or /tmp/ created by Git-related processes. [0b5ff3eb531e1b05]
- **Network:** Connections to Vercel apps, Netlify functions, or similar serverless platforms from Git hook processes or shell children of Git, especially to endpoints with /api/<letter> patterns. [0b5ff3eb531e1b05]
- **Git hook content:** YARA rule for hooks containing (uname -s) AND (curl OR wget) AND (chmod +x) AND (>/dev/null 2>&1 &) AND (exit 0). [0b5ff3eb531e1b05]

## Response checks
- Train developers to inspect archives before extraction using `tar -tzf`, `unzip -l`, or similar safe listing commands. Any archive containing a .git directory should be treated as suspicious.
- Disable Git hooks during untrusted repository operations using `git -c core.hooksPath=/dev/null <command>` or by deleting .git/hooks before any Git operation.
- Rotate all credentials accessible from a compromised developer environment, not just the credentials you find evidence of theft for. Assume lateral credential access.
- Audit all repositories and published packages the developer has write access to for malicious commits or package publishes during the exposure window.
- Report fake recruiter profiles to the platform (LinkedIn, Telegram) and share IOCs with peer organizations.

## Pitfalls
- The second-stage payload is not included in the archive; you cannot fully scope impact from the archive alone. You must either sandbox the hook execution in an isolated environment, or rely on prior reporting for payload capabilities. [0b5ff3eb531e1b05]
- Extracting the archive before inspecting it can trigger execution if the developer's default file manager or IDE automatically opens the repository and triggers a Git operation. Always inspect archives with command-line tools before opening them. [0b5ff3eb531e1b05]
- Git GUI tools (VS Code, GitHub Desktop, GitKraken) automatically execute post-checkout hooks when the user switches branches, even without running `git checkout` from the command line. Developers who think they are "just browsing" the repository are still at risk. [0b5ff3eb531e1b05]
- Legitimate automation scripts that download from Vercel or use uname detection can false-positive on YARA and process-telemetry rules. Baseline your environment's legitimate Git hooks (if any) before deploying detections. [0b5ff3eb531e1b05]
- The marker file (.git-checker in $TMPDIR) is a tracking/reinfection-prevention mechanism, not a primary payload. Its presence indicates execution occurred, but absence does not prove safety. [0b5ff3eb531e1b05]
- Recruiter profiles can be sophisticated (established accounts, plausible employment history, connections to real employees). Do not rely on profile reputation alone; focus on the technical artifacts. [0b5ff3eb531e1b05]

## Open questions
- What does the second-stage run-command.sh payload actually do? The card author did not fetch it; prior Contagious Interview reporting mentions credential theft, browser data exfiltration, crypto wallet theft, and backdoor installation, but specifics for this sample are unknown. [0b5ff3eb531e1b05]
- What is the significance of the marker file content '213515'? Is this a campaign ID, victim tracking number, or configuration value? [0b5ff3eb531e1b05]
- How common is the .git/hooks delivery vs .githooks/pre-commit variant? Does hook location indicate different operator or just technique evolution? [0b5ff3eb531e1b05]
- What verification did the author do on the recruiter profile? Account age, connection history, company verification details are not provided. [0b5ff3eb531e1b05]
- Are there other Vercel apps with similar naming patterns (zenithflow-*) that can be clustered? [0b5ff3eb531e1b05]
- What is the timeline between OpenSourceMalware May report and this incident? The author says 'researchers have been tracking for a while' but doesn't date the attempt. [0b5ff3eb531e1b05]

## Sources
- 0b5ff3eb531e1b05-threat: https://medium.com/@khanhuzaifa207/a-job-offer-on-linkedin-came-with-malware-in-a-git-hook-0296050f5c4a?source=rss------malware-5