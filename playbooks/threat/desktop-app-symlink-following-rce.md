---
agent: threat
version: 1
updated: '2026-12-15'
last_confirmed: '2026-12-15'
sources: 1
claims: 45
single_source_claims: 20
uncited_claims: 25
confidence: low
from_proposal: 20261118-161920.json
---

# Client-side RCE via symbolic link following in file copy/preview operations (CWE-59)

## When it applies
- Desktop application security reviews where the app processes user-supplied archives (ZIP, TAR, project files) and performs file copy, preview, or export operations.
- Incident response for compromised developer workstations or creative professional systems where desktop software was the entry point.
- Vulnerability research on cross-platform desktop applications (macOS, Linux, Windows) that handle user-controlled file structures.
- Post-exploitation analysis where persistence mechanisms (launch agents, desktop entries, URL handlers) were established without privilege escalation exploits.

## Triage signals
- Desktop application crashes or unexpected behavior after opening project files or archives from untrusted sources. [777d8e27552b949b]
- Malicious launch agents appearing in `~/Library/LaunchAgents/` (macOS) or modified `~/.config/mimeapps.list` and `~/.local/share/applications/*.desktop` files (Linux) without user action. [777d8e27552b949b]
- Application file copy or preview operations that traverse symbolic links to write outside the source directory hierarchy. [777d8e27552b949b]
- ZIP archives containing pre-created directories with predictable names (e.g., `gwd_preview_*`) alongside symbolic links. [777d8e27552b949b]
- HTML or project files with non-rendering markup elements (`<link>` tags) that reference payload files not visible in application UI. [777d8e27552b949b]

## Investigation path
1. **Analyze file copy/preview/export functionality for symlink following behavior.** When investigating potential CWE-59 vulnerabilities, check whether the application's file processing operations follow symbolic links and whether destination paths can be attacker-controlled. Example: Google Web Designer preview function copies all ad source files to `gwd_preview_<parent_directory_name>` and follows symbolic links without validation. [777d8e27552b949b]
2. **Identify platform-specific code execution targets accessible from user context.** Map OS-specific persistence mechanisms that do not require privilege escalation:
   - **macOS:** `~/Library/LaunchAgents/*.plist` files execute at login via launchd. Check `ProgramArguments` for shell command execution.
   - **Linux:** `~/.config/mimeapps.list` and `~/.local/share/applications/*.desktop` allow URL handler override for http/https schemes. Check `Exec=` field for shell execution.
   - **Windows:** Run registry keys, Startup folder, but note symlink creation requires `SeCreateSymbolicLinkPrivilege` (admin by default), making exploitation often impractical.
   [777d8e27552b949b]
3. **Develop brute-force relative path traversal technique with multiple symlinks at different depths (depth0 through depth6+) to handle various extraction locations.** When the attacker cannot predict the exact extraction path (e.g., `~/Downloads` vs `~/Desktop` vs `~/Documents`), create symlinks at multiple traversal depths. Each depth corresponds to a different possible location within the user home directory. Example: `depth0/payload` for extraction at `~/file.zip`, `depth3/payload` for extraction at `~/Documents/projects/file.zip`. [777d8e27552b949b]
4. **Construct malicious archive with HTML or project markup that references all payload copies to trigger symlink following.** Use non-rendering markup elements that are processed by the application but hidden from UI. Example: `<link>` tags in HTML cause Google Web Designer to include files in preview copy operation while hiding references from UI (visible only in code editor). This triggers the symlink following for each depth variant. [777d8e27552b949b]
5. **Pre-create the application's destination directory with attacker-controlled structure.** If the application uses predictable naming for output directories, include a pre-created directory with that name in the malicious archive. When extracted, the app uses the attacker-controlled directory as copy destination, following symlinks to write payloads to target locations across multiple path depths. [777d8e27552b949b]
6. **Test payload delivery on target platforms.** Verify execution:
   - **macOS:** Launch agent executes automatically on next login. Check `~/Library/LaunchAgents/` for malicious plist files; examine Console.app logs for launchd execution.
   - **Linux:** Clicking any http/https URL triggers malicious handler. Check `~/.config/mimeapps.list` for overridden default handlers; test by clicking browser Sign In button or any web link.
   - **Windows:** Note that default symlink creation restrictions make this vector often unexploitable without admin privileges.
   [777d8e27552b949b]
7. **Hunt for archives containing both pre-created output directories AND symbolic links.** Legitimate project files should not contain pre-created application output directories with symlinks. This combination is a strong indicator of malicious intent. [777d8e27552b949b]
8. **Check if operations that process attacker-controlled archives create derivative artifacts with predictable names.** Naming conventions that enable pre-staging of malicious content include version-specific paths, project-name-derived paths, or fixed temporary directory names. These allow attackers to control the destination structure. [777d8e27552b949b]

## Detection ideas
- **File-level detection:** Alert on ZIP archives containing both a predictable output directory (e.g., `gwd_preview_*`, `<app_name>_preview_*`) AND symbolic links. Legitimate projects should not contain pre-created preview/export directories with symlinks. [777d8e27552b949b]
- **macOS endpoint detection:** Alert on creation of `~/Library/LaunchAgents/*.plist` files by processes running as the target application or child processes thereof, especially if the plist contains `ProgramArguments` executing shell commands. [777d8e27552b949b]
- **Linux endpoint detection:** Alert on modifications to `~/.config/mimeapps.list` or creation of `~/.local/share/applications/*.desktop` files by the target application process or children, especially if desktop entry `Exec=` field contains shell execution. [777d8e27552b949b]
- **Generic symlink following detection:** Monitor file copy operations that traverse symlinks to write outside the source directory hierarchy, particularly when destination resolves to sensitive directories like `LaunchAgents`, `.config`, or `.local/share/applications`. [777d8e27552b949b]
- **Filesystem monitoring:** Track symbolic links in application working directories containing upward traversal sequences (`../../../../../`) and alert on file operations following symlinks to write outside app directory hierarchy, especially to autostart locations. [777d8e27552b949b]

## Response checks
- Review and remove malicious persistence mechanisms:
  - **macOS:** Check `~/Library/LaunchAgents/` for unexpected plist files; remove any with suspicious `ProgramArguments`.
  - **Linux:** Review `~/.config/mimeapps.list` for overridden default handlers; check `~/.local/share/applications/` for malicious desktop entries.
- Audit other file processing applications on the system for similar symlink following vulnerabilities.
- If incident involved social engineering (e.g., malicious project file from external source), review email and download logs to identify delivery mechanism.
- Check for other persistence mechanisms that may have been established beyond those documented in the initial compromise (SSH authorized_keys, cron jobs, shell profiles).
- Educate users about risks of opening project files, archives, or templates from untrusted sources.

## Pitfalls
- **Platform default policies matter for real-world exploitability.** Windows symlink creation requires `SeCreateSymbolicLinkPrivilege` (admin by default), making identical code vulnerabilities effectively unexploitable on Windows in many threat scenarios. Prioritize macOS and Linux for this technique. [777d8e27552b949b]
- **Absence of malicious artifacts does not prove non-compromise.** Launch agents and desktop entries can be removed after initial execution establishes other persistence. Look for secondary persistence mechanisms.
- **Vendor may initially reject symlink following as 'intended behavior' or 'requires social engineering'.** Emphasize CWE-59 classification and that arbitrary file write primitives represent impact beyond the social engineering required for initial access. [777d8e27552b949b]
- **Brute-force path traversal requires multiple depth variants.** The maximum practical depth depends on common extraction locations. For macOS, depth6 covers most scenarios; adjust for other platforms or application-specific extraction behaviors. [777d8e27552b949b]
- **Non-rendering markup elements hide malicious references.** HTML `<link>` tags, XML external entities, or similar constructs can trigger file processing without UI visibility. Check application's code view or raw file content, not just rendered output. [777d8e27552b949b]

## Open questions
- What is the prevalence of symlink following vulnerabilities across other creative software categories (video editors, CAD tools, IDEs)?
- Can similar techniques be adapted to target other persistent execution methods like cron jobs, shell profiles (.bashrc, .zshrc), or SSH authorized_keys?
- What specific code changes were implemented in patched versions? Do they validate symlinks, use safe copy APIs, or sanitize destination directories?
- Are there automated tools or scanners that detect CWE-59 vulnerabilities in file processing operations?
- What is the maximum practical path traversal depth needed to cover common extraction locations across different user workflows?

## Sources
- 777d8e27552b949b-threat: https://balintmagyar.com/articles/google-web-designer-symlink-client-side-rce-cve-2025-1079
