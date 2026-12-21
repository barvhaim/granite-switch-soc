---
agent: webapp
version: 8
updated: '2026-12-15'
last_confirmed: '2026-12-15'
sources: 2
claims: 81
single_source_claims: 45
uncited_claims: 36
confidence: low
from_proposal: 20261212-081834.json
---

# Path Traversal and Local File Inclusion (LFI)

Applications with file parameter inputs or document viewing features may allow reading arbitrary system files through path traversal. Combined with unauthenticated admin dashboards discovered via directory enumeration, LFI can escalate to reading sensitive configuration files, environment variables, and credentials on production servers. Also includes write-capable path traversal in upload endpoints that can achieve RCE when files are written to auto-import or auto-load directories.

## When this applies

- Debug panels, status pages, or admin dashboards with file viewing features
- Document management and preview systems
- Applications with `file=`, `path=`, `filename=`, or similar parameters
- Framework status pages (OnContent Debug, FrameworkInfo panels)
- Any feature that displays file contents server-side
- File upload endpoints with user-controlled destination paths or filenames
- Security tools and malware sandboxes with upload/import features
- Applications with auto-import or auto-load directories for modules/plugins

## Triage signals

- URL parameters named `file`, `path`, `document`, `filename`, `template`, `family` (metadata)
- Admin or debug panels accessible without authentication
- Directory paths in URLs like `/admin/`, `/debug/`, `/status/`, `/framework/`
- Error messages revealing absolute file paths on the server
- Framework or status information pages
- Upload endpoints accepting filename or destination path parameters
- Features with YARA rules, signatures, modules, or plugin uploads
- Auto-import directories mentioned in documentation or error messages
- Security/analysis tools with file processing capabilities

## Investigation path

1. **Directory enumeration on main domain** → Brute-force directories filtering for non-standard HTTP responses *(via wfuzz, dirsearch, or similar tools)* → Look for paths that return different status codes than the main domain redirect pattern [4fe37dda091fbccf-webapp]
2. **Discovered admin or debug directories** → Browse to found paths and examine functionality *(via browser or HTTP client)* → Check if dashboards are accessible without authentication and what features they expose [4fe37dda091fbccf-webapp]
3. **Unauthenticated admin dashboard** → Further directory enumeration within discovered path *(via recursive fuzzing)* → Map out all available sub-paths and panels [4fe37dda091fbccf-webapp]
4. **File viewing or status panel features** → Test for file parameter in URL or visible links *(via browser navigation and parameter analysis)* → Look for parameters like `file=/proc/self/environ` or similar system paths [4fe37dda091fbccf-webapp]
5. **File parameter identified** → Test with common LFI payloads *(via manual parameter manipulation)* → Start with `/proc/self/environ`, `/proc/version`, `/etc/passwd`, `/etc/hosts` [4fe37dda091fbccf-webapp]
6. **Confirmed file read capability** → Test for privilege level and accessible paths *(via attempting to read sensitive files)* → Try `/proc/*/fd`, SSH keys, application config files, database credentials [4fe37dda091fbccf-webapp]
7. **Check for multiple backend servers** → Refresh requests multiple times and observe hostname changes *(via response analysis or hostname indicators)* → Hostname changes indicate load-balanced backends, expanding scope of vulnerability [4fe37dda091fbccf-webapp]
8. **Upload endpoint with filename parameter** → Test upload with path traversal sequences in filename *(via file upload with crafted filename like ../../target.yar)* → Check if file lands outside intended upload directory [8b6b689cf6e9fd24-webapp]
9. **Identify auto-import or auto-load directories** → Check application documentation, error messages, or service behavior for directories automatically processed at startup *(via documentation review and service restart observation)* → Common patterns: module loaders, plugin directories, Python `sys.path` entries [8b6b689cf6e9fd24-webapp]
10. **Test write to auto-import directory** → Upload file with path traversal targeting auto-import directory *(via upload endpoint exploitation)* → Trigger service restart if needed to execute planted module [8b6b689cf6e9fd24-webapp]
11. **Verify code execution** → Check for evidence of module import or code execution *(via service logs, HTTP response, or out-of-band callback)* → Planted module in auto-import directory executes at service startup [8b6b689cf6e9fd24-webapp]

## Common vulnerable patterns

- **Unauthenticated debug panels**: Admin dashboards or framework status pages accessible without login [4fe37dda091fbccf-webapp]
- **Direct file parameter**: URL like `?file=/path/to/file` directly reads and displays file content [4fe37dda091fbccf-webapp]
- **Non-standard redirect patterns**: Directories returning different HTTP codes reveal hidden paths during enumeration [4fe37dda091fbccf-webapp]
- **Unsanitized upload filename**: User-supplied filename used in destination path without sanitization [8b6b689cf6e9fd24-webapp]
- **Metadata in path construction**: Application metadata (e.g., YARA family field) concatenated into file paths without validation [8b6b689cf6e9fd24-webapp]
- **Auto-import at startup**: Directories scanned and imported at service startup without signature verification [8b6b689cf6e9fd24-webapp]

## Proof of impact

- **System information disclosure**: Show contents of `/proc/version`, `/proc/self/environ` demonstrating OS and process details [4fe37dda091fbccf-webapp]
- **Multiple server impact**: Document hostname changes on refresh to prove multiple backend servers affected [4fe37dda091fbccf-webapp]
- **Privilege level**: Display effective user running the application (from environment variables) [4fe37dda091fbccf-webapp]
- **Attempted escalation**: Document which sensitive files you tested (SSH keys, logs, app configs) and whether they were accessible or blocked [4fe37dda091fbccf-webapp]
- **Production environment**: Confirm the vulnerability exists on production servers, not just staging [4fe37dda091fbccf-webapp]
- **Write path traversal**: Show file landing outside intended directory by checking filesystem [8b6b689cf6e9fd24-webapp]
- **Code execution**: Demonstrate module import or code execution via service logs, callbacks, or response changes [8b6b689cf6e9fd24-webapp]
- **Privilege escalation**: Document service user account privileges (e.g., 'cape' user, root) for RCE impact assessment [8b6b689cf6e9fd24-webapp]

## Detection ideas

- Monitor for HTTP requests containing file parameters with absolute Unix paths (e.g., `/proc/`, `/etc/`)
- Alert on successful 200 responses from file parameters that return system file patterns (environment variables, version strings)
- Flag unauthenticated access to admin dashboards or debug panels (keywords: 'debug', 'admin', 'dashboard', 'FrameworkInfo')
- Detect sequential requests to common LFI target paths from single source
- Monitor for access to `/proc/*/fd`, `/root/.ssh/`, `/var/log/` from web application processes
- Alert on file upload requests with path traversal sequences (../, ..\) in filename or metadata fields
- Monitor for file writes outside designated upload directories
- Track module imports at service startup for unexpected files in auto-load directories
- Detect service restarts following file uploads, especially with unusual filenames

## Pitfalls

- Not all file reads lead to RCE; document hardening that prevents escalation for accurate severity assessment [4fe37dda091fbccf-webapp]
- Directory enumeration may trigger rate limiting or WAF alerts; use appropriate throttling
- Some programs consider information disclosure alone as too low severity; explicitly ask about escalation before extensive exploitation work [4fe37dda091fbccf-webapp]
- Testing on production servers may expose sensitive data; only read files necessary to prove impact
- Different backend servers may have different file access restrictions; test multiple requests
- Write path traversal: avoid overwriting critical system files; use benign test files
- Auto-import RCE: test on systems within bug bounty scope; coordinate with program for security tool testing [8b6b689cf6e9fd24-webapp]
- Features disabled by default: document that administrators may enable without understanding risks [8b6b689cf6e9fd24-webapp]
- Vendor disclosure failures: document exact commits/versions tested; state untested versions may be vulnerable [8b6b689cf6e9fd24-webapp]

## Related techniques

- Directory traversal (../ sequences to escape web root)
- Arbitrary file download
- XXE for file read
- SSRF to file:// protocol
- Zip slip attacks
- Arbitrary file write to RCE

## Real-world cases

- Google springboard.google.com LFI: Directory enumeration revealed unauthenticated admin dashboard at REDACTED_DIR; further enumeration found ANOTHER_DIR with file parameter allowing LFI. Read `/proc/self/environ` and `/proc/version` as admin user (gxx-xxxx) on multiple production servers. Unable to escalate to RCE due to hardening. $13,337 bounty [4fe37dda091fbccf-webapp]
- CAPEv2 Malware Sandbox (CVE-2026-132225, CVE-2026-132226): Path traversal in yara_uploader endpoint via unsanitized family metadata and in third-party download service via filename parameter. Files written to auto-import directories executed at service startup as cape user, achieving RCE. Exploitable without authentication by default (auth_only = no). CERT Polska disclosure. [8b6b689cf6e9fd24-webapp]

## Takeaways

- When enumerating directories on a domain that returns 302 redirects by default, filter responses by HTTP status code to find paths that behave differently (e.g., non-302 responses)—these may bypass authentication or redirect logic [4fe37dda091fbccf-webapp]
- On finding an auth bypass to a dashboard or admin panel that seems low severity, immediately perform deeper directory enumeration within that path before closing the report—nested functionality may contain higher-severity bugs [4fe37dda091fbccf-webapp]
- When testing file parameters in admin panels or debug interfaces (especially framework/status pages), test with common LFI payloads like `/proc/self/environ` and `/proc/version` to prove impact quickly [4fe37dda091fbccf-webapp]
- If an LFI is confirmed on production servers, document that hostname changes on refresh to demonstrate multiple backend servers are affected, which increases severity [4fe37dda091fbccf-webapp]
- Check 403, 404, 301, and 302 status page responses for directory listing functionality or working subdirectories—error handlers sometimes expose paths that shouldn't be accessible [4fe37dda091fbccf-webapp]
- After finding LFI, systematically attempt escalation by trying to read `/proc/*/fd`, SSH keys, application logs, and configuration files; document what is blocked to show hardening (or lack thereof) [4fe37dda091fbccf-webapp]
- When a bug is initially marked too low for reward, explicitly ask if escalating to demonstrate higher impact (like LFI from auth bypass) would qualify before spending time on deeper exploitation [4fe37dda091fbccf-webapp]
- On file upload endpoints, always test the filename parameter with path traversal sequences (../, absolute paths) even when the upload appears restricted to specific directories—check where the file actually lands on disk [8b6b689cf6e9fd24-webapp]
- When testing security/analysis tools (sandboxes, SIEM, scanners), look for auto-import or auto-load directories where uploaded content could be executed at service restart—these represent high-impact RCE paths [8b6b689cf6e9fd24-webapp]
- Test file upload features in both authenticated and unauthenticated states—many security tools have weak default authentication (auth_only = no) that widens the attack surface [8b6b689cf6e9fd24-webapp]
- On endpoints accepting metadata or configuration alongside uploads (YARA rules, signatures, policies), test whether that metadata is used in path construction without sanitization [8b6b689cf6e9fd24-webapp]
- When a feature is disabled by default (enabled = no), still test it since administrators may enable it without understanding the security implications—document the risk delta [8b6b689cf6e9fd24-webapp]
- If vendor disclosure attempts fail (no response), document the exact commits/versions tested and explicitly state untested versions may also be vulnerable—this protects against incomplete patching assumptions [8b6b689cf6e9fd24-webapp]

## Sources

- [4fe37dda091fbccf-webapp](https://omespino.com/write-up-google-bug-bounty-lfi-on-production-servers-in-redacted-google-com-13337-usd/)
- [8b6b689cf6e9fd24-webapp](https://cert.pl/en/posts/2026/12/CVE-2026-132225/)
