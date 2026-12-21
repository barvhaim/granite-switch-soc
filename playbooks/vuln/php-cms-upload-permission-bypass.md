---
agent: vuln
version: 1
updated: '2026-12-15'
last_confirmed: '2026-12-15'
sources: 1
claims: 60
single_source_claims: 26
uncited_claims: 34
confidence: low
from_proposal: 20261122-080920.json
---

# PHP CMS File Upload: Client-Controlled Permission Checks and Path Traversal

## When it applies
- Auditing PHP-based CMS, blog platforms, or web applications with file upload functionality
- Investigating upload endpoints that accept path parameters (destination, uploadPath, currentpath) in POST requests
- Reviewing authentication/authorization logic in administrative file management interfaces
- Testing upload handlers where permission checks appear to rely on request parameters rather than server-side session state

## Root cause pattern
Two related vulnerabilities combine to enable unauthenticated remote code execution:

1. **Client-controlled permission checks**: Upload endpoints accept a parameter (often in POST body or as a hidden form field) that controls whether authentication/authorization checks are enforced. When this parameter is omitted, manipulated, or set to a permissive value, the endpoint allows unauthenticated access.

2. **Insufficient path validation in upload handlers**: File path parameters (like `currentpath`, `uploadPath`, `destination`) are not validated against a whitelist of allowed directories. Path traversal sequences (`../`, `..\`) or absolute paths allow writing files to arbitrary server locations, including web-accessible directories where uploaded code can be executed.

The combination turns file upload into unauthenticated RCE: bypass authentication via client-controlled parameter → upload web shell to arbitrary path via path traversal → execute uploaded code. [bdc450f090336ef0-vuln]

## Investigation path

### Finding client-controlled permission checks
1. **Enumerate file upload endpoints**: Find all upload handlers in the application by grepping for file upload processing code (`$_FILES`, `move_uploaded_file`, file write operations) and mapping them to HTTP endpoints. [bdc450f090336ef0-vuln]
2. **Trace authentication/authorization checks**: For each upload endpoint, follow the code path from request receipt to the actual file write. Identify where permission checks occur. [bdc450f090336ef0-vuln]
3. **Check for client-controlled security parameters**: Look for POST/GET parameters, cookies, or headers that influence whether security checks run. Common patterns:
   - Parameters named `permission`, `auth`, `authorized`, `admin`, `role`, `bypass`, `check`
   - Boolean flags that enable/disable validation
   - Hidden form fields that gate security logic
   - Cookie values that control authentication state without server-side session validation [bdc450f090336ef0-vuln]
4. **Test parameter manipulation**: Remove, modify, or add security-related parameters in upload requests and observe whether authentication/authorization is bypassed. [bdc450f090336ef0-vuln]

### Finding path traversal in upload handlers
1. **Identify path parameters**: Find all request parameters used to construct file paths in upload handlers: `currentpath`, `uploadPath`, `destination`, `targetDir`, `savePath`, etc. [bdc450f090336ef0-vuln]
2. **Check path validation logic**: Review how these parameters are validated before being used in file operations. Look for:
   - Missing validation entirely
   - Blacklist-based filtering (blocking only certain sequences like `../`)
   - Validation after path construction rather than before
   - URL-decoding issues that allow encoded traversal sequences [bdc450f090336ef0-vuln]
3. **Test traversal sequences**: Submit upload requests with path parameters containing:
   - `../` and `..\` (plain and URL-encoded)
   - Absolute paths (`/var/www/html/`)
   - Mixed encodings (`..%2f`, `%2e%2e/`)
   - Double-encoded sequences (`%252e%252e%252f`) [bdc450f090336ef0-vuln]
4. **Verify file placement**: Confirm that uploaded files actually appear in the traversed location (web root, public directories, executable paths) and can be accessed/executed. [bdc450f090336ef0-vuln]

### Testing the combined chain
1. **Craft unauthenticated upload request**: Combine the permission bypass parameter manipulation with path traversal in a single POST request. [bdc450f090336ef0-vuln]
2. **Upload web shell**: Send a PHP web shell (or other executable code) with a path parameter that places it in a web-accessible directory. [bdc450f090336ef0-vuln]
3. **Execute uploaded code**: Request the uploaded file's URL and confirm code execution (command output, reverse shell connection, file creation). [bdc450f090336ef0-vuln]

### Additional vulnerability surfaces
1. **Test cookie-based rate limiting**: If the application implements login lockout/brute-force protection, check whether rate limit counters are stored in cookies rather than server-side. Test omitting or resetting cookies to bypass rate limits. [bdc450f090336ef0-vuln]
2. **Check for reflected XSS in adjacent endpoints**: Input reflection in the same application (especially in index.php or error pages) may provide additional attack vectors. [bdc450f090336ef0-vuln]

## Variant hypotheses
- **Other upload endpoints in the same application**: If one upload handler has client-controlled permission checks, check all file management endpoints in the same codebase: image upload, document upload, theme/plugin upload, backup restore. They likely share the same flawed pattern. [bdc450f090336ef0-vuln]
- **Sibling applications from the same developer**: Developers often reuse authentication patterns across multiple projects. If WidzialniCMS has this vulnerability, check the developer's other PHP applications.
- **Other PHP CMS with administrative file managers**: Grep for `$_POST['permission']`, `$_POST['auth']`, `$_GET['bypass']`, or similar patterns in administrative upload code. This is a common PHP development anti-pattern.
- **Path validation patterns**: When one endpoint validates paths incorrectly, check all file operation endpoints: download, delete, move, copy, include. Path handling bugs often cluster.
- **Cookie-based security controls**: If rate limiting uses cookies, check for other cookie-based security mechanisms (session fixation, CSRF tokens stored client-side, permission flags in cookies).

## Exploitation
CVE-2026-110468 and CVE-2026-110469 achieve unauthenticated RCE through:
1. POST to `/panel/controllers/save_photo.php` or `/panel/upload.php` with manipulated permission parameter (allowing unauthenticated access)
2. Include path traversal in `currentpath` or `uploadPath` parameter: `../../../var/www/html/shell.php`
3. Upload PHP web shell in request body
4. Access `http://target/shell.php` to execute commands

No authentication required; works from any network position that can reach the web server. [bdc450f090336ef0-vuln]

## Detection ideas
- **Monitor for file uploads from unauthenticated sessions**: Alert on POST requests to upload endpoints (save_photo.php, upload.php, /admin/upload, /panel/upload) where no valid session cookie or authentication header is present. [bdc450f090336ef0-vuln]
- **Detect path traversal in upload requests**: Flag upload requests where path parameters contain traversal sequences (`../`, `..\`, `%2e%2e`, absolute paths starting with `/` or `C:\`). [bdc450f090336ef0-vuln]
- **Alert on suspicious filenames and extensions**: Monitor for uploaded files with executable extensions (.php, .phtml, .php5, .asp, .aspx, .jsp) appearing in unexpected locations (web root, public directories, outside designated upload folders). [bdc450f090336ef0-vuln]
- **Track rapid login attempts with missing cookies**: For cookie-based rate limiting bypass (CVE-2026-112205), alert on rapid successive login attempts to admin panels where `login_count` and `login_timeout` cookies are absent. [bdc450f090336ef0-vuln]
- **Correlate successful uploads with subsequent requests**: Flag sequences where an upload succeeds followed by HTTP requests to the uploaded file path within seconds (indicating shell execution). [bdc450f090336ef0-vuln]

## Pitfalls
- **Don't assume admin context provides sufficient trust**: Even if an upload endpoint is in `/panel/` or `/admin/`, test whether authentication is actually enforced server-side or just assumed from the URL path. [bdc450f090336ef0-vuln]
- **Client-side security controls are not security controls**: Any permission check that reads from client-controllable sources (request body, cookies, hidden fields) can be bypassed. Always verify checks happen server-side using session state.
- **Blacklist-based path filtering is insufficient**: Blocking `../` doesn't prevent encoded variants, absolute paths, or OS-specific separators. Use whitelist validation and canonicalize paths before checking containment.
- **Cookie-based rate limiting is fundamentally broken**: Rate limit counters must be stored server-side. Cookie-based counters can be reset by clearing cookies or making requests without them. [bdc450f090336ef0-vuln]

## Takeaways
- When auditing file upload endpoints, always check if permission/authentication checks rely on client-controlled parameters (request body, cookies, headers) rather than server-side session state. This is a high-signal bug pattern in PHP applications. [bdc450f090336ef0-vuln]
- In PHP upload handlers, grep for `$_POST` or `$_GET` parameters used in file paths (like currentpath, uploadPath, destination) and verify they're validated against a whitelist of allowed directories, not just blacklisted sequences. [bdc450f090336ef0-vuln]
- To find variants of path traversal bugs in upload endpoints, audit all file upload endpoints in the same codebase for similar parameter handling patterns—if one endpoint has the flaw, siblings likely do too. [bdc450f090336ef0-vuln]
- Client-side security controls (cookies for rate limiting, hidden form fields for permissions) are a high-signal bug pattern in legacy PHP applications. Search for authentication/authorization logic that reads from user-controllable sources. [bdc450f090336ef0-vuln]
- Cookie-based rate limiting is fundamentally broken; when you see login lockout mechanisms, test whether the counter persists server-side or can be reset by clearing cookies. This is a common PHP development anti-pattern. [bdc450f090336ef0-vuln]

## Open questions
- What was the specific permission check parameter name and value used to bypass authentication in CVE-2026-110468/110469?
- What file extensions and content-type validation (if any) existed in the upload handlers?
- Were there additional checks beyond the client-controlled parameter that could be bypassed?
- How was the reflected XSS in index.php exploitable—which parameter and what context?
- Were any of these vulnerabilities exploited in the wild before disclosure?
- What is the deployment footprint of WidzialniCMS—how many installations are potentially vulnerable?

## Sources
- bdc450f090336ef0-vuln: https://cert.pl/en/posts/2026/11/CVE-2026-110468/ (WidzialniCMS CVE-2026-110468, CVE-2026-110469: client-controlled permission check bypass + path traversal in save_photo.php and upload.php → unauthenticated RCE; CVE-2026-112205: cookie-based rate limiting bypass; reflected XSS in index.php)
