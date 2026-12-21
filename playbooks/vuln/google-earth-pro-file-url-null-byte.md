---
agent: vuln
version: 1
updated: '2026-12-15'
last_confirmed: '2026-12-15'
sources: 1
claims: 46
single_source_claims: 19
uncited_claims: 27
confidence: low
from_proposal: 20261128-080619.json
---

# Google Earth Pro Desktop File URL Access via Null Byte Injection

## When it applies
- Auditing desktop applications with embedded browsers (CEF, Electron, WebView) that render user-controlled content
- Reviewing applications that accept HTML or URLs in user-editable fields (pins, bookmarks, notes, annotations)
- Testing file:// scheme access restrictions in native applications
- Investigating arbitrary local file read vulnerabilities in desktop software

## Root cause in one sentence
Google Earth Pro Desktop for macOS allowed arbitrary local file reads through hyperlinks in custom pins by using file:// URLs with null byte injection (file:///path%00.html) to bypass file extension validation in the embedded browser component. [13dc987d3a7bd666-vuln]

## How it was found
Manual testing of Google Earth Pro's pin creation feature, specifically testing HTML <a> tags with file:// URLs and null byte payloads. [13dc987d3a7bd666-vuln]

## Trust boundaries
- **User content → embedded browser**: User-editable fields (pin descriptions, notes) containing HTML/URLs should not allow file:// scheme access or should restrict it to safe resources
- **File path validation → file access**: Null byte injection bypasses C-style string validation that checks file extensions before the actual file is accessed [13dc987d3a7bd666-vuln]

## Investigation path
1. **Identify user-controllable HTML/URL fields**: Map all application features that accept user input and render it in an embedded browser context: pins, bookmarks, annotations, notes, comments, descriptions. [13dc987d3a7bd666-vuln]
2. **Test file:// scheme access**: For each field, create entries with file:// URLs pointing to local files (file:///etc/passwd, file:///Users/username/.ssh/id_rsa). Check if the embedded browser renders or downloads the files. [13dc987d3a7bd666-vuln]
3. **Test null byte injection for extension bypass**: If direct file:// access is blocked, test null byte payloads: file:///sensitive/path%00.html, file:///sensitive/path%00.htm, file:///sensitive/path%00.xml. The pattern exploits C-style string termination where validation checks the extension after %00 but file access uses the path before %00. [13dc987d3a7bd666-vuln]
4. **Enumerate sensitive file targets**: Within user permissions, identify high-value files:
   - Credentials: ~/.ssh/id_rsa, ~/.aws/credentials, ~/.docker/config.json
   - Browser sessions: ~/Library/Application Support/Google/Chrome/Default/Cookies (macOS), %APPDATA%\\Google\\Chrome\\User Data\\Default\\Cookies (Windows)
   - Application configs: ~/.bashrc, ~/.zshrc, application-specific config files
   - Other sensitive data: ~/Documents/*, ~/Desktop/*, mounted network shares [13dc987d3a7bd666-vuln]
5. **Test on other platforms**: If vulnerability exists on one OS (macOS), test on others (Windows, Linux) as underlying browser component may be shared. [13dc987d3a7bd666-vuln]
6. **Check for other user content fields**: Beyond the initial discovery point (pins), test all similar features that might use the same rendering code path. [13dc987d3a7bd666-vuln]

## Variant hypotheses
- **Other user content fields in the same application**: If pins are vulnerable, check descriptions, KML imports, any field that accepts HTML/URLs and renders in the embedded browser. [13dc987d3a7bd666-vuln]
- **Other embedded browser applications**: Desktop apps using CEF (Chromium Embedded Framework), Electron, or native WebView components may have similar file:// access issues with null byte bypass. Common targets: note-taking apps, communication tools, creative software. [13dc987d3a7bd666-vuln]
- **Other null byte injection contexts**: Beyond file:// URLs, test null bytes in file upload paths, download filename parameters, and any native code that validates file extensions. [13dc987d3a7bd666-vuln]
- **Platform-specific variations**: Test both forward slashes (Unix) and backslashes (Windows) in file paths. Test with %00, \x00, and actual null byte encoding. [13dc987d3a7bd666-vuln]

## Exploitation
**PoC payload**: Create a pin in Google Earth Pro with the following hyperlink:
```
file:///etc/passwd%00.html
```
When clicked, the embedded browser renders /etc/passwd contents. Generalize to any file readable by the user:
```
file:///Users/victim/.ssh/id_rsa%00.html
file:///Users/victim/Documents/sensitive.pdf%00.html
```
[13dc987d3a7bd666-vuln]

**Attack surface**: Requires social engineering to deliver a malicious .kml file or convince victim to create a pin with attacker-supplied content. [13dc987d3a7bd666-vuln]

**Impact**: Arbitrary file read within user permissions. Access to SSH keys, credentials, browser sessions, documents, application configuration files. [13dc987d3a7bd666-vuln]

## Detection ideas
- **Monitor for file:// URL access with null bytes**: Alert on application logs showing file:// scheme usage with %00 in the URL path, especially in user content fields.
- **Behavioral detection**: Track desktop applications accessing sensitive files (SSH keys, credential stores, browser session files) from embedded browser processes or renderers.
- **Content inspection**: Scan saved user content (pins, bookmarks, annotations) for file:// URLs, especially those containing %00 or other encoding anomalies.

## Pitfalls
- **Null byte behavior varies by platform and language**: C-style string termination works in native code (C/C++) but not in memory-safe languages (Python, Go, Rust). The vulnerability requires native code path validation before file access. [13dc987d3a7bd666-vuln]
- **File scheme restrictions vary by browser component**: CEF, Electron, and WebView have different default file:// policies. Test on actual target platform, not just in a web browser.
- **User permission boundaries matter**: Arbitrary file read is limited to files readable by the user running the application. Impact depends on what sensitive data exists within those permissions. [13dc987d3a7bd666-vuln]
- **Social engineering is still required**: Unlike server-side vulnerabilities, desktop app file read requires the victim to open a malicious file or create content with attacker-supplied URLs. Assess likelihood in threat model.

## Code review checklist
When auditing embedded browser applications:
1. Enumerate all user-controllable fields that render in embedded browser contexts
2. Check whether file:// scheme access is allowed or restricted
3. If restricted, verify restriction happens at access time, not just validation time
4. Test null byte injection against any file extension or path validation
5. Verify validation uses safe string APIs (std::string, String classes) not C-style null-terminated strings
6. Check for allow-list validation rather than deny-list for URL schemes
7. Test on all supported platforms (macOS, Windows, Linux)

## Real-world example: Google Earth Pro Desktop (CVE not assigned, closed "Won't Fix")
Google Earth Pro Desktop app for macOS allowed arbitrary local file reads through hyperlinks in custom pins. The app accepted HTML <a> tags in pin descriptions and rendered them in an embedded browser. By using file:///etc/passwd%00.html, the researcher bypassed file access restrictions. The null byte (%00) caused validation logic to see a .html file (safe) while the actual file access read /etc/passwd (sensitive). The vulnerability worked on any file readable by the user running Google Earth Pro. [13dc987d3a7bd666-vuln]

**Initial severity**: P4, escalated to P2 after impact assessment. [13dc987d3a7bd666-vuln]

**Vendor response**: Accepted as P2, ultimately closed "Won't Fix" with no reward. [13dc987d3a7bd666-vuln]

## Takeaways
- When auditing desktop apps with embedded browsers, test all user-controllable HTML/URL fields for file:// scheme access and null byte bypass patterns (%00 before file extensions). [13dc987d3a7bd666-vuln]
- Null byte injection remains effective against native code path validation - look for cases where URLs or file paths pass through C/C++ string handling before reaching web rendering engines. [13dc987d3a7bd666-vuln]
- Desktop applications that render user content (pins, bookmarks, notes) create trust boundary crossings - map all fields that accept URLs or HTML and test scheme restrictions systematically. [13dc987d3a7bd666-vuln]
- The pattern file:///sensitive/path%00.safe_extension is worth testing against any embedded browser that validates file extensions - it exploits the discrepancy between validation logic and actual file access. [13dc987d3a7bd666-vuln]
- Priority escalation from P4 to P2 suggests vendors may initially underestimate impact - arbitrary file read in desktop apps grants access to credentials, SSH keys, browser sessions, and application data within user permissions. Build concrete impact cases. [13dc987d3a7bd666-vuln]
- The validation happens in native code (C/C++ extension checking) but execution happens in the web renderer - actively look for this architectural pattern where validation and execution are in different language contexts. [13dc987d3a7bd666-vuln]

## Open questions
- What is the underlying browser component in Google Earth Pro (Chromium Embedded Framework, WebView, other)?
- Why does the null byte bypass work - is it a C-style string termination issue in native code, or does the browser component itself mishandle null bytes in URLs?
- Are there other input fields in Google Earth Pro (descriptions, KML imports) that accept HTML/URLs and might be vulnerable to the same bypass?
- Does the Windows version of Google Earth Pro have the same vulnerability?
- What is the exact validation logic that the null byte bypasses - extension allowlist, scheme restriction, or MIME type check?
- Why was the vulnerability closed as "Won't Fix" after being accepted as P2?

## Sources
- 13dc987d3a7bd666-vuln: https://omespino.com/write-up-google-vrp-n-a-arbitrary-local-file-read-macos-via-a-tag-and-null-byte-in-google-earth-pro-desktop-app/ (Google Earth Pro Desktop macOS: arbitrary local file read via file:// URLs with null byte injection in pin hyperlinks, P2 "Won't Fix")
