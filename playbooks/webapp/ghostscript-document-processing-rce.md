---
agent: webapp
version: 1
updated: '2026-12-15'
last_confirmed: '2026-12-15'
sources: 1
claims: 90
single_source_claims: 47
uncited_claims: 43
confidence: low
from_proposal: 20261201-105310.json
---

# Ghostscript Document Processing RCE via Image Libraries

Common image processing libraries (ImageMagick, Pillow, libvips, Qt plugins) silently delegate PostScript, EPS, and certain PDF content to Ghostscript for rendering, even when files have innocuous extensions like .png or .jpg. When Ghostscript vulnerabilities exist (sandbox escapes, memory corruption), attackers can achieve remote code execution through routine features like document upload, thumbnail generation, print queues, and email attachment previews. This playbook covers identifying indirect Ghostscript attack surfaces and testing for exploitation through unauthenticated and authenticated paths.

## When this applies

- File upload features accepting images, documents, or mixed formats
- Thumbnail generation and image preview systems
- Document conversion and format transformation features
- Print queues and print-to-PDF services
- Email systems with attachment preview or inline rendering
- CMS platforms with media library features (WordPress, Drupal, etc.)
- Form builders with file upload capabilities
- Any application processing user-submitted files server-side through image libraries

## Triage signals

- Features that generate thumbnails, previews, or perform image transformations
- Document upload endpoints accepting multiple file types
- Print functionality processing PostScript or PDF
- Email attachment previewing or inline display
- Server-side image cropping, resizing, or format conversion
- Applications using ImageMagick, Pillow, libvips, or Qt image plugins
- Error messages revealing Ghostscript in stack traces
- Unusually long processing times for certain file types
- Known Ghostscript CVEs affecting target platform (CVE-2026-125396, etc.)

## Investigation path

### Enumerate image processing libraries

1. **Identify server-side image processing** → Upload test image and observe server behavior *(via upload feature with benign image file)* → Check response times, error messages, and generated output for signs of server-side processing [a3c63e958cb92eef-webapp]
2. **Check for ImageMagick delegation** → Review ImageMagick policy.xml if accessible or test file type handling *(via file type variation testing)* → ImageMagick delegates PS, EPS, PDF to Ghostscript by default unless explicitly disabled [a3c63e958cb92eef-webapp]
3. **Test indirect Ghostscript invocation** → Upload PostScript (.ps) or EPS (.eps) file renamed to .png or .jpg *(via file upload with extension masquerading)* → If server processes the file, it's passing content to Ghostscript regardless of extension [a3c63e958cb92eef-webapp]
4. **Document library fingerprints** → Look for version strings in HTTP headers, error messages, or public documentation *(via error triggering and header inspection)* → Identify ImageMagick, Pillow, libvips, Qt versions and cross-reference with Ghostscript usage patterns [a3c63e958cb92eef-webapp]

### Test file type masquerading

1. **Create PostScript with image extension** → Craft valid PostScript file beginning with `%!PS` magic bytes *(via text editor or PS generator)* → Save file with .png, .jpg, or .pdf extension [a3c63e958cb92eef-webapp]
2. **Upload through available features** → Submit file through upload, profile picture, document conversion, or any file acceptance point *(via web forms or API endpoints)* → Observe if file is processed rather than rejected [a3c63e958cb92eef-webapp]
3. **Check for Ghostscript processing** → Look for signs of PostScript interpretation: generated thumbnails, format conversion, or specific error patterns *(via response analysis and output inspection)* → If file is successfully processed, Ghostscript was invoked [a3c63e958cb92eef-webapp]
4. **Test EPS within other formats** → Embed EPS content within multi-format files (PDF with embedded EPS, etc.) *(via file format manipulation)* → Check if libraries extract and process embedded PostScript [a3c63e958cb92eef-webapp]

### Test print queue exploitation

1. **Enumerate print functionality** → Identify print-to-PDF, network printing, or document printing features *(via feature enumeration)* → Check if features accept PostScript or PDF input [a3c63e958cb92eef-webapp]
2. **Test unauthenticated print access** → Attempt print job submission without authentication *(via direct endpoint access or public print queues)* → Debian 13 shared queues and similar may accept anonymous PostScript jobs [a3c63e958cb92eef-webapp]
3. **Submit crafted PostScript to print queue** → Send malicious PostScript as print job *(via print submission interface)* → If Ghostscript processes unauthenticated jobs, RCE may occur without credentials [a3c63e958cb92eef-webapp]

### Test email attachment vectors

1. **Identify email preview features** → Send test email with image attachment to target system *(via email to system addresses)* → Check if attachments are previewed or thumbnailed server-side [a3c63e958cb92eef-webapp]
2. **Test PostScript attachment processing** → Send email with .ps or .eps attachment, or image-extension file containing PostScript *(via email with crafted attachment)* → If webmail generates preview on message open, Ghostscript may be invoked [a3c63e958cb92eef-webapp]
3. **Document trigger conditions** → Test whether processing occurs on message open, preview pane display, or manual preview action *(via behavioral testing)* → Roundcube triggered processing on message open in one case [a3c63e958cb92eef-webapp]

### Test WordPress and plugin upload paths

1. **Check WordPress role requirements** → Determine minimum role for media upload *(via WordPress role documentation and testing)* → WordPress Core requires Author role or higher for media library access [a3c63e958cb92eef-webapp]
2. **Enumerate plugin upload endpoints** → Search for form builder and page builder plugins with public upload forms *(via plugin enumeration and feature inspection)* → Forminator and Essential Addons for Elementor provided public upload endpoints in one case [a3c63e958cb92eef-webapp]
3. **Test plugin upload with crafted files** → Submit PostScript masquerading as image to plugin upload forms *(via plugin upload features)* → Public endpoints may process files without authentication [a3c63e958cb92eef-webapp]

### Craft Ghostscript exploit

1. **Identify target Ghostscript version** → Check Linux distribution package repositories or error messages for version info *(via package manager queries or error triggering)* → Debian, Amazon Linux, SUSE, openSUSE may ship vulnerable versions [a3c63e958cb92eef-webapp]
2. **Research applicable CVEs** → Search for Ghostscript sandbox escapes and RCE vulnerabilities affecting identified version *(via CVE databases and security advisories)* → CVE-2026-125396 (use-after-free in font loading) is recent example [a3c63e958cb92eef-webapp]
3. **Reverse engineer Ghostscript internals** → Study Ghostscript source code for font loading, sandbox checks, and memory management *(via source code analysis)* → Understand how to trigger vulnerability and bypass -dSAFER sandbox [a3c63e958cb92eef-webapp]
4. **Craft exploit document** → Create PostScript file exploiting identified vulnerability *(via exploit development)* → Document should disable -dSAFER and execute arbitrary commands [a3c63e958cb92eef-webapp]
5. **Test exploit delivery** → Submit crafted document through identified upload paths *(via file upload features)* → Verify command execution on server [a3c63e958cb92eef-webapp]

### Assess patch status and attack surface

1. **Query distribution package repositories** → Check if target distributions have patched Ghostscript *(via apt, yum, zypper package queries)* → Several distributions may have pending fixes [a3c63e958cb92eef-webapp]
2. **Check for bundled Ghostscript** → Determine if application bundles Ghostscript in containers or vendor directories *(via filesystem inspection if accessible)* → Bundled copies won't receive host OS updates [a3c63e958cb92eef-webapp]
3. **Document authentication requirements** → List which attack paths require authentication vs. anonymous access *(via testing results compilation)* → Prioritize unauthenticated vectors in report [a3c63e958cb92eef-webapp]

## Common vulnerable patterns

- **Extension-based validation only**: Application checks file extension but not content, allowing PostScript with .png extension [a3c63e958cb92eef-webapp]
- **Blanket library delegation**: ImageMagick, Pillow, libvips delegate PS/EPS/PDF to Ghostscript without validation [a3c63e958cb92eef-webapp]
- **Unauthenticated processing**: Print queues, public forms, email previews process files without authentication [a3c63e958cb92eef-webapp]
- **Bundled Ghostscript**: Containerized applications with vendored Ghostscript don't receive OS security updates [a3c63e958cb92eef-webapp]

## Proof of impact

- **Command execution**: Demonstrate arbitrary command execution on server (whoami, id, hostname)
- **File system access**: Show ability to read server configuration files or write new files
- **Network access**: Prove server can make outbound connections to attacker infrastructure
- **User context**: Document which user account runs the vulnerable process (often low-privilege rendering user)
- **Multiple vectors**: List all unauthenticated and authenticated paths that trigger the vulnerability
- **Patch status**: Confirm whether target distribution has applied fixes or remains vulnerable

## Detection ideas

- Monitor for PostScript/EPS magic bytes (`%!PS`, `%!EPS`) in files with image extensions (.png, .jpg, .gif)
- Alert on Ghostscript processes spawning shells or making unexpected system calls
- Enforce AppArmor or SELinux profiles restricting Ghostscript to rendering operations only
- Log all file processing that invokes Ghostscript with source endpoint and authenticated user
- Detect sequential file uploads with varying extensions but similar content patterns
- Monitor for unusually long Ghostscript processing times suggesting exploit attempts
- Flag PostScript content in public upload forms, print queues, and email attachment processing

## Pitfalls

- Not all image processing triggers Ghostscript; test multiple features and file types
- File content validation may occur at multiple layers; successful upload doesn't guarantee processing
- Exploit development for memory corruption vulnerabilities requires significant reverse engineering skill
- AppArmor/SELinux profiles may prevent exploitation even if Ghostscript is vulnerable; test with and without MAC systems
- Bundled Ghostscript versions may differ from host OS version; check application-specific dependencies
- Some Ghostscript CVEs require specific command-line options or configuration; research exploitation prerequisites
- Testing with live exploits on production systems may violate program rules; use proof-of-concept commands only

## Related techniques

- ImageTragick (ImageMagick vulnerabilities)
- XXE via SVG uploads
- PDF parsing vulnerabilities
- Server-side template injection
- File upload bypass techniques
- MIME type confusion

## Takeaways

- On file upload features, test whether image libraries pass PostScript or EPS content to Ghostscript by renaming .ps or .eps files to .png, .jpg, or .pdf and observing server-side processing behavior [a3c63e958cb92eef-webapp]
- When testing document processing, check thumbnail generation, preview, cropping, and format conversion features—these often trigger indirect calls to Ghostscript through ImageMagick, Pillow, libvips, or Qt plugins [a3c63e958cb92eef-webapp]
- On print functionality, test whether anonymous or unauthenticated print jobs are accepted and whether they process PostScript content, as shared print queues may invoke Ghostscript without authentication [a3c63e958cb92eef-webapp]
- On webmail applications, test whether viewing or previewing email attachments triggers server-side rendering that could invoke vulnerable interpreters like Ghostscript [a3c63e958cb92eef-webapp]
- When a vulnerability is in a commonly bundled library or interpreter, check whether the application uses a containerized or bundled version that won't be updated by host OS patches—this extends the exposure window [a3c63e958cb92eef-webapp]
- On WordPress sites, check upload capabilities for Author role and above, and audit installed plugins (especially form builders like Forminator and page builders like Elementor) for public upload endpoints that may process files through vulnerable libraries [a3c63e958cb92eef-webapp]
- Look for file type validation that only checks extensions or MIME types rather than actual content, as this allows smuggling PostScript/EPS inside files named as common image formats [a3c63e958cb92eef-webapp]
- When auditing for Ghostscript vulnerabilities, prioritize code paths involving font loading, embedded resources, and sandbox enforcement mechanisms—these are historically rich vulnerability areas [a3c63e958cb92eef-webapp]
- Before content reaches Ghostscript, inspect uploaded files claiming to be images for PostScript/EPS magic bytes (%!PS, %!EPS) in the first 512 bytes as a pre-processing detection layer [a3c63e958cb92eef-webapp]

## Real-world cases

- CVE-2026-125396 Ghostscript RCE: Use-after-free in font loading code allowed crafted documents to disable -dSAFER sandbox and execute commands. pwn.ai achieved RCE through approximately ten applications including WordPress (Author+), Roundcube (unauthenticated via email attachment on message open), Debian 13 shared print queues (anonymous), and WordPress plugins Forminator and Essential Addons for Elementor (public upload forms). ImageMagick, Pillow, libvips, and Qt plugins all passed PS/EPS to Ghostscript. Several distributions (Debian, Amazon Linux, SUSE, openSUSE) had pending fixes. Containerized Ghostscript copies not updated by host patches. [a3c63e958cb92eef-webapp]
- Google services fixed Ghostscript-related vulnerability after pwn.ai disclosure [a3c63e958cb92eef-webapp]
- Dropbox had separate Ghostscript bug discovered during pwn.ai research [a3c63e958cb92eef-webapp]

## Open questions

- What is the technical detail of the use-after-free in font loading that allows disabling -dSAFER checks? [a3c63e958cb92eef-webapp]
- Which specific endpoints and parameters in the ten tested applications were used to deliver the crafted files? [a3c63e958cb92eef-webapp]
- What are the separate Ghostscript bugs found at Dropbox and other unnamed services? [a3c63e958cb92eef-webapp]
- Did Red Hat, Rocky Linux, AlmaLinux, Oracle Linux, or stable Fedora patch the vulnerability? [a3c63e958cb92eef-webapp]
- What does the full proof-of-concept exploit code look like beyond the published memory trick? [a3c63e958cb92eef-webapp]
- How can containerized applications be automatically checked for bundled vulnerable Ghostscript versions? [a3c63e958cb92eef-webapp]

## Sources

- [a3c63e958cb92eef-webapp](https://thehackernews.com/2026/11/researchers-demonstrate-ghostscript.html)