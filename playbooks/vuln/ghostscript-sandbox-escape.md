---
agent: vuln
version: 1
updated: '2026-12-15'
last_confirmed: '2026-12-15'
sources: 1
claims: 54
single_source_claims: 27
uncited_claims: 27
confidence: low
from_proposal: 20261204-082832.json
---

# Ghostscript Sandbox Escapes via Parser Memory Corruption

## When it applies
- Auditing document processing pipelines that use Ghostscript (ImageMagick, Pillow, libvips, Qt, LibreOffice)
- Investigating RCE vulnerabilities in services that render PostScript, EPS, or PDF files
- Reviewing sandbox implementations that rely on interpreter-level security flags
- Hunting variants after Ghostscript CVEs affecting parser code (font loaders, resource handlers, format decoders)

## Root cause pattern
Ghostscript sandbox escapes typically combine:
1. **Memory corruption primitive** in a parser (use-after-free, buffer overflow, type confusion) triggered by crafted input
2. **Sandbox flag manipulation** using the corruption primitive to disable `-dSAFER` or similar security controls
3. **Command execution** via PostScript operators that are normally blocked by the sandbox but become available after the flag is flipped

The critical insight: Ghostscript's sandbox is enforced by **mutable interpreter state** (flags, dictionaries) rather than external process isolation. If a memory corruption bug can reach and modify those flags, the sandbox becomes bypassable from within. [a3c63e958cb92eef-vuln]

## Investigation path

### Finding sandbox-bypassable memory corruption
1. **Identify parsers that handle attacker-controlled data**: Font loaders, image decoders, resource handlers, format-specific parsers (PostScript, EPS, PDF), color profile handlers. These run early in document processing before any sandbox checks on operations. [a3c63e958cb92eef-vuln]

2. **Grep for 'ancient code' or legacy compatibility layers**: Developers often know these areas are risky but delay refactoring due to complexity. Commit messages mentioning 'legacy', 'old', 'compatibility', or 'TODO: refactor' are high-value targets. The CVE-2026-125396 developer described the vulnerable code as "an ancient piece of code well known to be a vulnerability, but difficult to eradicate." [a3c63e958cb92eef-vuln]

3. **Audit use-after-free patterns in complex operations**: Look for raw pointers held across callbacks, state transitions during rendering, or resource cleanup. Font loading is particularly complex because it involves:
   - Parsing font data from untrusted input
   - Allocating and registering font structures
   - Multiple phases (load → parse → register → render)
   - Callbacks and cleanup handlers [a3c63e958cb92eef-vuln]

4. **Check where security flags are stored**: Grep for `-dSAFER` implementation in the codebase. Identify the memory location (global, per-interpreter state, dictionary entry) and ask: can a memory corruption primitive reach it? [a3c63e958cb92eef-vuln]

5. **Test with crafted PostScript/EPS files**: For font loading bugs, craft files with unusual font structures:
   - Extremely long font names or glyph names
   - Deeply nested font dictionaries
   - Font references that create circular dependencies
   - Fonts with malformed or missing required fields [a3c63e958cb92eef-vuln]

6. **Example from CVE-2026-125396**: Use-after-free in font loading code could be exploited to modify internal interpreter state, specifically to disable `-dSAFER`. PoC demonstrated memory manipulation by changing and restoring values, then escalated to command execution. [a3c63e958cb92eef-vuln]

### Tracing exploitation through libraries
1. **Map which libraries delegate to Ghostscript**: ImageMagick, Pillow, libvips, Qt plugins, LibreOffice, CUPS printing system, preview/thumbnail generators. Many invoke Ghostscript based on file magic bytes, not filename extension. [a3c63e958cb92eef-vuln]

2. **Check for content-type validation gaps**: Libraries often pass content to Ghostscript based on magic bytes. A file claiming to be PNG but containing PostScript will still reach the vulnerable parser. Test by renaming `.ps`/`.eps` files to `.png`, `.jpg`, `.pdf` and submitting through upload features. [a3c63e958cb92eef-vuln]

3. **Identify unauthenticated entry points**:
   - Anonymous print queues (CUPS, network printers)
   - Webmail attachment preview (triggered on message open, not download)
   - Public WordPress plugin upload forms (Forminator, Essential Addons for Elementor)
   - Thumbnail generation in file managers
   - Document preview in content management systems [a3c63e958cb92eef-vuln]

4. **Example attack paths from CVE-2026-125396**:
   - WordPress (Author role) file upload → thumbnail generation → Ghostscript → RCE
   - Roundcube webmail email attachment → preview on open → RCE
   - Anonymous print job submission → CUPS → Ghostscript → RCE
   - WordPress plugins (Forminator, Essential Addons) public upload forms → RCE [a3c63e958cb92eef-vuln]

### Assessing patch coverage
1. **Check distribution package status**: Ghostscript updates may not reach all systems. Verify which distributions have patched versions available and when they were released. [a3c63e958cb92eef-vuln]

2. **Identify container bundling**: Applications that bundle Ghostscript in Docker images won't receive OS-level patches. Search for Dockerfile lines installing Ghostscript or vendored copies in application directories. [a3c63e958cb92eef-vuln]

3. **Test mitigation effectiveness**: AppArmor/SELinux profiles can block shell execution even if the sandbox is bypassed. Check whether production deployments have MAC policies enabled and whether they successfully block exploitation. [a3c63e958cb92eef-vuln]

## Variant hypotheses
- **Other Ghostscript parsers**: If font loading has use-after-free, check image decoders (JPEG, PNG embedded in PS), color profile handlers, and resource loaders for similar patterns. [a3c63e958cb92eef-vuln]
- **Other 'ancient code' in Ghostscript**: Search git history for files with comments about legacy behavior, compatibility quirks, or TODO refactoring notes. These are high-probability bug locations. [a3c63e958cb92eef-vuln]
- **Sibling PostScript interpreters**: Check other PostScript/PDF renderers (Xpdf, Poppler, MuPDF) for similar font loading or resource handling bugs. Many share historical code or architectural patterns.
- **Applications with similar sandbox designs**: Any interpreter that enforces security via mutable runtime flags (not OS-level sandboxing) is vulnerable to this pattern. Check JavaScript engines, Python sandboxes, and embedded Lua interpreters for sandbox flags reachable by memory corruption.

## Detection ideas
- **Monitor Ghostscript process behavior**: Alert on `gs` processes spawning child processes (shells, network utilities) when invoked by document processing workflows. Check for `execve`/`fork` from `gs` with parent in document libraries. [a3c63e958cb92eef-vuln]
- **Check for -dSAFER flag**: Correlate command line arguments with unexpected file or network access. Processes started with `-dSAFER` should never spawn shells or write to arbitrary filesystem locations. [a3c63e958cb92eef-vuln]
- **Content-type masquerading**: Inspect uploaded files claiming to be image formats (PNG, JPEG) for PostScript/EPS magic bytes (`%!PS`, `%!EPS`) in the first 512 bytes. Flag extension mismatches. [a3c63e958cb92eef-vuln]
- **Anomalous file access patterns**: Ghostscript should only read input files and write to specified output paths. Alert on reads to sensitive files (`/etc/passwd`, credential stores) or writes outside temp directories.

## Pitfalls
- **Filename extensions don't determine parsing**: Libraries use magic bytes to select handlers. A file named `.png` with PostScript content will reach the Ghostscript parser. Always test with content-type masquerading. [a3c63e958cb92eef-vuln]
- **Container bundling breaks OS patching**: Even if the host OS is fully patched, containerized applications with bundled Ghostscript remain vulnerable. Check both system packages and container images. [a3c63e958cb92eef-vuln]
- **Sandbox flags are not security boundaries**: Any security model that relies on mutable interpreter state is vulnerable to memory corruption. True sandboxing requires OS-level isolation (seccomp, namespaces, AppArmor). [a3c63e958cb92eef-vuln]

## Takeaways
- When analyzing Ghostscript vulnerabilities, distinguish between memory corruption primitives and sandbox-bypass primitives. The corruption enables reaching sandbox flags; the bypass enables command execution. Both are required for full exploitation. [a3c63e958cb92eef-vuln]
- Sandbox implementations that rely on mutable interpreter state (flags, dictionaries) are bypassable via memory corruption. When auditing sandboxes, check whether security controls are enforced by modifiable runtime values or by external process isolation. [a3c63e958cb92eef-vuln]
- To find Ghostscript sandbox escape variants, grep for 'ancient', 'legacy', 'TODO', or 'compatibility' in comments near parser code. Developers often document known-risky areas they haven't refactored. [a3c63e958cb92eef-vuln]
- Document processing libraries (ImageMagick, Pillow, libvips) delegate to Ghostscript based on magic bytes, not filename extensions. Test exploitation by renaming `.ps`/`.eps` to common extensions (`.png`, `.jpg`, `.pdf`). [a3c63e958cb92eef-vuln]
- Unauthenticated attack surfaces for Ghostscript bugs: anonymous print queues, webmail attachment preview (triggered on message open), public CMS upload forms. Prioritize these over authenticated-only features when assessing real-world exploitability. [a3c63e958cb92eef-vuln]
- AppArmor/SELinux MAC policies can mitigate exploitation even if the sandbox is bypassed at the interpreter level. When evaluating risk, check whether production deployments have mandatory access controls enabled. [a3c63e958cb92eef-vuln]

## Sources
- a3c63e958cb92eef-vuln: https://thehackernews.com/2026/11/researchers-demonstrate-ghostscript.html (CVE-2026-125396: Ghostscript font loader use-after-free, -dSAFER bypass, RCE via ImageMagick/Pillow, unauthenticated paths in WordPress/Roundcube/print queues)
