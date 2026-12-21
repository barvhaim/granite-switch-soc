---
agent: vuln
version: 2
updated: '2026-12-15'
last_confirmed: '2026-11-04'
sources: 2
claims: 45
single_source_claims: 29
uncited_claims: 16
confidence: medium
from_proposal: 20261215-081142.json
---

# Archive and decoder path traversal (Zip-Slip class)

## When it applies
- Auditing archive extraction code (ZIP, TAR, RAR, 7z) in applications, libraries, or frameworks
- Investigating file-write vulnerabilities in backup/restore, installer, or data-import features
- Hunting for path-traversal bugs in dependency libraries used for archive handling
- Assessing supply-chain risk when archives are processed from untrusted sources

## Root cause pattern
Archive extraction code writes files to paths derived from archive member names without validating that resolved paths stay within the intended extraction directory. Attackers craft archives with filenames containing directory traversal sequences (`../`, absolute paths, symlinks) to write files outside the extraction boundary, enabling arbitrary file write to sensitive locations (startup scripts, config files, executable directories). [9dcda68ffbe98570-vuln]

## Investigation path
1. **Identify archive extraction code paths**: Find where the application extracts archives (ZIP, TAR, etc.) and trace the code from archive reading through file writing. Focus on how the extraction path is constructed from archive member names. [9dcda68ffbe98570-vuln]
2. **Check for path normalization and validation**: Look for code that normalizes paths (resolves `..`, symlinks, absolute paths) and validates that the final resolved path stays within the extraction base directory BEFORE writing. Missing or insufficient validation is the root cause. [bf850b9468922aab-vuln]
3. **Test with crafted archives**: Create test archives with filenames containing:
   - Relative traversal: `../../etc/cron.d/evil`
   - Absolute paths: `/etc/passwd`
   - Symlinks pointing outside extraction directory
   - Mixed encodings or null bytes if the parser is vulnerable to encoding tricks [9dcda68ffbe98570-vuln]
4. **Verify extraction behavior**: Extract the crafted archive and check if files appear outside the intended directory. Confirm whether the vulnerability allows overwriting system files, startup scripts, or application executables. [bf850b9468922aab-vuln]
5. **For disclosed vulnerabilities without patches**: If a vulnerability is disclosed with a PoC and proposed fix but remains unpatched, track maintainer activity. Count commits to the affected file without addressing the vulnerability. After 5+ months with 30+ commits to the affected code without fixing the issue, treat the library as effectively unmaintained for security purposes. [bf850b9468922aab-vuln]
6. **Check version range accuracy**: When NVD or advisory listings show an affected version range, verify the vulnerable implementation exists in the latest releases by checking actual code, not just version numbers. NVD ranges may be outdated. [bf850b9468922aab-vuln]
7. **Assess transitive dependency impact**: For libraries with millions of monthly downloads, map transitive dependency graphs to identify high-value targets (cloud notebooks, ML platforms, enterprise tools) where the vulnerability could enable supply-chain attacks. [bf850b9468922aab-vuln]
8. **Consider runtime-level mitigations**: Python 3.14+ defaults to stricter extraction policies. Check if upgrading the runtime provides defense-in-depth even when library code remains vulnerable. [bf850b9468922aab-vuln]

## Variant hypotheses
- Other archive formats (RAR, 7z, CPIO, compressed tarballs) in the same codebase may have similar missing validation [9dcda68ffbe98570-vuln]
- File upload handlers that extract archives may trust client-provided filenames without validation [9dcda68ffbe98570-vuln]
- Backup restore functions, plugin installers, and theme/template importers often extract archives and are high-value targets for path traversal bugs [9dcda68ffbe98570-vuln]
- When one utility library (like fastcore) has a path traversal bug in TAR extraction, check sibling functions for ZIP, GZ, and other formats in the same module [bf850b9468922aab-vuln]

## Trust boundaries
- **Untrusted archive → filesystem**: Archives from external sources (user uploads, downloads, email attachments) cross into trusted filesystem with application privileges
- **Archive member name → file path**: Attacker-controlled member names should never directly determine write paths without validation
- **Extraction directory → system directories**: Files must stay within extraction base; writing to `/etc`, `/usr/bin`, startup directories violates system security boundaries

## Detection ideas
- Monitor file writes to sensitive system directories (`/etc`, `/usr`, `/Library/LaunchDaemons`, startup folders, cron directories) during archive extraction operations
- Alert on archive extraction that creates files with paths containing `..` sequences or absolute paths before normalization
- Track processes writing files outside their working directory tree during archive operations
- For libraries with known vulnerabilities, detect usage via dependency scanning and version checks

## Pitfalls
- Simple string checks for `..` are insufficient; paths must be resolved (following symlinks, handling `.`, `..`) and then verified against the base directory using filesystem-aware comparison [9dcda68ffbe98570-vuln]
- Some archive formats allow multiple layers of encoding or compression; validate at each layer
- Symlinks in archives can point outside extraction directory; check symlink targets as well as regular file paths [9dcda68ffbe98570-vuln]
- For vulnerability scanner coverage, don't rely solely on NVD ranges—always verify the vulnerable implementation in latest releases [bf850b9468922aab-vuln]
- Disclosed vulnerabilities with available fixes may remain unpatched for months; track maintainer response to assess whether a library is effectively maintained [bf850b9468922aab-vuln]

## Takeaways
- To find path traversal bugs in archive extraction code, look for missing validation of extracted file paths against the base directory before writing—check that code normalizes paths, rejects `../` sequences, and verifies resolved paths stay within bounds [bf850b9468922aab-vuln]
- Archive extraction vulnerabilities (Zip-Slip class) remain prevalent—prioritize reviewing extraction code in utility libraries, especially those handling untrusted archives in machine learning pipelines where data ingestion is common [bf850b9468922aab-vuln]
- When a library used as a dependency has millions of monthly downloads, check transitive dependency graphs to identify high-value targets (Google Colab, Kaggle) where the vulnerability could enable supply-chain attacks [bf850b9468922aab-vuln]
- For TAR/ZIP extraction bugs, Python 3.14+ defaults to stricter extraction policies—check if upgrading the runtime provides defense-in-depth even when library code remains vulnerable [bf850b9468922aab-vuln]
- When a vulnerability is disclosed with a PoC and proposed fix but remains unpatched for 5+ months across 30+ commits to the affected file, treat the library as effectively unmaintained for security purposes [bf850b9468922aab-vuln]
- When hunting variants, check whether the archive library used in the target is a popular dependency; fastcore is used by fast.ai, Kaggle, Google Colab, making a path traversal in it a supply-chain risk for ML/data-science platforms [bf850b9468922aab-vuln]
- During espionage campaigns, attackers chain archive path traversal with file-extension spoofing and social engineering (fake job offers via LinkedIn, spoofed HR documents from defense contractors) to place DLLs in startup directories for persistence [9dcda68ffbe98570-vuln]

## Open questions
- What is the exact implementation flaw in fastcore.xtras TAR extraction—is it missing path normalization, failing to validate `../` sequences, or not checking extracted paths against base directory? [bf850b9468922aab-vuln]
- Which specific function in fastcore.xtras is vulnerable and what is the precise code location? [bf850b9468922aab-vuln]
- Why have 30+ commits touched the affected file without addressing the vulnerability despite a submitted PR with fix? [bf850b9468922aab-vuln]
- Has the vulnerability been exploited in the wild but not detected due to attribution challenges with underlying dependencies? [bf850b9468922aab-vuln]
- What dependency chains exist between fastcore and high-value targets that could enable supply-chain exploitation? [bf850b9468922aab-vuln]
- Does the Python 3.14 stricter TAR extraction policy completely mitigate this vulnerability or only raise the exploitation bar? [bf850b9468922aab-vuln]

## Sources
- 9dcda68ffbe98570-vuln: https://thehackernews.com/2026/11/russia-aligned-gorbag-hackers-exploit.html (GorBag APT: WinRAR CVE-2025-8088 path traversal chained with DLL sideloading for espionage)
- bf850b9468922aab-vuln: https://www.bleepingcomputer.com/news/security/critical-python-fastcore-flaw-unpatched-5-months-after-disclosure/ (CVE-2026-65320: fastcore Python library path traversal in TAR extraction, unpatched 5+ months despite disclosure and PR)
