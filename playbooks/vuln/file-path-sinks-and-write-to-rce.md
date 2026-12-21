---
agent: vuln
version: 1
updated: '2026-12-15'
last_confirmed: '2026-12-15'
sources: 2
claims: 31
single_source_claims: 28
uncited_claims: 0
confidence: medium
from_proposal: 20261129-130554.json
---

# File-path sinks: stored-identifier traversal, file write → code execution, and token-purpose confusion

## When it applies
- A web service (document server, CMS, collaboration suite) builds filesystem paths from identifiers or parameters (UUIDs, format/extension fields, save keys) that a low-privilege user can influence, even indirectly via the database. [a09d2ed721739275-vuln, f99fdb44752116a2-vuln]
- You have a low-privilege foothold (view-only token, Author role) and need to map a path to root. [f99fdb44752116a2-vuln, a09d2ed721739275-vuln]
- The product uses several JWT/token types signed with shared keys. [f99fdb44752116a2-vuln]

## Root cause patterns
1. **Token purpose not checked**: an endpoint verifies signature and expiry but not audience or purpose. In ONLYOFFICE, `/docbuilder` accepted view-only Editor JWTs because they shared the Browser/Inbox signing key. [f99fdb44752116a2-vuln]
2. **Powerful native APIs behind the weak gate**: DocBuilder script functions `GetFontBinary()` and `ZipFileAsString()` accepted absolute paths, which let an attacker read `local.json`, which holds the Session JWT signing key. With that key they could forge tokens with any document key and permissions. [f99fdb44752116a2-vuln]
3. **Traversal in a non-obvious path component**: the save `format` parameter was appended to a filename prefix, and the `SAVE_TYPE_COMPLETE_ALL` branch skipped basename normalisation, so `../` gave a write as the service user. [f99fdb44752116a2-vuln]
4. **Duplicate-field parameter injection**: attacker XML appended after server-generated fields in an X2T task. The sequential parser keeps the last value, so the attacker overrides source, destination and format (2057→0 = zip2dir extraction with no containment check). [f99fdb44752116a2-vuln]
5. **Stored identifier used at delete time**: Bludit saved a page UUID containing `../` without validation. `Pages::delete()` later built a path from it and called `Filesystem::deleteRecursive()`, so an Author could delete arbitrary files, including admin pages. [a09d2ed721739275-vuln]
6. **Write → exec via auto-reload**: writing `runtime.json` triggered DocService's config watcher. A log4js appender `type` set to an absolute path was passed to `require()`, so code ran as `ds`. [f99fdb44752116a2-vuln]
7. **Sudo helper injection**: a NOPASSWD sudoers rule ran `documentserver-flush-cache.sh` with unrestricted args. `--hash` was interpolated into a `sed s///` expression, and `';cmd;#'/e;#` uses sed's `e` flag to run commands as root. [f99fdb44752116a2-vuln]

## Investigation path
1. **Enumerate token types and their keys.** For each endpoint, check whether validation inspects audience/purpose or only the signature. Diff the key-selection branches (e.g. `getTenantSecret()`) and try each token type against each endpoint, especially "builder", "admin" and "convert" APIs. [f99fdb44752116a2-vuln]
2. **Inventory native functions exposed to scripts or macros** (font loaders, zip readers, image loaders) and test them with absolute paths. Target config files that hold signing keys. [f99fdb44752116a2-vuln]
3. **Prove a forged token is accepted with a harmless call first** (ONLYOFFICE: `SAVE_TYPE_PART_START` returning a save key) before attempting writes. [f99fdb44752116a2-vuln]
4. **Work backward from file sinks** (`unlink`, `rmdir`, `deleteRecursive`, write/rename/extract). Trace every path component back to its origin, including database-stored fields, format/extension parameters and save-type branches. Check each branch separately for normalisation. [a09d2ed721739275-vuln, f99fdb44752116a2-vuln]
5. **Check validate-on-write and validate-on-use separately.** A missing check at storage creates a latent bug that fires on delete, copy, move or read. Test every operation that consumes the same stored identifier. [a09d2ed721739275-vuln]
6. **Low roles that own deletable content** (Author/Editor) are the starting point. Edit the identifier field itself (UUID/slug) in the save request, then trigger delete. [a09d2ed721739275-vuln]
7. **Look for duplicate-key override**: wherever user strings are concatenated into XML/JSON/INI after server fields, send duplicates of the server fields and see which value wins. [f99fdb44752116a2-vuln]
8. **Turn a write into exec**: list files writable by the service user, config loaders with watchers (`fs.watch`, chokidar, runtime config managers) and dynamic loaders driven by config (`require`, `import`, `dlopen`, log4js appender `type`). Write a benign marker and confirm it loads without a restart. [f99fdb44752116a2-vuln]
9. **Container root**: read `/etc/sudoers*` for NOPASSWD entries with wildcard args. Audit the named scripts for interpolation into `sed`, `awk`, `sh -c` or `eval`. [f99fdb44752116a2-vuln]
10. **Callback/URL binding**: check whether session tokens bind callback URLs. ONLYOFFICE left `documentCallbackUrl` unbound, and view mode didn't block `rpc`/`sendForm`, which allowed export to an attacker or RFC1918 callback (SSRF plus disclosure of hidden DOCX parts). [f99fdb44752116a2-vuln]

## Variant hypotheses
- Other DocBuilder native functions with file or network primitives, and other X2T task fields or conversion modes. [f99fdb44752116a2-vuln]
- Other products embedding ONLYOFFICE (Zimbra integrations, WOPI deployments). [f99fdb44752116a2-vuln]
- Other Bludit operations (copy/move/read) consuming UUIDs, and other CMSs that derive directory names from stored slugs or UUIDs. [a09d2ed721739275-vuln]
- Other Node services passing config values to `require()`, e.g. log4js non-core appender types. [f99fdb44752116a2-vuln]

## Detection ideas
- `/docbuilder` requests carrying Editor-shaped JWT claims. `GetFontBinary`/`ZipFileAsString` with absolute paths. [f99fdb44752116a2-vuln]
- Save/downloadas requests with `../` in `format`, especially with savetype 3. SaveFile third parameter containing `m_sFileFrom`/`m_nFormatFrom`. [f99fdb44752116a2-vuln]
- Creation or change of `runtime.json` or new `.js` files in the Data directory. Sudo runs of flush-cache with non-`[A-Za-z0-9._-]` hash args. [f99fdb44752116a2-vuln]
- File-integrity alerts when admin files vanish after content deletion by low-role users. [a09d2ed721739275-vuln]

## Pitfalls
- GetFontBinary output comes back hex-encoded inside the generated DOCX (`word/document.xml`), not in the raw API response. [f99fdb44752116a2-vuln]
- Normalisation must happen after all concatenation and right before the filesystem call. The ONLYOFFICE fix put `path.posix.normalize` plus a prefix check in the shared `getStoragePath()`. [f99fdb44752116a2-vuln]
- The exact Bludit payload and affected version range weren't published (one source). Reproduce before reporting. [a09d2ed721739275-vuln]

## Sources
- f99fdb44752116a2-vuln: https://www.rapid7.com/blog/post/ve-from-view-only-access-to-container-root-five-vulnerabilities-in-onlyoffice-docs-fixed (ONLYOFFICE Docs 9.4.0-129, five CVEs, fixed in 10.0)
- a09d2ed721739275-vuln: https://cert.pl/en/posts/2026/11/CVE-2026-107190/ (Bludit 3.22.0 UUID traversal in page delete)
