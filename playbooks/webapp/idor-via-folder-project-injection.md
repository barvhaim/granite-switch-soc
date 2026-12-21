---
agent: webapp
version: 1
updated: '2026-12-15'
last_confirmed: '2026-12-15'
sources: 1
claims: 55
single_source_claims: 26
uncited_claims: 29
confidence: low
from_proposal: 20261119-090126.json
---

# IDOR via Folder/Project Injection and Archive Poisoning

Applications with project/resource organization features often use incremental IDs for folders, collections, or organizational units. When these IDs can be manipulated in save/create operations without proper ownership validation, attackers can inject resources into victim accounts. Combined with archive/export features and file extension bypasses, this enables planting malicious files in trusted downloads.

## When this applies

- Project management and collaboration platforms
- Document/file organization systems with folder hierarchies
- Applications with archive/export/download features
- APIs with incremental resource identifiers
- Any system where resources can be saved to parent containers (folders, projects, collections)
- Platforms with file generation or export functionality

## Triage signals

- POST endpoints with `folder`, `folder_id`, `parent`, `project_id`, or similar container parameters
- Incremental integer IDs in resource references
- Archive/export/download features generating zip files or project bundles
- Filename parameters in save/create operations
- JSON or structured data fields that become file contents
- File extension restrictions on generated filenames

## Investigation path

1. **Identify resource save/create functionality** → Capture POST requests that create or save resources *(via browser proxy, DevTools network tab)* → Look for endpoints like `/api/projects/`, `/api/files/save`, `/api/resources/create` [c59648292704ef52-webapp]
2. **Examine container/parent parameters** → Analyze request body for folder, parent, or organizational unit identifiers *(via request inspection)* → Note if IDs are incremental integers rather than UUIDs [c59648292704ef52-webapp]
3. **Test IDOR on container parameter** → Replace own folder/parent ID with incremental values (own_id±1, own_id±10, etc.) *(via parameter manipulation in proxy)* → If operation succeeds, authorization check may be missing on container ownership [c59648292704ef52-webapp]
4. **Check UI vs backend authorization** → After successful injection, verify in victim account UI whether injected resource appears *(via second test account or collaboration with program)* → Resource may not appear in UI listing but still exist in backend [c59648292704ef52-webapp]
5. **Test archive/export features** → Use application's archive, export, or download functionality *(via preferences, settings, or export menus)* → Check if injected resources appear in generated archives even when hidden from UI [c59648292704ef52-webapp]
6. **Examine file content generation** → If resources have content/data fields that become file contents, test arbitrary content injection *(via replacing structured data with string payloads)* → Test with HTML, scripts, or executable content to assess impact [c59648292704ef52-webapp]
7. **Test filename extension restrictions** → If application forces file extensions (like `.esp` always appended), test null-byte injection *(via JSON unicode escape `\u0000` in filename)* → Check if null byte truncates the string before forced extension [c59648292704ef52-webapp]
8. **Craft archive poisoning POC** → Combine IDOR, content injection, and extension bypass to inject arbitrary file types *(via chained exploitation)* → Demonstrate executable files (.sh, .exe, .html) in victim's download from trusted domain [c59648292704ef52-webapp]

## Common vulnerable patterns

- **Incremental IDs without ownership check**: Container IDs are simple integers; API checks authentication but not whether the authenticated user owns the specified container [c59648292704ef52-webapp]
- **UI-only authorization**: Resources are filtered from UI listing but backend stores them; export/archive features access backend directly [c59648292704ef52-webapp]
- **Forced extension bypass**: Application appends extensions like `.esp` or `.tmp` to prevent dangerous types, but null-byte truncates before the forced extension reaches filesystem [c59648292704ef52-webapp]
- **JSON content reflection**: Data fields intended for structured objects accept primitive strings; content reflects into generated files without sanitization [c59648292704ef52-webapp]

## Proof of impact

- **Resource injection**: Show resource saved to victim's folder/project despite no ownership
- **Archive poisoning**: Demonstrate malicious file appears in victim's export/download from trusted domain
- **Extension bypass**: Prove arbitrary file types (.html, .sh, .exe) can be injected despite restrictions
- **Content injection**: Show arbitrary payloads (scripts, commands) in generated files
- **Trust exploitation**: Emphasize that files download from target's own domain (earth.google.com, etc.), increasing execution likelihood

## Detection ideas

**For defenders:**

```heuristic
Monitor for project/resource creation requests where the folder_id or parent_id in the request does not belong to the authenticated user. Alert when container ownership validation is missing.
```

```heuristic
Detect null bytes (\u0000, \x00, %00) in filename or name parameters submitted via API requests, especially in fields that control file generation in archives.
```

```heuristic
Alert when JSON data fields intended for structured objects contain only string primitives, especially strings with script tags, shell commands, or executable signatures.
```

```heuristic
Monitor archive generation operations that include resources where resource.owner_id != archive_request.user_id; this catches exploitation at the read path even if write path was already compromised.
```

**For testing:**

1. Enumerate all save/create endpoints and identify container parameters
2. Test incremental ID patterns: own_id±1, ±10, ±100
3. Create second test account to verify cross-account injection
4. Test all export/archive features after injection
5. Test null-byte injection in all filename fields
6. Replace structured JSON with primitive strings containing payloads

## Pitfalls

- Resources hidden from UI may still be exploitable via export features; don't stop at UI validation [c59648292704ef52-webapp]
- Null-byte injection works at different layers (JSON vs filesystem); test multiple encoding methods [c59648292704ef52-webapp]
- Programs may initially decline impact; demonstrate full attack chain with trusted domain delivery to reconsider [c59648292704ef52-webapp]
- Some applications use UUIDs that aren't enumerable; focus on integer ID patterns
- Archive generation may be rate-limited or require specific permissions; test from realistic account states

## Related techniques

- Classic IDOR/BOLA on resource access
- Path traversal for file injection
- Null-byte injection in various contexts
- Supply chain attacks via trusted delivery

## Takeaways

- On project/resource save endpoints, intercept the POST and examine every parameter—test if parent/folder/container IDs can be swapped to inject into victim accounts [c59648292704ef52-webapp]
- When you control a 'name' field that becomes a filename, always test null-byte injection using JSON unicode escape (`\u0000`) to truncate unwanted extensions the backend appends [c59648292704ef52-webapp]
- If a data/content field accepts JSON, test whether you can replace structured objects with primitive strings containing payloads; validation may only check JSON syntax, not schema [c59648292704ef52-webapp]
- Look for 'export' or 'archive' features that might reflect injected content even when the main UI filters it out; authorization in read paths may differ from write paths [c59648292704ef52-webapp]
- When impact seems low (just hidden resource injection), demonstrate a full attack chain showing how trusted download paths from the target's own domain increase likelihood victims will execute injected files [c59648292704ef52-webapp]
- Incremental IDs in any resource reference (folders, projects, tenants, collections) are a signal to test IDOR; enumerate a few IDs to confirm the pattern, then test cross-user access [c59648292704ef52-webapp]
- Programs may initially decline impact but reconsider if you show concrete malware delivery scenarios; document how trust in the delivery channel (target's own domain) elevates social engineering effectiveness [c59648292704ef52-webapp]

## Real-world cases

- Google Earth Studio (Google VRP): POST to /studio/api/projects/ included `folder` parameter with incremental ID; replacing with victim's folder ID saved projects to their folder despite no ownership. Projects didn't appear in victim's UI but were included in Projects Archive download as .esp files. Null-byte injection in project name (`\u0000`) bypassed forced .esp extension. JSON `data` field accepted arbitrary string payloads including shell scripts. Researcher demonstrated injecting initProject.sh into victim archives downloaded from trusted earth.google.com domain. Initially triaged as no reward, paid after demonstrating trusted download path for malware delivery. [c59648292704ef52-webapp]

## Open questions

- What was the actual bounty amount paid after reconsideration? [c59648292704ef52-webapp]
- Are there other Google products with similar incremental folder/project ID patterns vulnerable to the same IDOR? [c59648292704ef52-webapp]
- Did Google implement UUID-based folder IDs after the fix, or just add authorization checks? [c59648292704ef52-webapp]

## Sources

- [c59648292704ef52-webapp](https://websecblog.com/vulns/google-earth-studio-vulnerability/)