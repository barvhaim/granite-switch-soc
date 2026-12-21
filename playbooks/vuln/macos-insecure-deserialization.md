---
agent: vuln
version: 1
updated: '2026-11-04'
last_confirmed: '2026-11-04'
sources: 1
claims: 23
single_source_claims: 15
uncited_claims: 8
confidence: low
from_proposal: 20261104-142928.json
---

# Insecure Deserialization in macOS Application File Formats

## When it applies
- macOS applications with custom file formats for projects, documents, or saved state
- File parsers that deserialize Objective-C objects from user-supplied files
- Applications using NSKeyedUnarchiver, NSCoding protocol, or PropertyList deserialization on untrusted input

## Root cause pattern
The application deserializes Objective-C objects from user-controlled files without enforcing secure coding restrictions. NSKeyedUnarchiver without requiresSecureCoding allows arbitrary class instantiation, enabling code execution when the file is opened. File formats that store serialized application state are especially vulnerable because they often contain complex object graphs. [b17463c4a3a022fd]

## Investigation path
1. Identify custom file formats used by the application, especially editable or project files that contain serialized application state. These are higher-value targets than simple data formats. [b17463c4a3a022fd]
2. Grep for NSKeyedUnarchiver usage in file-loading code paths. Search for `initForReadingFromData:`, `initForReadingWithData:`, `unarchivedObjectOfClass:`, and `decodeObjectForKey:`. [b17463c4a3a022fd]
3. Check whether secure coding is enforced. Look for `requiresSecureCoding = YES` or `unarchivedObjectOfClass:` (which requires secure coding). If code uses `unarchivedObjectOfClasses:` without restricting the class set, or `initForReadingFromData:` without setting requiresSecureCoding, deserialization is unsafe. [b17463c4a3a022fd]
4. For each unsafe deserialization site, determine whether the file is parsed automatically on open. If the app calls deserialization in its document-opening flow without additional user interaction, exploitation requires only social engineering to deliver the file. [b17463c4a3a022fd]
5. Review NSCoding protocol implementations (initWithCoder:) for classes that can be instantiated. Look for classes that perform side effects in init or dealloc methods, or that can be chained to achieve code execution. [b17463c4a3a022fd]
6. When a fix lands in one application, check whether the developer's other products or related applications use the same deserialization patterns. [b17463c4a3a022fd]

## Variant hypotheses
- Search for other macOS applications by the same developer - they likely share file parsing code and deserialization patterns [b17463c4a3a022fd]
- Look for other screenshot, image editing, or document annotation tools with project file formats [b17463c4a3a022fd]
- When multiple version branches are patched simultaneously (e.g., 4.5.x through 4.8.x), the vulnerability likely exists in shared parsing code that persisted across releases; look for common code paths in version control history [b17463c4a3a022fd]
- Check for NSKeyedUnarchiver usage in preference files, state restoration, copy/paste handling, and drag-and-drop operations - not just document opening [b17463c4a3a022fd]

## Detection ideas
- Monitor for crashes or unexpected behavior when applications open files from untrusted sources
- Alert on applications that unarchive objects without secure coding enabled
- Track file opens followed by unusual child processes or network connections

## Pitfalls
- Don't assume file format exploits require user interaction beyond opening the file. Deserialization often executes automatically during parsing, making these more severe than typical file-based exploits. [b17463c4a3a022fd]
- Secure coding must be enforced at the unarchiver level, not just in individual class implementations
- PropertyList deserialization can also be unsafe if it instantiates objects from untrusted data

## Takeaways
- When auditing macOS applications, check custom file format parsers for insecure deserialization patterns, especially NSKeyedUnarchiver usage without allowlist-based class restrictions (requiresSecureCoding) [b17463c4a3a022fd]
- File parsers that handle editable or project files (containing serialized application state) are high-value targets for deserialization bugs; prioritize them in code review [b17463c4a3a022fd]
- To find variants of this bug class in macOS apps, search for NSKeyedUnarchiver, NSCoding protocol implementations, and custom serialization code in file-loading paths, then verify whether secure coding is enforced [b17463c4a3a022fd]
- Deserialization vulnerabilities in document formats often execute automatically on file open without additional user interaction, making them more severe than typical file-based exploits [b17463c4a3a022fd]

## Sources
- b17463c4a3a022fd: https://cert.pl/en/posts/2026/10/CVE-2026-16477/ (CVE-2026-16477: CleanShot X .cleanshot file deserialization, automatic code execution on open)