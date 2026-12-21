---
agent: vuln
version: 1
updated: '2026-12-15'
last_confirmed: '2026-12-15'
sources: 1
claims: 40
single_source_claims: 24
uncited_claims: 16
confidence: low
from_proposal: 20261111-081049.json
---

# Browser File System Access API Extension Spoofing

## When it applies
- Auditing browser APIs that allow web pages to interact with local file system (File System Access API, File API, Download API)
- Reviewing file picker dialog implementations where user sees description/type but OS receives actual extension
- Investigating extension spoofing vulnerabilities in save/download flows
- Hunting variants after File System Access API security fixes

## Root cause in one sentence
The File System Access API's showSaveFilePicker() and getFileHandle() methods insufficiently validated file type description and extension fields, allowing attackers to manipulate what users see in the Save As dialog (benign extensions like .jpg) while actually saving malicious files (like .lnk that execute code), exploiting the trust boundary between display strings and filesystem operations. [ca1264fa62fe1a49-vuln]

## How it was found
Code audit of File System Access API documentation and Chromium source revealed that description field and extension handling lacked validation. Testing whether the API respected Chrome's existing .lnk blocking (from default downloads) showed the API bypassed those checks. Fuzzing with string manipulations (RTL characters, whitespace, long strings, trailing periods/spaces) in both showSaveFilePicker() and getFileHandle() found multiple techniques that successfully spoofed displayed extensions. [ca1264fa62fe1a49-vuln]

## Trust boundaries
- **Display string → filesystem operation**: User sees file type description/label in picker dialog, but OS receives actual extension parameter. Attackers can make these inconsistent to mislead users about true file type. [ca1264fa62fe1a49-vuln]
- **New API → legacy security controls**: File System Access API should inherit security checks from standard download methods (like .lnk blocking), but may implement separate code paths that bypass existing controls. [ca1264fa62fe1a49-vuln]
- **Description parameter → user trust**: Long or misleading descriptions can visually obscure actual file extension in dialog, or use RTL characters to reverse displayed text. [ca1264fa62fe1a49-vuln]

## Investigation path
1. **Identify new file-handling APIs in browser release notes or documentation**: When browsers add APIs for filesystem access, download, or save operations, prioritize security review before widespread adoption. [ca1264fa62fe1a49-vuln]
2. **Check if new API inherits legacy security controls**: Test whether dangerous extensions blocked in standard downloads (.lnk, .exe, .scr, .bat, .cmd, .ps1) are also blocked in the new API. Use browser DevTools to call API methods with dangerous extensions and verify dialog behavior. [ca1264fa62fe1a49-vuln]
3. **Fuzz file type input fields systematically**: For each parameter that influences the file picker dialog (description, extension, accept types), test:
   - RTL Unicode characters (U+202E, U+202D) to reverse displayed text
   - Excessive whitespace (>10 spaces) between words
   - Extremely long strings (>200 characters) that cause truncation
   - Trailing periods or spaces in extensions
   - Mismatched description ("JPEG Image") vs actual extension (.lnk) [ca1264fa62fe1a49-vuln]
4. **Test sibling methods in the same API surface**: If showSaveFilePicker() is vulnerable, check getFileHandle(), showOpenFilePicker(), and showDirectoryPicker() for similar issues. Different methods may have different patch timelines. [ca1264fa62fe1a49-vuln]
5. **Verify JavaScript version detection**: Because exploitation happens in client-side JavaScript, attackers can fingerprint vulnerable browser versions via feature detection before delivering payloads. Check if conditional exploit delivery is feasible. [ca1264fa62fe1a49-vuln]
6. **Test on all supported platforms**: Extension handling and dangerous file types vary by OS (Windows .lnk vs Linux/Mac equivalents). Verify whether spoofing techniques work cross-platform. [ca1264fa62fe1a49-vuln]

## Variant hypotheses
- When File System Access API has extension spoofing bugs, check older File API (FileReader, Blob, createObjectURL) and Download API (download attribute, window.URL.createObjectURL) for similar validation gaps. [ca1264fa62fe1a49-vuln]
- If one method (showSaveFilePicker) is patched but sibling methods (getFileHandle) persist vulnerable, the fix was incomplete—audit all methods that accept file type parameters. [ca1264fa62fe1a49-vuln]
- Other browser engines (WebKit/Safari, Gecko/Firefox) implementing File System Access API may have similar validation bugs if they share the spec but not the implementation. [ca1264fa62fe1a49-vuln]
- Check Electron apps and Chromium-based browsers (Edge, Brave, Opera) for lagging patch adoption of File System Access API fixes. [ca1264fa62fe1a49-vuln]

## Exploitability
All exploitation happens client-side via JavaScript calling showSaveFilePicker() or getFileHandle() with crafted parameters. No server-side component required. Social engineering (convincing user to click Save) is the only user interaction needed. Once saved, .lnk files execute when opened by user. Impact on Windows: arbitrary code execution via shortcut files that launch PowerShell or other interpreters. [ca1264fa62fe1a49-vuln]

**Example payload structure**:
```javascript
const options = {
  types: [{
    description: 'Image File                                              .lnk', // excessive whitespace hides .lnk
    accept: {'application/octet-stream': ['.lnk']}
  }]
};
const handle = await window.showSaveFilePicker(options);
// User sees "Image File" and doesn't notice ".lnk" hidden by whitespace
```

## Detection ideas
- Monitor File System Access API calls from untrusted pages for:
  - RTL Unicode characters (U+202E, U+202D) in description or extension fields
  - Excessive whitespace (>10 spaces) in description
  - Description length >200 characters
  - Dangerous executable extensions (.lnk, .exe, .bat, .cmd, .ps1) when description suggests image/document type
  - Extensions ending with periods or spaces [ca1264fa62fe1a49-vuln]
- CSP or browser extension monitoring of showSaveFilePicker, getFileHandle calls with parameter inspection
- Filesystem monitoring for creation of .lnk files in user download directories that weren't created by trusted applications

## Pitfalls
- Don't assume new browser APIs automatically inherit security controls from legacy code. Always verify that dangerous extension blocking, MIME type validation, and other checks apply to new API surfaces. [ca1264fa62fe1a49-vuln]
- Testing only the description field misses extension field spoofing. Test all parameters that influence what users see vs what the OS receives. [ca1264fa62fe1a49-vuln]
- JavaScript-based API bugs allow client-side version fingerprinting—attackers can detect vulnerable versions before exploitation, making these bugs more reliable in the wild than server-side vulnerabilities. [ca1264fa62fe1a49-vuln]
- Different OS platforms have different dangerous extensions. Windows .lnk is the canonical example, but test .command (Mac), .desktop (Linux), .app bundles, .jar files, etc. for cross-platform variants. [ca1264fa62fe1a49-vuln]

## Takeaways
- When auditing new browser APIs, check if they inherit security controls from legacy code paths. The File System Access API bypassed .lnk blocking present in standard downloads—always verify new features respect existing security boundaries. [ca1264fa62fe1a49-vuln]
- To find extension spoofing bugs, fuzz file-type input fields with: RTL characters (U+202E), excessive whitespace, trailing periods/spaces, extremely long strings, and mismatched descriptions vs actual extensions. [ca1264fa62fe1a49-vuln]
- Trust boundaries in file picker APIs: user sees description/type label, OS receives actual extension. Audit the mapping between display strings and filesystem operations for inconsistencies. [ca1264fa62fe1a49-vuln]
- When finding bugs in API parameters, systematically test sibling methods in the same API surface (showSaveFilePicker vs getFileHandle showed different patch timelines, suggesting incomplete initial fix). [ca1264fa62fe1a49-vuln]
- JavaScript-based API bugs allow client-side version fingerprinting before exploitation—consider this when assessing impact of browser vulnerabilities with JS attack surfaces. [ca1264fa62fe1a49-vuln]
- Grep Chromium for 'file_system_access' and check any user-controlled strings that influence SaveFilePickerOptions, especially 'description' and 'accept' parameters, looking for missing sanitization of Unicode control characters and whitespace. [ca1264fa62fe1a49-vuln]

## Sources
- ca1264fa62fe1a49-vuln: https://github.com/Puliczek/CVE-2021-21123-PoC-Google-Chrome (Chrome File System Access API extension spoofing via RTL injection, whitespace, description manipulation; CVE-2021-21123, CVE-2021-21141, CVE-2021-21172)