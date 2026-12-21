---
agent: vuln
version: 1
updated: '2026-11-06'
last_confirmed: '2026-11-06'
sources: 1
claims: 31
single_source_claims: 23
uncited_claims: 8
confidence: low
from_proposal: 20261106-091031.json
---

# Android Package Installer Parameter Injection and Incomplete Fixes

## When it applies
- Auditing Android framework code that handles package installation, especially PackageInstallerService
- Reviewing patches for injection vulnerabilities to find incomplete fixes
- Investigating privilege escalation via adb or system service interfaces
- Analyzing parameters passed to privileged system services where one parameter may override or fall back from another

## Root cause pattern
Package installation code accepts multiple parameters that influence the same security-relevant field (installer package name). When validation is applied to one parameter (params.installerPackageName) but not to a fallback parameter (installerPackageName method parameter), attackers can bypass the validation by supplying malicious input through the unvalidated path. The installer name flows into packages.list file format where newline injection corrupts system state. [d0fb4b7ab4c2188f-vuln]

Key indicators:
- Dual parameter pattern: one in a params object, another as method parameter
- Fallback logic: validated parameter is checked, then code falls back to unvalidated parameter
- Security boundary: method parameters from system callers (pm command, binder) vs public API params from apps
- Format injection: installer name contains control characters (newlines) that corrupt structured files

## Investigation path
1. **Trace all parameters that influence security-critical fields.** For each field used in access control or file format generation, identify every code path that can set it: object fields, method parameters, environment variables, file contents. [d0fb4b7ab4c2188f-vuln]
2. **Map parameter flow from API surface to internal use.** Check whether validation happens on the public API parameter but an internal parameter bypasses that check. In Android, distinguish between params objects (from app callers) and method parameters (from system components). [d0fb4b7ab4c2188f-vuln]
3. **Identify fallback logic.** Search for patterns like `field = (paramsField != null) ? paramsField : methodParam`. If paramsField is validated but methodParam is not, the fallback is vulnerable. [d0fb4b7ab4c2188f-vuln]
4. **Enumerate all callers of the method.** Check which components call the vulnerable method with attacker-controlled parameters. System commands (pm, cmd), shell access (adb), and direct binder calls may bypass public API constraints. [d0fb4b7ab4c2188f-vuln]
5. **Review patch diffs for incomplete validation.** When a patch adds validation to one parameter, check if sibling parameters or fallback paths are also validated. Grep for all assignments to the vulnerable field. [d0fb4b7ab4c2188f-vuln]
6. **Test with original exploit after patch.** Run the public PoC against the patched version before assuming the fix is complete. Many incomplete fixes are discoverable by simply retrying the original attack with minor variations. [d0fb4b7ab4c2188f-vuln]
7. **Check test coverage.** If CTS tests exist for the vulnerability, verify what attack surfaces they exercise. Tests using only public APIs may miss system-internal code paths accessible via pm command or direct binder. [d0fb4b7ab4c2188f-vuln]

## Variant hypotheses
- **Other parameters in the same method**: If installerPackageName was vulnerable, audit all other parameters in createSession: installFlags, sessionParams, userId, installerAttributionTag. Each may have similar dual-parameter patterns. [d0fb4b7ab4c2188f-vuln]
- **Sibling system services with param/method-parameter pairs**: Check ActivityManagerService, PackageManagerService, UserManagerService for methods with both params objects and separate method parameters controlling the same security field. [d0fb4b7ab4c2188f-vuln]
- **Other file format injections**: When an Android service writes attacker-controlled strings to structured files (packages.list, packages.xml, gids.txt), check for newline, XML tag, or delimiter injection in all input fields. [d0fb4b7ab4c2188f-vuln]
- **pm command parameter injection**: The pm command often bypasses public API constraints by calling internal methods with attacker-controlled parameters. Audit all pm subcommands that accept string arguments and trace where those flow into privileged services. [d0fb4b7ab4c2188f-vuln]

## Exploitation
CVE-2024-0044 bypass: `pm install-create --installer-package-name $'malicious\npackage'` triggers newline injection in packages.list, corrupting the package database. The original patch validated params.installerPackageName but not the installerPackageName method parameter that pm passes directly. [d0fb4b7ab4c2188f-vuln]

**Attack surface**: Requires adb access (USB debugging enabled or physical access). The pm command invokes createSession with attacker-controlled installerPackageName, bypassing the public PackageInstaller API's constraints.

## Detection ideas
- Monitor PackageInstallerService.createSession calls from shell UID with installerPackageName containing control characters (newline, CR, null bytes) or failing ParsingPackageUtils.validateName() checks. [d0fb4b7ab4c2188f-vuln]
- Alert on packages.list modifications where installer field contains newlines or causes parsing errors on reboot. [d0fb4b7ab4c2188f-vuln]
- Track adb-enabled devices where pm commands are invoked with unusual --installer-package-name values. [d0fb4b7ab4c2188f-vuln]

## Pitfalls
- **Don't assume patches are complete.** Validation added to one parameter doesn't protect fallback parameters or sibling code paths. Always enumerate all inputs to the vulnerable field. [d0fb4b7ab4c2188f-vuln]
- **Public API constraints don't apply to system callers.** The PackageInstaller public API may enforce safe defaults, but system components calling internal methods can pass arbitrary values. Check the trust boundary between apps and system services. [d0fb4b7ab4c2188f-vuln]
- **Tests may have blind spots.** CTS tests exercise public APIs but may not test pm command or direct binder invocations. Incomplete test coverage leads to incomplete fixes. [d0fb4b7ab4c2188f-vuln]

## Takeaways
- When reviewing patches for injection vulnerabilities, trace every parameter that flows into the vulnerable sink, not just the ones mentioned in the patch. Look for parallel paths, fallback values, and overloaded method signatures. [d0fb4b7ab4c2188f-vuln]
- If a patch validates a field in a parameter object (params.field) but the code later uses a separate parameter (field) as a fallback, both must be validated. Check the complete data flow from method signature through all branching logic. [d0fb4b7ab4c2188f-vuln]
- To find incomplete-fix variants, identify all callers of the patched method and check whether any pass attacker-controlled data through parameters that weren't validated. Direct system service callers (like pm command) often bypass public API constraints. [d0fb4b7ab4c2188f-vuln]
- After a patch is committed, run the original exploit against a patched build before assuming it's fixed. Many patch bypasses are trivially discoverable by just trying the original attack. [d0fb4b7ab4c2188f-vuln]
- In Android framework code, distinguish between params objects (parsed from caller-controlled data) and method parameters (may come from system components). A validation on params.field doesn't protect against malicious field parameter. [d0fb4b7ab4c2188f-vuln]
- Look for patches that validate one variable then immediately use a different variable as its fallback—the validation is incomplete if the fallback isn't also checked. [d0fb4b7ab4c2188f-vuln]

## Sources
- d0fb4b7ab4c2188f-vuln: https://blog.canyie.top/2024/10/08/CVE-2024-0044/ (CVE-2024-0044 bypass: Android PackageInstallerService installerPackageName parameter injection, incomplete patch validation)