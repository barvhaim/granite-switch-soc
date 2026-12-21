---
agent: threat
version: 1
updated: '2026-12-15'
last_confirmed: '2026-12-15'
sources: 1
claims: 52
single_source_claims: 18
uncited_claims: 34
confidence: low
from_proposal: 20261119-031608.json
---

# Android security patch bypass hunting via incomplete parameter validation

## When it applies
- Android vulnerability investigations where a CVE was patched but the original PoC still works on patched builds.
- Code review of Android framework patches (PackageInstaller, ActivityManager, system services) to identify incomplete validation.
- Vulnerability research targeting Android 12-13 with security patch levels between official patch date and bypass discovery.
- Incident response where ADB-accessible devices show privilege escalation or UID forgery despite being patched.

## Triage signals
- Android security patch validation where tests only exercise public SDK APIs but the vulnerability is exploitable through privileged interfaces (pm/am command-line tools, binder calls from system services). [d0fb4b7ab4c2188f]
- Patch diffs showing validation added to one parameter (e.g., `params.installerPackageName`) but not to related parameters that feed the same vulnerable code path (e.g., `installerPackageName` method argument). [d0fb4b7ab4c2188f]
- Fallback logic patterns: `requestedValue = params.value != null ? params.value : alternativeValue` where `alternativeValue` comes from an unvalidated source. [d0fb4b7ab4c2188f]
- ADB commands (pm, am, cmd) with parameters containing control characters (newline, carriage return, null bytes) or exceeding length limits after official patch is applied. [d0fb4b7ab4c2188f]
- PackageInstaller sessions created from ADB (shell/root UID) where resulting installerPackageName contains unusual characters or fails `ParsingPackageUtils.validateName()` validation. [d0fb4b7ab4c2188f]

## Investigation path
1. **When reviewing a security patch, trace ALL input parameters that feed into the vulnerable code path, not just the ones explicitly mentioned in the patch notes or diff.** For CVE-2024-0044, the patch validated `params.installerPackageName` but missed the separate `installerPackageName` method parameter that was used as a fallback. [d0fb4b7ab4c2188f]

2. **Identify fallback logic where validated and unvalidated parameters merge.** Look for patterns like:
   ```java
   requestedValue = (params.value != null && isValid(params.value)) 
                    ? params.value 
                    : unvalidatedAlternative;
   ```
   The `unvalidatedAlternative` is your bypass candidate. [d0fb4b7ab4c2188f]

3. **Map all callers of the patched method to identify which ones pass attacker-controlled data through unvalidated parameters.** For Android system services, check:
   - Command-line tools (pm, am, cmd) and their argument parsing
   - Binder interfaces from other system components
   - Public SDK APIs (lowest priority if patch tests covered these)
   [d0fb4b7ab4c2188f]

4. **Review the patch's test cases for coverage gaps.** Check:
   - Do tests only exercise public APIs when privileged interfaces exist?
   - Do tests use the actual exploitation method (e.g., pm command) or only structured API calls (e.g., PackageInstaller Java API)?
   - Are tests comprehensive enough to catch all input vectors?
   For CVE-2024-0044, CTS tests used PackageInstaller API which doesn't expose the vulnerable `installerPackageName` parameter; the pm command that would have caught the bypass was not tested. [d0fb4b7ab4c2188f]

5. **Run the original public PoC against patched builds.** This is a first-order validation check. If the original exploit still works, you have a bypass. Multiple researchers reproduced CVE-2024-0044 on patched builds but didn't recognize they'd bypassed the patch, suggesting they expected it to fail and dismissed working results as test environment issues. [d0fb4b7ab4c2188f]

6. **For injection vulnerabilities, check whether validation functions are applied consistently.** If a package name validation function like `ParsingPackageUtils.validateName()` exists, grep for all package name inputs from untrusted sources and verify each one is validated. Command-line arguments to system services are often overlooked. [d0fb4b7ab4c2188f]

7. **Trace the order of operations: when are precondition checks (UID verification, permission checks) performed relative to vulnerable parameter assignment?** If attacker-controlled data is assigned to a variable before security checks occur, the checks may not prevent exploitation. In CVE-2024-0044, the Shell UID check happened after `requestedInstallerPackageName` was set from the unvalidated parameter. [d0fb4b7ab4c2188f]

8. **Build and test your bypass PoC on physical devices with the official patch applied.** Emulators may have different security policies or missing components. Test across Android 12 and 13 if patch applies to both versions. [d0fb4b7ab4c2188f]

9. **Document the control flow difference between patched and unpatched execution paths.** For CVE-2024-0044:
   - When `params.installerPackageName` is valid: uses validated value (patched path)
   - When `params.installerPackageName` is null/invalid: falls back to unvalidated `installerPackageName` argument (bypass path)
   [d0fb4b7ab4c2188f]

## Detection ideas
- Monitor for PackageInstaller sessions created from ADB (shell/root UID) where `installerPackageName` contains control characters (newline `\n`, carriage return `\r`, null bytes) or exceeds `MAX_PACKAGE_NAME_LENGTH`. [d0fb4b7ab4c2188f]

- Alert on pm/am/cmd command invocations with arguments containing control characters or failing standard validation functions (`ParsingPackageUtils.validateName()`, `PackageParser.isValidPackageName()`). [d0fb4b7ab4c2188f]

- Detect run-as command invocations from ADB where the target package name contains unusual characters or matches recently created PackageInstaller sessions with suspicious installer names. This is the post-exploitation phase after packages.list injection. [d0fb4b7ab4c2188f]

- Flag Android devices with security patch levels between the original CVE patch date and the bypass patch date that show:
  - PackageInstaller activity from ADB
  - run-as executions with unexpected package names
  - Unusual entries in `/data/system/packages.list`
  [d0fb4b7ab4c2188f]

## Response checks
- When a patch bypass is confirmed, immediately check whether your test suite would have caught it. If tests only exercise public APIs, add test cases using command-line tools (pm, am, cmd) and privileged binder interfaces.

- Audit other recent security patches for the same incomplete validation pattern: validation added to one parameter but not to related parameters or fallback paths.

- Review validation function usage across the codebase. If a validation function exists (like `ParsingPackageUtils.validateName()`), ensure all untrusted inputs of that type are validated, not just the ones mentioned in specific CVEs.

- For injection vulnerabilities (newline injection, command injection, path traversal), check all input sources to the vulnerable component: command-line arguments, binder calls, public APIs, configuration files.

- When a bypass is found via fallback logic, search the codebase for the pattern `condition ? validatedValue : potentiallyUnvalidatedValue` and audit each instance.

- Rotate credentials and investigate for exploitation if you find ADB-accessible devices (developer/test devices, rooted devices) with patch levels between the original CVE date and the bypass patch date.

## Pitfalls
- Distinction between params objects (caller-controlled parsed data) and method parameters (potentially system-component-sourced) is critical for Android framework code. The patch may validate the structured params object but miss raw method arguments from internal callers. [d0fb4b7ab4c2188f]

- Command-line tools (pm, am, cmd) often have additional parameters not exposed in public Java APIs. Test cases that only use PackageInstaller API cannot catch bypasses that require pm command arguments. [d0fb4b7ab4c2188f]

- When multiple security researchers reproduce a vulnerability on patched builds but don't report it, consider two possibilities:
  1. They assumed the patch would work and dismissed successful exploitation as environmental issues
  2. They didn't realize the patch was supposed to block their technique
  
  Always explicitly verify your patched build includes the security patch and the patch version matches the bulletin. [d0fb4b7ab4c2188f]

- Inadequate testing is a reliable bypass signal. If patch tests are shallow (only public APIs, no command-line tools, limited input variation), run the original PoC yourself rather than trusting the vendor's validation. [d0fb4b7ab4c2188f]

- CVE severity (this was a privilege escalation requiring ADB access) does not prevent real-world impact. Developer devices, test devices, and rooted consumer devices all provide ADB access. Treat incomplete patches seriously even for 'low likelihood' attack scenarios. [d0fb4b7ab4c2188f]

- Patch timing windows matter for disclosure. The bypass was reported May 2024, patched October 2024—a 5-month window where devices with March 2024 patches were still vulnerable. Track both original CVE date and bypass patch date when assessing exposure. [d0fb4b7ab4c2188f]

## Open questions
- Were there in-the-wild exploitation attempts of this bypass between March 2024 (original patch) and October 2024 (bypass patch)?
- What other Android security patches have similar incomplete validation patterns—are there systematic code patterns that predict bypasses?
- Does pm command's ability to customize installerPackageName represent an intentional privileged interface or a design oversight?
- Why did Google's internal testing not catch this during patch development, and what testing improvements would prevent similar issues?
- Are there other control-character injection vectors in Android system services beyond newline in package names?

## Sources
- d0fb4b7ab4c2188f-threat: https://blog.canyie.top/2024/10/08/CVE-2024-0044/