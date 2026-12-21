---
agent: vuln
version: 1
updated: '2026-12-15'
last_confirmed: '2026-12-15'
sources: 1
claims: 33
single_source_claims: 24
uncited_claims: 9
confidence: low
from_proposal: 20261210-081902.json
---

# glibc Environment Variable Sanitization Bypass: Format-String Injection via Character Encoding

## When it applies
- Auditing setuid/setgid programs on Linux, especially environment variable handling in secure-execution mode (AT_SECURE)
- Reviewing glibc or other C library code that processes environment variables for privileged programs
- Investigating privilege escalation vulnerabilities involving locale, charset, or message translation
- Analyzing character-encoding conversion as a potential code-execution primitive

## Root cause in one sentence
glibc fails to sanitize the `OUTPUT_CHARSET` environment variable for setuid programs running in secure-execution mode (AT_SECURE), allowing an attacker to specify a non-ASCII-compatible encoding (like ISO-2022-JP) that converts benign input characters into format-string specifiers (`%s%s`) when translated messages are passed to `printf`. [180c455b0154719c-vuln]

## How it was found
Ozgun Kultekin performed a code audit of glibc's secure-execution mode environment variable sanitization, specifically examining which variables are removed from the environment passed to setuid programs. He discovered that `OUTPUT_CHARSET` was not in the sanitization list, then traced how it affects message translation and tested encoding conversion to find that ISO-2022-JP katakana characters produce format-string metacharacters. [180c455b0154719c-vuln]

## Trust boundaries
- **Local user → setuid program:** Attacker with local shell access can set environment variables before executing setuid binaries to gain privileges.
- **Environment variables → glibc secure-execution sanitization:** AT_SECURE mode is supposed to strip dangerous environment variables, but `OUTPUT_CHARSET` was missed.
- **Character encoding conversion → format-string syntax:** glibc's encoding conversion can transform benign bytes in one charset into format specifiers in another, creating an injection primitive. [180c455b0154719c-vuln]

## Investigation path
1. **Enumerate all environment variables consumed by glibc.** Grep glibc source for `getenv()` and `secure_getenv()` calls. List every variable read by glibc subsystems: localization (LANG, LC_*, OUTPUT_CHARSET), memory (MALLOC_*), threading (PTHREAD_*), debugging (LD_DEBUG, LD_TRACE_*), paths (LD_LIBRARY_PATH, LD_PRELOAD), and others. [180c455b0154719c-vuln]
2. **Check AT_SECURE sanitization list.** Find the code that strips environment variables when `__libc_enable_secure` is set (AT_SECURE mode for setuid/setgid programs). Verify that every variable identified in step 1 is either in the sanitization list or has a documented reason for being safe. [180c455b0154719c-vuln]
3. **Trace how `OUTPUT_CHARSET` affects execution.** Follow the code path from `getenv("OUTPUT_CHARSET")` through message translation (`gettext`, `dgettext`, etc.) to where translated messages are used. Check if any path can pass the translated string to `printf` as a format argument. [180c455b0154719c-vuln]
4. **Test character-encoding conversion for injection.** For each encoding that `OUTPUT_CHARSET` can specify, test whether converting specific input bytes produces format-string metacharacters (`%s`, `%n`, `%x`, etc.) or other dangerous syntax (shell metacharacters, SQL, etc.). ISO-2022-JP is a known case; check ISO-2022-CN, ISO-2022-KR, and other stateful or multi-byte encodings. [180c455b0154719c-vuln]
5. **Enumerate setuid programs with translated message output.** Find setuid binaries in common Linux distributions that call `gettext()` or similar functions and print translated messages. Check if any pass the message to `printf` without a format string literal. [180c455b0154719c-vuln]
6. **Build proof-of-concept for format-string injection.** Set `OUTPUT_CHARSET=ISO-2022-JP` and craft input that, when translated and converted, produces `%s%s` or other format specifiers. Run a vulnerable setuid program and confirm that `printf` consumes stack arguments. [180c455b0154719c-vuln]
7. **Assess exploitability for privilege escalation.** Determine whether the format-string injection provides sufficient primitives (arbitrary read, write, or control-flow hijack) to escalate from local user to root or other privileged account. [180c455b0154719c-vuln]

## Variant hypotheses
- **Other unsanitized glibc environment variables.** When auditing, check not just `OUTPUT_CHARSET` but every variable read by glibc. Focus on variables controlling data transformation (charsets, locales, formats, parsers) rather than obvious ones like `PATH` or `LD_LIBRARY_PATH` which are well-known. [180c455b0154719c-vuln]
- **Other character encodings producing dangerous syntax.** If ISO-2022-JP produces format specifiers, test ISO-2022-CN, ISO-2022-KR, UTF-7, and other encodings with escape sequences or stateful switching. Check if any produce shell metacharacters, SQL syntax, or scripting delimiters. [180c455b0154719c-vuln]
- **Other library functions affected by encoding.** Beyond message translation, check if glibc's string functions (`strtol`, `strftime`, `scanf`, etc.) or printf-family functions are influenced by `OUTPUT_CHARSET` or similar variables. [180c455b0154719c-vuln]
- **Similar bugs in other C libraries.** Check musl libc, uClibc, dietlibc, and BSD libc for similar environment variable sanitization gaps in setuid/setgid contexts. [180c455b0154719c-vuln]

## Exploitability
Local privilege escalation. The bug requires:
1. Local shell access to set environment variables.
2. A setuid program that calls `gettext()` or similar and passes translated messages to `printf` as a format string.
3. The ability to control input that affects the translated message content.

No public exploits or in-the-wild usage have been reported as of December 2026. The bug existed since November 2000 (26 years), suggesting the preconditions are non-trivial to meet. [180c455b0154719c-vuln]

## Detection ideas
- **Monitor setuid executions with unusual OUTPUT_CHARSET.** At `execve()` time for setuid programs, check if `OUTPUT_CHARSET` is set to a non-standard value, especially non-ASCII-compatible encodings like ISO-2022-JP, ISO-2022-CN, ISO-2022-KR. [180c455b0154719c-vuln]
- **Alert on format-string crashes in setuid programs.** Track segfaults or memory corruption in setuid processes that call `printf`-family functions, especially if preceded by `gettext()` or message translation. [180c455b0154719c-vuln]
- **Audit environment variables in privileged contexts.** Log the full environment for setuid/setgid program executions and flag unusual variables that affect glibc behavior. [180c455b0154719c-vuln]

## Pitfalls
- **Long-lived bugs often have complex preconditions.** This bug survived 26 years because it requires multiple conditions: setuid program + translated message in printf + attacker-controlled input + format-string vulnerability. Don't dismiss old code as "would have been found already"—audit systematically. [180c455b0154719c-vuln]
- **Environment variable sanitization is easy to get wrong.** Allowlisting (strip everything except known-safe variables) is safer than denylisting (strip known-dangerous variables). Many bugs result from incomplete denylists. [180c455b0154719c-vuln]
- **Character-encoding conversion is an underexplored attack surface.** Most security research focuses on parsing and validation, but encoding conversion itself can inject syntax even when input is benign. [180c455b0154719c-vuln]

## Takeaways
- When auditing setuid/setgid programs, enumerate all environment variables consumed by libraries they link against, not just the application itself. Libraries like glibc handle localization, memory allocation, threading—each subsystem may read variables. [180c455b0154719c-vuln]
- To find environment variable sanitization bypasses, grep for `getenv()` calls in library code that runs in privileged contexts, then verify each variable is in the AT_SECURE sanitization list. Focus on variables controlling data transformation (charsets, locales, formats). [180c455b0154719c-vuln]
- Character-encoding conversion can be a code-execution primitive: when converting between encodings, some byte sequences in the target encoding may read as executable syntax (format strings, shell metacharacters, SQL, scripting) even if the source was benign. [180c455b0154719c-vuln]
- Format-string bugs can be introduced indirectly: even when application code never uses user input as a format string, check if library functions (like message translation) can convert attacker-controlled data into format specifiers through encoding conversion. [180c455b0154719c-vuln]
- When reviewing patches for environment variable handling, check not just what variables are added to sanitization lists, but whether entire categories were missed. `OUTPUT_CHARSET` was likely overlooked because it seemed like a display preference, not a security boundary. [180c455b0154719c-vuln]
- To hunt variants: grep glibc for `getenv()` in subsystems (locale, charset, format), verify AT_SECURE strips them, test non-ASCII encodings (ISO-2022-*, UTF-7) for syntax injection, and enumerate setuid programs calling `gettext()` → `printf()`. [180c455b0154719c-vuln]

## Sources
- 180c455b0154719c-vuln: https://thehackernews.com/2026/12/26-year-old-glibc-flaw-could-let-local.html (CVE-2026-136270: glibc OUTPUT_CHARSET sanitization bypass, format-string injection via ISO-2022-JP encoding)
