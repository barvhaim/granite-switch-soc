---
agent: webapp
version: 1
updated: '2026-12-15'
last_confirmed: '2026-12-15'
sources: 1
claims: 65
single_source_claims: 20
uncited_claims: 45
confidence: low
from_proposal: 20261127-083146.json
---

# SCSS/SASS Server-Side Compilation LFI

Applications that allow customization of themes or stylesheets through server-side compilation of SCSS/SASS may be vulnerable to local file inclusion when the compiler's @import directive is not restricted. By referencing arbitrary system files in an @import statement, attackers can cause compilation errors that expose file contents, or in some cases, include file content directly in compiled CSS output.

## When this applies

- Web platforms offering theme or stylesheet customization (CMS, portal builders, SaaS platforms)
- Developer portals and API management platforms
- Multi-tenant SaaS where tenants can customize branding/themes
- Any application compiling SCSS, SASS, or LESS server-side from user input
- Drupal 7-based platforms with SCSS theme support

## Triage signals

- Theme editor or stylesheet customization features
- Documentation mentioning SCSS, SASS, or LESS instead of plain CSS
- Compilation error messages mentioning sass-lang, node-sass, or similar compilers
- File upload accepting .scss or .sass extensions
- API endpoints with names like `/compile-theme`, `/process-styles`, `/build-css`
- Error responses showing file paths or compilation stack traces

## Investigation path

1. **Identify stylesheet customization feature** → Review platform documentation and UI for theme/style editing capabilities *(via platform documentation, feature enumeration)* → Look for indicators that server-side compilation is used (SCSS/SASS mentioned, compilation delay, preprocessing) [51350417275aac6d-webapp]
2. **Review SCSS/SASS language specification** → Research dangerous features in stylesheet languages *(via sass-lang.com documentation, SCSS reference)* → Identify @import, @use, and file-system access directives that might read arbitrary files [51350417275aac6d-webapp]
3. **Test @import with absolute paths** → Submit stylesheet with `@import '/etc/passwd';` or similar system file reference *(via theme editor, file upload, or API endpoint)* → Check if compilation fails with error exposing file contents [51350417275aac6d-webapp]
4. **Test path traversal variations** → Try multiple path formats to bypass restrictions *(via theme customization interface)*:
   - Absolute paths: `/etc/shadow`, `/proc/self/environ`
   - Relative paths with traversal: `../../../etc/passwd`
   - Files without extensions (compiler tries .scss, .sass, .css automatically)
   - URL schemes: `file:///etc/passwd`, `http://attacker.com/malicious.scss`
5. **Analyze error messages** → Examine compilation error responses for information disclosure *(via HTTP response body, error logs)* → Error messages may contain full file content, partial content, or confirm file existence [51350417275aac6d-webapp]
6. **Test for file write capabilities** → If compilation allows @import from URLs, test if output can be written to predictable locations *(via importing attacker-controlled SCSS with executable content)* → Check for RCE potential through template engines or executable CSS injection
7. **Enumerate sensitive targets** → Test access to application-specific files *(via @import variations)*:
   - Application config: `config/database.yml`, `settings.php`, `.env`
   - Source code: `../app/models/user.rb`, `index.php`
   - Credentials: SSH keys, AWS credentials, API keys in config files
   - Other tenant data in multi-tenant systems

## Common vulnerable patterns

- **Unrestricted @import directive**: Compiler allows @import of arbitrary filesystem paths without sandboxing [51350417275aac6d-webapp]
- **Verbose error messages**: Compilation errors include full file contents or stack traces revealing sensitive paths [51350417275aac6d-webapp]
- **Multi-tenant shared compilation**: Single compiler instance processes stylesheets for multiple customers without isolation
- **Root-level access**: Compilation process runs with elevated privileges allowing access to system files [51350417275aac6d-webapp]

## Proof of impact

- **System file access**: Demonstrate reading `/etc/shadow` or `/etc/passwd` to prove root-level file access [51350417275aac6d-webapp]
- **Application credentials**: Extract database passwords, API keys, or service credentials from config files
- **Source code disclosure**: Read application source to identify additional vulnerabilities
- **Multi-tenant data access**: In shared environments, attempt to read other tenants' configuration or theme files
- **Privilege level**: Document the effective user running the compilation process (from `/proc/self/environ` or similar)

## Detection ideas

- Monitor SCSS/SASS compilation logs for @import statements referencing absolute paths or paths outside designated theme directories
- Alert on compilation errors that include filesystem content in error messages
- Detect @import directives containing path traversal sequences (`../`, `..\`)
- Flag compilation requests attempting to import from `/etc/`, `/proc/`, `/root/`, or other sensitive directories
- Monitor for @import with URL schemes (http://, file://) that may indicate SSRF attempts
- Log compilation process file access and alert on reads outside whitelisted directories

## Pitfalls

- Not all SCSS compilers allow filesystem access; some sandboxed implementations may be safe
- Error messages alone may not constitute exploitable LFI if file contents aren't disclosed
- Some platforms only compile SCSS in development mode or with specific permissions
- File read access doesn't always lead to RCE; document what files are accessible and their sensitivity
- Multi-tenant isolation may prevent cross-tenant file access even if system files are readable
- Testing on production may expose real customer data; use test/sandbox environments when possible

## Related techniques

- Classic path traversal and LFI via file parameters
- SSRF via @import with remote URLs
- Server-side template injection in other preprocessors (LESS, Stylus)
- XXE in CSS processors that parse XML
- Remote code execution via SASS functions or inline Ruby/JavaScript in compilers

## Real-world cases

- Apigee Developer Portals (Google VRP): Drupal 7-based portals allowed SCSS customization with unrestricted @import directive. Testing `@import '/etc/shadow';` caused compilation failure with error message exposing complete file contents, confirming root-level read access. Fixed within hours of disclosure. [51350417275aac6d-webapp]

## Takeaways

- When a web app offers server-side compilation of user-controlled stylesheets (SCSS, SASS, LESS), immediately test @import or similar include directives with absolute paths to sensitive files like /etc/passwd or /etc/shadow [51350417275aac6d-webapp]
- Server-side compilation errors often leak file contents in verbose error messages; test with invalid syntax after including arbitrary files to trigger error paths [51350417275aac6d-webapp]
- On platforms that allow theme or template customization, check the documentation for the template language being used and identify any file-system access primitives like imports, includes, or file reads [51350417275aac6d-webapp]
- Test SCSS @import with variations: absolute paths (/etc/shadow), relative paths with traversal (../../../etc/passwd), and files without extensions (since SCSS tries multiple extensions) [51350417275aac6d-webapp]
- Apigee portals (*.apigee.io) and similar API management platforms with developer portal features are promising targets for server-side injection through customization features [51350417275aac6d-webapp]
- Fast remediation time (hours) suggests the vulnerability was in a shared infrastructure component affecting multiple tenants; similar multi-tenant SaaS platforms may have comparable attack surface [51350417275aac6d-webapp]
- Review SASS/SCSS language specification for other dangerous features beyond @import, such as inline Ruby/JavaScript execution in some compiler implementations, @use directive, and custom functions [51350417275aac6d-webapp]

## Open questions

- Could the @import be used to trigger SSRF by referencing remote URLs instead of local files? [51350417275aac6d-webapp]
- Were other tenants' portal data accessible through this LFI, or was it sandboxed per customer? [51350417275aac6d-webapp]
- Did the vulnerability allow writing files or only reading them through error messages? [51350417275aac6d-webapp]
- What other files could be read beyond /etc/shadow—application configuration, database credentials, or source code? [51350417275aac6d-webapp]
- Do LESS and Stylus compilers have similar @import vulnerabilities, or is this specific to SASS implementations?

## Sources

- [51350417275aac6d-webapp](https://offensi.com/2019/01/31/lfi-in-apigee-portals/)