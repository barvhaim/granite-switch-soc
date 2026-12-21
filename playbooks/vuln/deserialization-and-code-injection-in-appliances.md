---
agent: vuln
version: 16
updated: '2026-12-15'
last_confirmed: '2026-12-15'
sources: 3
claims: 78
single_source_claims: 43
uncited_claims: 35
confidence: low
from_proposal: 20261214-081234.json
---

# Deserialization and Code Injection in Appliance and Enterprise Software

## When it applies
- Auditing enterprise applications, medical software, or appliances built on dynamic languages (Perl, Python, Ruby, PHP)
- Reviewing HTTP APIs that exchange serialized objects (Java, Python pickle, PHP serialize)
- Investigating RCE vulnerabilities in admin panels or privileged functions
- File upload handlers in web frameworks that invoke external parsers/decoders (ImageMagick, FFmpeg, LibreOffice)
- Modern web frameworks (Next.js, Express, Koa) with middleware-based authentication/authorization

## Root cause patterns

### 1. Dynamic code evaluation with user input
Functions that evaluate user-supplied expressions or code snippets without sandboxing:
- Perl: `eval($user_input)`
- Python: `eval()`, `exec()`, `compile()`
- Ruby: `eval()`, `instance_eval()`
- PHP: `eval()`, `assert()` (before PHP 7), `create_function()`

Often found in template engines, report generators, expression evaluators, and configuration parsers. [24173a7618a313d7-vuln]

### 2. Dynamic module/class loading from untrusted input
Importing modules or classes whose names come from user input:
- Perl: `require "$user_input"`
- Python: `__import__(user_input)`, `importlib.import_module()`
- PHP: `include($_GET['module'])`

Common in plugin systems, routing frameworks, and dynamic dispatchers. [24173a7618a313d7-vuln]

### 3. Unsafe deserialization
Deserializing objects from untrusted sources without type whitelisting:
- Java: `ObjectInputStream.readObject()` without filtering
- Python: `pickle.loads()` from network/user input
- PHP: `unserialize()` on user-controlled data
- Ruby: `Marshal.load()`

Gadget chains (ysoserial, phpggc, etc.) convert deserialization into RCE. [24173a7618a313d7-vuln]

### 4. Unrestricted format handler/coder selection in file processors
File upload handlers that pass untrusted content to powerful libraries (ImageMagick, FFmpeg, LibreOffice) without restricting which internal decoders/coders can be invoked. The library selects handlers based on file content or metadata, and some handlers act on external resources (read/write files, execute scripts, fetch URLs) rather than just processing the image/document. [eeeb8b0c17d40904-vuln]

Examples:
- ImageMagick MSL coder: scripting language that reads and writes files named in the script
- ImageMagick URL coder: fetches remote URLs
- ImageMagick MVG, TEXT, LABEL coders: can reference external files or execute text-rendering commands
- FFmpeg format selection via file extension in temporary filenames [eeeb8b0c17d40904-vuln]

### 5. Middleware authentication bypass via internal header injection
Framework middleware that trusts special internal headers (used for routing, subrequests, or inter-middleware communication) when those headers can be supplied by external clients. The middleware assumes headers with specific prefixes or names originated from the framework itself rather than from untrusted requests. [402d2a2eb9e2f196-vuln]

Examples:
- Next.js: `x-middleware-subrequest` header with repeated 'middleware' values bypasses authentication checks
- Express/Koa: custom headers for internal routing that influence authorization decisions

## Investigation path

### Dynamic code evaluation
1. **Grep for eval functions**: Search source code for `eval`, `exec`, `assert`, `create_function`, `compile` in the target language. Exclude test files and comments. [24173a7618a313d7-vuln]
2. **Trace input to eval**: For each eval call, trace backwards to determine the source of the evaluated string. Is it user-controlled? Does it pass through sanitization? [24173a7618a313d7-vuln]
3. **Check context and privileges**: What privileges does the process have when eval executes? Many appliances run web servers or handlers as root. [24173a7618a313d7-vuln]
4. **Test injection**: Craft payloads that inject code execution (e.g., Perl: `1; system('id'); 1`, Python: `__import__('os').system('id')`). Confirm execution with output capture or side-channel (DNS exfiltration, HTTP callback).
5. **Example from CGM CLININET**: `ConvExpr` function processed Perl expressions into RTF without sanitization, allowing authenticated users to inject arbitrary Perl code executed with root privileges. [24173a7618a313d7-vuln]

### Dynamic module loading
1. **Grep for import/require with variables**: Search for `require`, `import`, `__import__`, `importlib.import_module`, `include` where the module name is constructed from a variable. [24173a7618a313d7-vuln]
2. **Check if module name is user-controlled**: Trace the module name back to request parameters, query strings, HTTP headers, or other untrusted sources.
3. **Test arbitrary module loading**: Provide module names that execute code on import (Python packages with `__init__.py` side effects, Perl modules with BEGIN blocks).
4. **Example from CGM CLININET**: `RunCGI.pm` dynamically imported modules specified in query parameters and executed code, allowing RCE with root privileges from adjacent network. [24173a7618a313d7-vuln]

### Unsafe deserialization
1. **Identify deserialization endpoints**: Look for API endpoints or internal RPC mechanisms that accept serialized objects. Common indicators: `ObjectInputStream`, `pickle.loads`, `unserialize`, `Marshal.load`, `readObject`. [24173a7618a313d7-vuln]
2. **Check for type filtering**: Modern safe deserialization requires whitelisting allowed classes. Check for `ObjectInputFilter` (Java 9+), custom validators, or libraries like `serial-killer`.
3. **Enumerate available gadget chains**: Run ysoserial (Java), phpggc (PHP), or similar tools against the application's classpath/dependencies to identify gadget chains.
4. **Test RCE via deserialization**: Craft serialized payloads using gadget-chain tools, send to the endpoint, confirm code execution.
5. **Example from CGM CLININET**: Administrative HTTP API used Java object serialization for data exchange; crafted serialized objects from local network triggered deserialization leading to root-level RCE. [24173a7618a313d7-vuln]

### Unrestricted format handler selection
1. **Enumerate file upload handlers and their parsers**: Identify all code paths where user uploads reach external libraries (ImageMagick, FFmpeg, Ghostscript, LibreOffice, Tesseract OCR). Trace from upload endpoint through processing pipeline. [eeeb8b0c17d40904-vuln]
2. **Check which handlers/coders can be invoked**: For ImageMagick, check whether application or system policy restricts coders via `policy.xml`. For FFmpeg, check if filename extensions in temp files are preserved (allows attacker to control format selection). [eeeb8b0c17d40904-vuln]
3. **Enumerate dangerous handlers**: ImageMagick MSL, URL, MVG, TEXT, LABEL, WIN, SHOW, Ghostscript-related coders; FFmpeg decoders that parse external references. Check ImageMagick documentation and policy examples for known-dangerous coders. [eeeb8b0c17d40904-vuln]
4. **Verify trust boundaries**: Does the application invoke analysis/conversion **before application code runs**? Rails Active Storage runs ImageMagick analyzer on attach, requiring only file upload to trigger. [eeeb8b0c17d40904-vuln]
5. **Test coder invocation**: Upload crafted files (SVG with MSL script, files with specific extensions) and observe which handlers process them. Use ImageMagick `identify -verbose` or similar to see coder selection. [eeeb8b0c17d40904-vuln]
6. **Check for file read/write primitives**: MSL coder can read arbitrary files the app process can access (including secret_key_base, credentials, database configs) and write arbitrary files to disk. Test both read and write. [eeeb8b0c17d40904-vuln]

### Middleware authentication bypass via header injection
1. **Enumerate framework-internal headers**: Identify all HTTP headers that the framework uses for internal routing, middleware communication, or authentication state. Common patterns: `x-middleware-*`, `x-invoke-*`, `x-nextjs-*`, `x-forwarded-*`, `x-original-*`. [402d2a2eb9e2f196-vuln]
2. **Trace header usage in authentication/authorization logic**: For each internal header, check if middleware reads it to make security decisions. Look for patterns where header presence or value bypasses normal authentication checks. [402d2a2eb9e2f196-vuln]
3. **Test external header injection**: Send requests with crafted internal headers from external clients. For Next.js CVE-2025-29927, inject `x-middleware-subrequest` header with repeated 'middleware' values to bypass authentication. [402d2a2eb9e2f196-vuln]
4. **Check for header validation**: Verify whether the framework validates that internal headers actually originated from framework components rather than external requests. Many frameworks trust headers by prefix without origin validation. [402d2a2eb9e2f196-vuln]
5. **Test protected routes**: For each protected route (admin panels, APIs, backend directories), attempt access with injected headers. Monitor for successful access without credentials. [402d2a2eb9e2f196-vuln]
6. **Example from CVE-2025-29927**: Directory fuzzing discovered `/backend` route with 302 redirect to `/auth/signin`. Technology fingerprinting identified Next.js. Injecting `x-middleware-subrequest: middleware,middleware` bypassed authentication and granted direct access to admin panel. [402d2a2eb9e2f196-vuln]

## Variant hypotheses
- If one eval path exists (expression evaluator), check for similar patterns in report generators, formula parsers, templating engines, and config processors in the same codebase [24173a7618a313d7-vuln]
- When one dynamic import point is found (query parameter), check other parameters and routing logic for similar patterns [24173a7618a313d7-vuln]
- If Java deserialization is found in one API, check all RPC mechanisms, message queues, and caching layers (Redis, Memcached) for serialized object exchange
- Other Perl applications using CGI.pm or similar frameworks may have RunCGI.pm-style dynamic module loading
- When ImageMagick coder abuse is found in one framework (Rails Active Storage), check other web frameworks with file upload processing: Django (Pillow), Flask (Pillow or ImageMagick), ASP.NET (System.Drawing or ImageMagick.NET), Laravel (Intervention Image), WordPress (GD or ImageMagick). [eeeb8b0c17d40904-vuln]
- If file extension preservation enables decoder selection in one component (Active Storage temp files), check other upload handlers: avatar processing, document conversion, thumbnail generation, backup extraction. [eeeb8b0c17d40904-vuln]
- When Next.js middleware bypass is found via x-middleware-subrequest header, check other Next.js-internal headers (x-invoke-path, x-nextjs-data, x-middleware-prefetch) and test if they affect authorization decisions. [402d2a2eb9e2f196-vuln]
- Other JavaScript frameworks with middleware systems (Express, Koa, Fastify) may have similar internal headers for routing or subrequests that can be injected by external clients. [402d2a2eb9e2f196-vuln]

## Detection ideas
- Monitor for suspicious subprocesses spawned by application servers (web servers executing `bash`, `sh`, `cmd.exe`, `powershell`)
- Alert on network traffic from application server processes to unexpected destinations (reverse shells, DNS exfiltration)
- Log deserialization errors and exceptions; gadget-chain exploitation often produces stack traces before succeeding
- File integrity monitoring for creation of web shells (`.pl`, `.py`, `.php`, `.jsp` files written by application processes)
- Monitor ImageMagick invocations for use of blocked coders (MSL, URL, MVG, TEXT, LABEL, WIN, SHOW, Ghostscript-related). Check policy loading at application start. [eeeb8b0c17d40904-vuln]
- Alert on file I/O during upload processing that reads/writes outside expected upload directories (e.g., reads to /etc, ~/.ssh, application config directories). [eeeb8b0c17d40904-vuln]
- Monitor HTTP requests to protected routes (admin, backend, dashboard, api) containing framework-internal headers (x-middleware-*, x-invoke-*, x-nextjs-*) that return successful responses. [402d2a2eb9e2f196-vuln]
- Alert on requests with x-middleware-subrequest header to Next.js applications, especially when header value contains repeated 'middleware' or similar patterns. [402d2a2eb9e2f196-vuln]

## Pitfalls
- Code injection in "admin-only" functions is still high severity if the admin interface is reachable from local network or via CSRF/XSS chains
- Deserialization bugs are sometimes dismissed as requiring "authenticated" or "trusted" input, but in many architectures (HL7 message handlers, inter-service RPC), the attacker can inject serialized objects from adjacent network positions [24173a7618a313d7-vuln]
- Not all eval usage is exploitable; template engines and DSLs may have restricted contexts. Always test actual code execution, not just presence of eval.
- ImageMagick policy.xml on system level may not be loaded by application (check application initialization code). Rails patch adds explicit policy via environment variable. [eeeb8b0c17d40904-vuln]
- File upload handlers that only validate MIME type or file extension are insufficient—content-based coder selection happens **after** those checks. [eeeb8b0c17d40904-vuln]
- Any header starting with "X-" is client-controllable unless your reverse proxy is explicitly configured to strip and re-add it based on connection source. Framework-internal headers must be validated for origin, not just presence. [402d2a2eb9e2f196-vuln]

## Takeaways
- When auditing file upload handlers, check not just what the application does with the file, but what coders/decoders/parsers the underlying library might invoke based on file content. Library default behavior may be more permissive than application intends. [eeeb8b0c17d40904-vuln]
- Trust boundaries exist between user uploads and privileged file operations. Any code path that passes untrusted uploads to powerful tools (ImageMagick, FFmpeg, LibreOffice) without restricting which handlers they invoke is a candidate for format confusion and coder abuse bugs. [eeeb8b0c17d40904-vuln]
- To find variants of ImageMagick coder abuse in file processing integrations: grep for calls to ImageMagick/GraphicsMagick in upload handling code, check if coders are restricted via policy, test whether attacker-controlled content can select coders like MSL, URL, MVG, TEXT that operate on external resources or scripts rather than the image itself. [eeeb8b0c17d40904-vuln]
- File extension preservation in temporary files is a trust boundary violation when those extensions influence decoder selection. Grep for temp file creation in upload handlers and check if original extension is kept when passing to format-guessing tools. [eeeb8b0c17d40904-vuln]
- For Perl/Python/Ruby applications: when auditing, check that all directory/path operations validate against base folder restrictions, especially in admin-accessible scripting APIs and programmatic interfaces where validation might be assumed but not implemented [24173a7618a313d7-vuln]
- In products with both UI and scripting interfaces, verify that path validation is consistently applied across all code paths; scripting APIs often lack the same input validation present in web UIs [24173a7618a313d7-vuln]
- When auditing middleware-based authentication, check if the framework trusts any special headers for internal communication. Test whether external clients can inject those headers to bypass authentication. [402d2a2eb9e2f196-vuln]
- Directory fuzzing that discovers protected routes with authentication redirects should trigger framework identification and research of known authentication bypass CVEs for that framework. [402d2a2eb9e2f196-vuln]

## Sources
- 24173a7618a313d7-vuln: https://cert.pl/en/posts/2026/10/CVE-2025-30043/ (CGM CLININET Perl eval CVE-2025-30045, dynamic import CVE-2025-30050, Java deserialization CVE-2025-30047)
- eeeb8b0c17d40904-vuln: https://thehackernews.com/2026/11/critical-rails-flaw-lets-attackers.html (Rails Active Storage ImageMagick MSL coder arbitrary file read/write, CVE not yet assigned, affects apps using :mini_magick variant processor)
- 402d2a2eb9e2f196-vuln: https://infosecwriteups.com/cve-2025-29927-authentication-bypass-on-komdigi-subdomain-3a640a3fedfc (CVE-2025-29927: Next.js middleware authentication bypass via x-middleware-subrequest header injection, discovered on government subdomain redacted.komdigi.go.id)
