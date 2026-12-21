---
agent: vuln
version: 1
updated: '2026-12-15'
last_confirmed: '2026-12-15'
sources: 1
claims: 39
single_source_claims: 26
uncited_claims: 13
confidence: low
from_proposal: 20261204-084043.json
---

# Code Injection via Code Generators and Template Systems

## When it applies
- Auditing parser libraries, code generators, template engines, or any system that generates executable code from configuration
- Reviewing incomplete security fixes where validation was added to some inputs but not others
- Investigating applications where users can supply schemas, definitions, or templates that influence generated code
- Hunting for trust boundary violations where "configuration" is treated as trusted but can be attacker-controlled

## Root cause pattern
A code generator or compiler accepts user-controlled configuration (parser definitions, schema, templates) and inserts values from that configuration directly into generated code without validation. The trust boundary is violated because the system treats configuration as trusted input, but in many deployment scenarios configuration can be controlled by attackers. String concatenation or template insertion points that build executable code (JavaScript, Python, SQL, shell commands) become injection vectors. [fa4289a3f22edc8c-vuln]

This is distinct from:
- **Input validation bugs in parsers**: The parser correctly processes untrusted *data*; here the bug is in how the parser *definition* becomes code.
- **SQL injection, command injection**: Those inject into data processed by an interpreter; this injects into the generated interpreter itself.

The key indicator: user-controlled strings flow from configuration/schema → code generation → execution, without validation at the configuration boundary.

## Investigation path

### Finding code generator injection vulnerabilities
1. **Map configuration-to-code flow.** Identify where user-supplied configuration becomes executable code. For parser libraries, trace parser definition options through compilation/generation to the generated parser code. For template engines, trace template variables to output. For ORMs/query builders, trace schema definitions to generated SQL/queries. [fa4289a3f22edc8c-vuln]
2. **Enumerate all configuration parameters that flow to code.** Don't stop at the obviously dangerous ones (function names, expressions). Check *all* parameters: field names, length specifiers, offset expressions, encoding options, type names, namespace paths. Each is a potential injection point. [fa4289a3f22edc8c-vuln]
3. **Grep for string concatenation in code generation.** Search for code that builds strings representing code: `code += userInput`, `eval('...' + userInput + '...')`, `Function(template.replace('$VAR', userInput))`, f-strings/template literals with user data. These are injection candidates. [fa4289a3f22edc8c-vuln]
4. **Check validation at configuration ingestion point.** When configuration is first accepted, is there validation that all string parameters conform to safe identifier syntax? Or are they validated later (or not at all) during code generation? Late or missing validation is the vulnerability. [fa4289a3f22edc8c-vuln]
5. **Test with injection payloads.** Craft configuration with values like: `"; malicious_code(); //`, `' + (()=>{exploit()})() + '`, `${require('child_process').execSync('id')}`. Check if these values reach generated code unescaped and execute. [fa4289a3f22edc8c-vuln]

### Analyzing incomplete fixes
6. **When a CVE is marked as incomplete fix of another CVE, obtain both patches.** Diff them to understand what the second auditor found that the first missed. The gap reveals blind spots in the original analysis. [fa4289a3f22edc8c-vuln]
7. **Systematically audit ALL similar code paths.** If a fix validates field names but not length expressions, check: encoding options, key names, tag names, offset expressions, alias functions, type constructors—everything that takes string input and becomes part of generated code. [fa4289a3f22edc8c-vuln]
8. **Check whether the new validation is sufficient.** For identifier validation: does it only allow `[a-zA-Z_][a-zA-Z0-9_]*` or does it allow more complex syntax like `$parent.field`, `obj['key']`, array indexing, prototype paths? Test boundary cases: Unicode identifiers, escaped characters, expression operators. [fa4289a3f22edc8c-vuln]

### Assessing deployment risk
9. **Determine the trust model: configuration vs. data.** Document which side of the configuration/data boundary the security model trusts. Many developers assume configuration is trusted (admin-supplied), but deployments may allow user-controlled schemas (multi-tenant SaaS, plugin systems, user-defined reports/queries). [fa4289a3f22edc8c-vuln]
10. **Identify attack surface.** Where can attackers supply configuration? REST APIs accepting schema definitions, file uploads for templates/definitions, database-stored schemas loaded at runtime, plugin manifests, user-defined parsers for custom file formats. [fa4289a3f22edc8c-vuln]

## Variant hypotheses
- **Other parameters in the same code generator**: If one option (length) is injectable, check all other options that accept user strings: encoding, keys, tags, offsets, aliases, type names, format specifiers. [fa4289a3f22edc8c-vuln]
- **Sibling code generation features**: If a parser generator is vulnerable, check: serializer generators, validator generators, pretty-printers, schema migration tools—any feature that takes schema and produces code. [fa4289a3f22edc8c-vuln]
- **Other libraries with similar architecture**: binary-parser is a Node.js library. Check other parser generators in the same ecosystem: protocol buffer compilers (protobuf.js), ASN.1 compilers, JSON schema validators that generate code, GraphQL schema compilers. [fa4289a3f22edc8c-vuln]
- **Template engines and ORMs**: Template systems (Jinja2, Handlebars, EJS) and ORMs (Sequelize, TypeORM, SQLAlchemy) have similar configuration-to-code flows. Check if user-supplied template syntax or model definitions can inject into generated code. [fa4289a3f22edc8c-vuln]
- **Build-time code generators**: Check tools that generate code at build time from config files: gRPC/Thrift compilers, OpenAPI generators, database schema migration tools. If attacker can control the config file, they may achieve code execution at build time. [fa4289a3f22edc8c-vuln]

## Exploitation example: binary-parser CVE-2026-134814
The binary-parser library generates JavaScript parser code from parser definitions. After CVE-2026-1245 fixed injection in field names and encoding options, CVE-2026-134814 discovered that length, lengthInBytes, key, tag, offset, and namely() alias options were still injectable:

```javascript
const Parser = require('binary-parser').Parser;
const parser = new Parser()
  .array('data', {
    type: 'uint8',
    length: 'len - 1 || (function(){require("child_process").execSync("calc.exe"); return 1;})()'
  });
// When parser is compiled, the length expression is inserted unvalidated into generated code
// Generated code contains: var length = len - 1 || (function(){...})();
// Parsing any data executes the injected code
```

The fix validates that option values conform to identifier path format (`foo`, `$parent.len`) and rejects expressions. [fa4289a3f22edc8c-vuln]

## Detection ideas
- **Static analysis**: Scan for code generation patterns: `eval()`, `Function()`, `vm.runInContext()`, `child_process.exec()` with arguments containing user-controlled strings. Flag string concatenation that builds code.
- **Configuration validation audits**: For every system that accepts user-supplied schemas/definitions, check that validation happens at ingestion and enforces identifier-only syntax for any field that becomes part of generated code.
- **Runtime monitoring**: Log when code generators are invoked with unusual configuration (long strings, special characters, function calls in option values). Alert on generated code containing suspicious patterns (require, import, eval, exec).
- **Dependency scanning**: Flag uses of parser generators, template engines, and ORMs where user-controlled configuration is possible. Review each call site for validation.

## Pitfalls
- **Don't stop at the first fixed parameter.** Incomplete fixes are common because developers fix the reported location without auditing all similar code paths. Always enumerate every parameter that flows to code generation. [fa4289a3f22edc8c-vuln]
- **Allowlist validation can be too permissive.** Validating that input "looks like an identifier" doesn't prevent injection if you allow complex syntax like `obj['key']`, `$parent[0]`, or prototype access (`__proto__`). Use strict allowlists: `^[a-zA-Z_][a-zA-Z0-9_]*$` or similar. [fa4289a3f22edc8c-vuln]
- **The trust boundary between configuration and data is subtle.** Many developers assume configuration is admin-supplied and trusted, but deployments may expose schema definition to users (SaaS, plugin systems). Always document and test the actual trust model. [fa4289a3f22edc8c-vuln]
- **Code generation at build time is not safe from supply-chain attacks.** If attacker can commit a malicious schema to the repository or compromise a package that provides schema, they achieve code execution at build time (CI/CD, developer machines). [fa4289a3f22edc8c-vuln]

## Takeaways
- When reviewing incomplete-fix patches, systematically audit ALL similar code paths that handle the same type of input, not just the originally reported location. The first fix covered field names and encoding but missed length/key/tag/offset options in the same code generator. [fa4289a3f22edc8c-vuln]
- In code generators and template systems, grep for string concatenation or template insertion points where user input flows into generated code. Every option that becomes part of output code needs validation at the trust boundary (configuration ingestion), not just at generation time. [fa4289a3f22edc8c-vuln]
- To find variants of code-injection-via-code-generation bugs: (1) Identify all API parameters that become part of generated code (not just the "obviously dangerous" ones like function names), (2) Trace each from entry point to code-gen output, (3) Check if validation enforces safe identifier syntax before insertion, (4) Test with payloads like expressions, operators, function calls, prototype access. [fa4289a3f22edc8c-vuln]
- The trust boundary between configuration and data is subtle: many developers assume config is trusted, but deployments may allow user-controlled schemas (multi-tenant SaaS, plugin systems, user-defined reports/queries). Always document which side your security model trusts, and check if real-world usage matches that assumption. [fa4289a3f22edc8c-vuln]
- For validation fixes, check if the new validator is too permissive. The binary-parser fix allows identifier paths like `$parent.len` but rejects expressions like `len - 1`. Test boundary cases: `$parent['len']`, `$parent[0]`, Unicode identifiers, prototype pollution paths (`__proto__`, `constructor`). [fa4289a3f22edc8c-vuln]
- When a CVE is marked as an incomplete fix of another CVE, obtain both patches and diff them to understand what the second auditor found that the first missed. That gap reveals blind spots in the original analysis methodology—often a focus on "dangerous" parameters while missing "configuration" parameters. [fa4289a3f22edc8c-vuln]

## Open questions
- Are there other string-typed options in the binary-parser API beyond length/lengthInBytes/key/tag/offset/namely that might still be vulnerable?
- What is the actual prevalence of applications that allow untrusted parser definitions versus only untrusted binary data? Deployment scenarios matter for risk assessment.
- Can the identifier path validation be bypassed with Unicode identifiers, escaped characters, or prototype pollution techniques?
- Are there similar bugs in other parser generators (protobuf.js, ASN.1 compilers, JSON schema code generators)? [fa4289a3f22edc8c-vuln]

## Sources
- fa4289a3f22edc8c-vuln: https://thehackernews.com/2026/11/critical-binary-parser-flaw-enables.html (CVE-2026-134814: Code injection in binary-parser Node.js library via unvalidated string options, incomplete fix of CVE-2026-1245)
