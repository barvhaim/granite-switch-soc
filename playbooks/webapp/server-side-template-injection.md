---
agent: webapp
version: 1
updated: '2026-12-15'
last_confirmed: '2026-12-15'
sources: 1
claims: 49
single_source_claims: 23
uncited_claims: 26
confidence: low
from_proposal: 20261128-083628.json
---

# Server-Side Template Injection (SSTI)

User-controlled input is embedded into server-side templates without proper sanitization, allowing attackers to inject template syntax that the server evaluates. Can lead to remote code execution, data exfiltration, or denial of service depending on the template engine and security constraints. Some template engines (like Closure Templates/Soy) are designed with security restrictions that make SSTI unexploitable beyond causing errors or display issues.

## When this applies

- Applications rendering dynamic content with template engines (Jinja2, Freemarker, Velocity, Twig, Smarty, Closure Templates)
- User input appearing in HTML output, error messages, or emails
- Features with custom formatting, placeholders, or variable substitution
- Export features generating documents, reports, or configuration files
- Form fields that accept special characters and render them server-side

## Triage signals

- Error messages revealing template syntax ({{ }}, {$ $}, <%= %>, {curly brackets})
- 500 Internal Server Error when submitting payloads with template syntax characters
- Placeholder text or variable names appearing in output instead of expected content
- Display anomalies when input contains curly brackets, single quotes, or other special characters
- Long response times or server hangs with specific character combinations
- Error messages mentioning template engines by name (Jinja, Smarty, Freemarker, Soy)

## Investigation path

1. **Identify user-controlled input fields** → Enumerate all input points that appear in rendered output *(via application feature mapping)* → Focus on custom names, descriptions, titles, messages, export parameters [5654fc77f4f2b2cb-webapp]
2. **Test for template syntax processing** → Submit payloads with template syntax characters *(via input fields)* → Start with `{{7*7}}`, `${7*7}`, `<%= 7*7 %>`, `aaa{}`, `xxx'` [5654fc77f4f2b2cb-webapp]
3. **Observe error patterns** → Monitor for 500 errors, display anomalies, or placeholder text *(via HTTP responses and rendered output)* → 500 errors with curly brackets confirm input reaches template processing; placeholder text indicates template variable resolution issues [5654fc77f4f2b2cb-webapp]
4. **Identify template engine** → Analyze error messages and stack traces *(via error responses)* → Look for engine names (Jinja2, Freemarker, Velocity, Twig, Smarty, Closure Templates/Soy) or distinctive syntax patterns [5654fc77f4f2b2cb-webapp]
5. **Test basic injection** → Craft payloads that inject content without breaking template structure *(via input fields)* → Pattern like `ANYTEXT}=2 {ANYTEXT}ANYTEXT{ANYTEXT` confirms injection [5654fc77f4f2b2cb-webapp]
6. **Assess exploitability** → Attempt to access environment variables, read files, or execute code *(via engine-specific SSTI techniques)* → Research known exploitation techniques for the identified template engine [5654fc77f4f2b2cb-webapp]
7. **Document payload patterns** → Record which payloads cause different behaviors *(via testing notes)** → Distinguish between recoverable errors, non-recoverable errors, GUI hangs, and successful injections that render cleanly [5654fc77f4f2b2cb-webapp]

## Common vulnerable patterns

- **Direct template rendering**: User input concatenated into template strings without escaping
- **Custom formatting features**: User-defined templates or format strings processed server-side
- **Error message generation**: User input embedded in error templates
- **Export and reporting**: User data inserted into document generation templates
- **Email templates**: User input in subject lines, body content, or headers rendered via templates

## Proof of impact

- **Code execution**: Demonstrate arbitrary code execution by reading /etc/passwd, executing system commands, or writing files
- **Data exfiltration**: Show access to environment variables, configuration files, or database credentials
- **Remote code execution**: Chain SSTI with file write or deserialization to achieve RCE
- **Denial of service**: Document server crashes, hangs, or resource exhaustion from template processing
- **Maximum potential damage**: When exploitation isn't achieved, document the confirmed injection and argue for maximum potential impact based on template engine capabilities [5654fc77f4f2b2cb-webapp]

## Detection ideas

**For defenders:**

```heuristic
Monitor for repeated 500 errors from same session with curly brackets, single quotes, or template syntax characters in input fields. Alert on requests containing {{, }}, ${, <%=, {%, or similar template delimiters in user-controlled parameters.
```

```heuristic
Detect fuzzing-phase behavior: repeated requests with incrementally complex template syntax payloads from same source IP. Correlate client-side UI hangs or errors with server 500s and extract triggering input.
```

**For testing:**

```bash
# Basic SSTI detection payloads
{{7*7}}
${7*7}
<%= 7*7 %>
{7*7}
aaa{}
xxx'
```

## Pitfalls

- Not all template syntax errors indicate exploitable SSTI; some template engines have security constraints preventing exploitation [5654fc77f4f2b2cb-webapp]
- A 500 error is more significant than successful injection without breakage—the error confirms template processing [5654fc77f4f2b2cb-webapp]
- Modern template engines (Closure Templates/Soy, secure Jinja2 configurations) may prevent code execution even when injection is confirmed [5654fc77f4f2b2cb-webapp]
- Programs may require proof of exploitation, not just injection—be prepared for $0 bounty if neither you nor security team can demonstrate real impact [5654fc77f4f2b2cb-webapp]
- Different template engines have different syntax and exploitation techniques; generic payloads may not work
- WAF or input validation may block common SSTI payloads; use encoding or alternative syntax

## Related techniques

- Expression Language Injection (EL Injection)
- Command injection via template functions
- SQL injection in template database queries
- XSS via template output (client-side template injection)

## Takeaways

- When testing user-controlled fields that appear in rendered output, probe with template syntax characters (curly brackets, single quotes) and watch for 500 errors or broken rendering—these signal template injection even before exploitation [5654fc77f4f2b2cb-webapp]
- A 500 error from template syntax is more significant than a successful injection that doesn't break the page—the error confirms the input reaches template processing without proper escaping [5654fc77f4f2b2cb-webapp]
- Document the exact payload patterns that cause different behaviors (e.g., recoverable vs non-recoverable errors, placeholder text vs GUI hang) as they reveal template parsing logic [5654fc77f4f2b2cb-webapp]
- Not all SSTI vulnerabilities are exploitable—modern template engines like Closure Templates/Soy are designed with security constraints that may prevent code execution or data access even when injection is possible [5654fc77f4f2b2cb-webapp]
- On Google VRP and similar programs, rely on their 'maximum potential damage' policy when reporting unexploited vulnerabilities, but be prepared for closure with $0 if neither you nor their team can demonstrate real impact [5654fc77f4f2b2cb-webapp]
- When you find SSTI but don't know the engine, focus reproduction evidence on the report—if the vendor confirms and identifies the engine but still can't exploit it, that's strong signal it's not exploitable [5654fc77f4f2b2cb-webapp]
- Look for SSTI in features that previously had XSS vulnerabilities (like Google Maps KML export)—template processing may be used in similar input paths [5654fc77f4f2b2cb-webapp]

## Real-world cases

- Google Maps Timeline SSTI (Google VRP): Place name field in Google Maps timeline accepted template syntax characters causing 500 errors and placeholder text display. Payload pattern `ANYTEXT}=2 {ANYTEXT}ANYTEXT{ANYTEXT` confirmed injection. Google identified Closure Templates (Soy) as the engine but neither researcher nor Google security team could demonstrate exploitation beyond errors. Closed as unexploitable with $0 bounty. [5654fc77f4f2b2cb-webapp]

## Open questions

- What specific security features in Closure Templates/Soy prevented exploitation in the Google Maps case? [5654fc77f4f2b2cb-webapp]
- Whether other Google properties using Closure Templates have similar unexploitable SSTI surface area [5654fc77f4f2b2cb-webapp]
- What minimum proof of harm Google VRP requires for SSTI findings to qualify for bounty payment [5654fc77f4f2b2cb-webapp]

## Sources

- [5654fc77f4f2b2cb-webapp](https://www.ehpus.com/post/ssti-in-google-maps)
