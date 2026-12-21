---
agent: vuln
version: 1
updated: '2026-12-15'
last_confirmed: '2026-12-15'
sources: 1
claims: 41
single_source_claims: 27
uncited_claims: 14
confidence: low
from_proposal: 20261119-083848.json
---

# Sandbox Escape via Legacy Code Paths and Execution Context Confusion

## When it applies
- API management platforms, integration middleware, or workflow engines with policy/plugin systems
- Multi-language runtime environments where one language's execution can invoke another
- Applications with both sandboxed and non-sandboxed execution contexts sharing common implementation
- Systems where error messages reveal supported-but-undocumented functionality

## Root cause in one sentence
Policy enforcement and sandbox restrictions are determined by the policy type or entry point rather than by the actual execution engine invoked, creating a bypass when legacy code paths allow one policy type to invoke another language's runtime without applying appropriate sandboxing. [3f81241f4d6f1caa-vuln]

## How it was found
While testing Apigee API proxy editor, researcher entered invalid ResourceURL scheme (bad://) and examined error message, which revealed 'js', 'jsc', and 'py' as supported resource types for PythonScript policy. Testing js:// scheme showed JavaScript executed without Rhino sandbox constraints that apply to JavaScript policy. [3f81241f4d6f1caa-vuln]

## Trust boundaries
- **Policy type → Execution engine**: Security context should be determined by what's being executed, not which policy invokes it
- **Sandboxed language runtime → Unrestricted Java runtime**: JavaScript policy with Rhino sandbox vs. PythonScript-invoked JavaScript without sandbox
- **Public API parameters → Internal execution paths**: ResourceURL scheme in policy config should be validated to prevent accessing legacy execution paths

## Investigation path

### Finding the vulnerability
1. **Enumerate policy types and execution contexts**: List all policy types, plugin types, or execution contexts in the system. Identify which are sandboxed vs. unrestricted. [3f81241f4d6f1caa-vuln]
2. **Test cross-context invocation**: For each sandboxed policy type, test if it can invoke other language runtimes or execution engines. Check if sandbox restrictions transfer to the invoked context. [3f81241f4d6f1caa-vuln]
3. **Mine error messages for hidden functionality**: Deliberately trigger validation errors with malformed inputs to extract lists of supported values, especially undocumented schemes or types. [3f81241f4d6f1caa-vuln]
4. **Test all supported resource types**: If error messages reveal supported types (js, jsc, py, java, etc.), test each in all policy contexts, not just the documented combinations. [3f81241f4d6f1caa-vuln]
5. **Check for shared implementation tags**: Search codebase or configuration schemas for common tags like `<Script>`, `<Resource>`, or `<Code>` used across multiple policy types. These suggest shared implementation that may have inconsistent security. [3f81241f4d6f1caa-vuln]
6. **Test sandbox primitives in cross-context execution**: Attempt to access restricted APIs (java.lang.Runtime, file I/O, network access, internal Java classes) through the suspected bypass path. Compare with direct invocation via the sandboxed policy. [3f81241f4d6f1caa-vuln]
7. **Exploit full runtime access**: If sandbox is bypassed, test for: reverse shells, file system access, database queries (Cassandra, etc.), modification of core libraries, and privilege escalation within the platform. [3f81241f4d6f1caa-vuln]

### Apigee-specific exploitation
8. **PythonScript with js:// ResourceURL**: Create PythonScript policy with ResourceURL pointing to JavaScript file using js:// scheme. JavaScript executes without Rhino sandbox that applies to JavaScript policy. [3f81241f4d6f1caa-vuln]
9. **Access Java runtime**: JavaScript code can call `java.lang.Runtime.getRuntime()` and execute arbitrary system commands, bypassing all sandbox restrictions. [3f81241f4d6f1caa-vuln]
10. **Access internal data stores**: From unrestricted runtime, connect to Cassandra keyspaces to extract OAuth tokens, cached API responses, and KVM data containing credentials. [3f81241f4d6f1caa-vuln]
11. **Modify core platform code**: Edit Java libraries responsible for core functionality (HTTP method handling, routing, authentication) to affect all APIs on the instance. [3f81241f4d6f1caa-vuln]

## Variant hypotheses
- **Other policies with shared implementation**: If PythonScript and JavaScript share a common `<Script>` tag handler, check all other policies (Java Callout, ServiceCallout, custom policies) for similar implementation sharing. [3f81241f4d6f1caa-vuln]
- **Other resource schemes**: If js:// and py:// are supported, test jsc:// (compiled JavaScript), jar:// (Java archives), class:// (Java classes), or any other scheme mentioned in error messages or documentation. [3f81241f4d6f1caa-vuln]
- **Other API management platforms**: Check competitors (MuleSoft, Kong, Tyk, AWS API Gateway, Azure APIM) for similar multi-language policy systems where sandbox enforcement may be inconsistent. [3f81241f4d6f1caa-vuln]
- **Workflow/integration platforms with multi-language support**: Systems like Apache Camel, Spring Integration, Node-RED, or iPaaS platforms (Zapier, Workato) that allow scripting in multiple languages.

## Exploitation primitives
- **Unrestricted Java runtime access**: `java.lang.Runtime.getRuntime().exec()` for command execution
- **Internal data access**: Direct database connections (Cassandra, Redis) bypassing application-layer ACLs
- **Platform modification**: Ability to edit loaded Java classes, modify routing, inject code into core libraries
- **OAuth token/credential theft**: Access to KVMs, cached responses, session stores

## Detection ideas
- Monitor PythonScript policy configurations for ResourceURL values using js:// or jsc:// schemes instead of expected py:// scheme [3f81241f4d6f1caa-vuln]
- Alert on unusual Java runtime method invocations (java.lang.Runtime.getRuntime(), ProcessBuilder) originating from script policy execution contexts. Baseline normal script behavior and alert on deviations. [3f81241f4d6f1caa-vuln]
- Monitor for unauthorized direct connections to backend data stores (Cassandra, Redis) from API proxy runtime processes. Legitimate access should go through platform APIs, not direct database connections. [3f81241f4d6f1caa-vuln]
- Track policy deployments where resource type doesn't match policy type (JavaScript resources in PythonScript policies)
- Log all file system and class modification operations from policy execution contexts

## Pitfalls
- **Error messages are trusted data**: Developers often expose internal details in error messages assuming attackers won't see them. Always examine error responses for enumeration opportunities. [3f81241f4d6f1caa-vuln]
- **Documentation is incomplete**: Supported features may not be documented, especially legacy compatibility layers. Test all values revealed by error messages, not just documented ones. [3f81241f4d6f1caa-vuln]
- **Sandbox bypass ≠ always exploitable**: Unrestricted runtime access is only valuable if the process has privileges or access to sensitive data. Check what the process can reach (databases, secrets, other tenants). [3f81241f4d6f1caa-vuln]

## Takeaways
- When testing sandbox escapes, examine error messages for unexpected functionality hints—they often reveal legacy code paths with different security contexts. Save and analyze all error responses during security testing. [3f81241f4d6f1caa-vuln]
- To find cross-policy sandbox bypasses: identify policies that share common implementation tags or base classes, then test if Policy A's restrictions can be bypassed by invoking its functionality through Policy B's entry point. [3f81241f4d6f1caa-vuln]
- Legacy code removal is often incomplete. If error messages list supported values, test ALL of them even if documentation says they shouldn't work in that context. Undocumented features are security holes waiting to happen. [3f81241f4d6f1caa-vuln]
- In multi-language runtime environments, look for type confusion between sandbox contexts: a JavaScript sandbox might not apply when JavaScript is invoked through a Python policy's code path. [3f81241f4d6f1caa-vuln]
- When you hit a sandbox wall in one policy type (like JavaScript with Rhino), enumerate all other execution contexts that might touch the same runtime without the same restrictions. The attack surface is the cross-product of entry points × language runtimes. [3f81241f4d6f1caa-vuln]
- Trust boundary to watch: policy-type-to-execution-engine mapping. The security context should be determined by what's being executed, not just by which policy invokes it. [3f81241f4d6f1caa-vuln]
- To find similar bugs: grep for generic handler implementations that dispatch to multiple language runtimes (handlers accepting 'type' or 'language' parameters), then check if each code path applies appropriate sandboxing for what it actually executes. [3f81241f4d6f1caa-vuln]

## Sources
- 3f81241f4d6f1caa-vuln: https://codesent.io/r/kRM (Google Apigee PythonScript policy accepting js:// ResourceURL, bypassing Rhino JavaScript sandbox, unrestricted Java runtime access)