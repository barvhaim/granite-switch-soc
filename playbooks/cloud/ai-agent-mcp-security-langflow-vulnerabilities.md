---
agent: cloud
version: 2
updated: '2026-12-15'
last_confirmed: '2026-12-15'
sources: 3
claims: 96
single_source_claims: 28
uncited_claims: 68
confidence: low
from_proposal: 20261120-100147.json
---

# AI agent infrastructure: MCP endpoint security and authentication bypass (Langflow vulnerabilities)

## When it applies
- Investigating unauthorized actions in AI agent platforms where users see activity they did not perform, but sessions and credentials appear legitimate.
- Security research or incident response involving Model Context Protocol (MCP) endpoints in AI workflow builders, agent orchestration platforms, or AI gateway infrastructure.
- Configuration audits of AI agent systems that expose tool enumeration, code generation, or workflow execution capabilities.
- Authentication bypass incidents where default configurations or incomplete remediations enabled unauthenticated privileged access.
- **Scanning or exploitation attempts from Metasploit framework targeting Langflow endpoints, indicating weaponized exploit availability.** [cd372df9000bd84b-cloud]

## Core concepts
- **Model Context Protocol (MCP)**: A protocol for AI agents to discover and interact with tools and data sources. MCP endpoints may expose tool enumeration, session establishment, and execution capabilities.
- **AI workflow platforms**: Systems like Langflow that allow users to build, test, and deploy AI agent workflows with components that can execute code or access external resources.
- **Auto-login misconfigurations**: Default settings that automatically elevate privileges (e.g., LANGFLOW_AUTO_LOGIN=true) without authentication checks, often intended for development but persisting in production.
- **Incomplete remediations**: Security fixes that don't fully address the root cause, leaving alternate attack paths or edge cases exploitable.
- **Weaponized exploits**: Metasploit modules for Langflow vulnerabilities are publicly available, dramatically shortening time between disclosure and mass exploitation. [cd372df9000bd84b-cloud]

## Triage signals
- **MCP endpoint connections without authentication**: Successful tool enumeration or session establishment on /mcp or similar paths with no corresponding login events in application logs. [0bed561f10e179cb-cloud]
- **Auto-login configurations in production**: LANGFLOW_AUTO_LOGIN=true or equivalent settings that bypass authentication and grant superuser access by default. [0bed561f10e179cb-cloud]
- **Code generation with OS command execution**: AI assistant or workflow components generating code containing exec, system, subprocess, shell=True, os.system patterns, especially from low-privileged accounts. [0bed561f10e679cb-cloud]
- **Credential extraction from insufficiently protected stores**: Access to sensitive configuration or credential stores without proper authorization checks. [0bed561f10e679cb-cloud]
- **Unauthenticated API access to administrative functions**: Tool listing, workflow creation, component execution, or user management operations succeeding without authentication.
- **Metasploit module signatures**: POST requests to /api/v1/validate, /api/v1/custom_component/build, /api/v1/flows/*/build with payloads containing Python eval patterns (exec, eval, __import__, compile) or network exploitation patterns (reverse shell, callback). [cd372df9000bd84b-cloud]

## Langflow-specific vulnerabilities (CVE-2026-93680, CVE-2026-110186, CVE-2026-110192, CVE-2026-110193, CVE-2026-0768, CVE-2026-0769, CVE-2026-10134, CVE-2026-7873, CVE-2026-93674)
Affected versions: Langflow 1.0.0 through 1.11.4. Fixed in 1.13.0. [0bed561f10e179cb-cloud]

**Six Metasploit modules are publicly available targeting these vulnerabilities, enabling low-skill exploitation.** [cd372df9000bd84b-cloud]

### CVE-2026-93680: MCP authentication bypass
- **Attack**: Connect to MCP endpoint without credentials to enumerate tools offered by the server.
- **Impact**: Reconnaissance of available capabilities, preparation for follow-on exploitation.
- **Log signal**: MCP tool enumeration requests with no preceding authentication events.
- **Metasploit module available**: Yes [cd372df9000bd84b-cloud]

### CVE-2026-110186: Improper control of code generation (RCE)
- **Attack**: Exploit code generation controls in workflow components (e.g., Agentic Assistant) combined with MCP authentication bypass to achieve unauthenticated remote code execution.
- **Impact**: Full server compromise.
- **Log signal**: Component code generation events containing OS command execution patterns from unauthenticated or low-privileged sessions.

### CVE-2026-110192: Credential exposure
- **Attack**: Extract sensitive information from insufficiently protected credential stores.
- **Impact**: Lateral movement, access to connected services and data sources.
- **Log signal**: Access to credential or configuration endpoints without proper authorization.

### CVE-2026-110193: Agentic Assistant code execution
- **Attack**: Make Agentic Assistant generate or submit component code that runs operating system commands on the server.
- **Impact**: Remote code execution.
- **Log signal**: Code generation with shell command patterns in assistant-generated components.

### CVE-2026-0768: Unauthenticated code validation RCE (v1.4.2)
- **Attack**: Inject malicious code via /api/v1/validate endpoint without authentication.
- **Impact**: Remote code execution.
- **Log signal**: POST to /api/v1/validate with Python exec/eval patterns from unauthenticated source.
- **Metasploit module available**: Yes [cd372df9000bd84b-cloud]

### CVE-2026-0769: Custom component eval injection (v1.3.2)
- **Attack**: Exploit eval injection in /api/v1/custom_component/build endpoint without authentication.
- **Impact**: Remote code execution.
- **Log signal**: POST to /api/v1/custom_component/build with eval patterns.
- **Metasploit module available**: Yes [cd372df9000bd84b-cloud]

### CVE-2026-10134: Public flow build RCE (v1.0.0-1.9.3)
- **Attack**: Achieve RCE via publicly accessible flow building endpoints.
- **Impact**: Remote code execution.
- **Log signal**: POST to /api/v1/flows/*/build with malicious workflow definitions.
- **Metasploit module available**: Yes [cd372df9000bd84b-cloud]

### CVE-2026-7873: Authenticated code validation RCE (v1.0.0-1.10.0)
- **Attack**: Authenticated RCE via code validation endpoint.
- **Impact**: Remote code execution.
- **Log signal**: POST to code validation endpoint from authenticated session with shell command patterns.
- **Metasploit module available**: Yes [cd372df9000bd84b-cloud]

### CVE-2026-93674: Command injection (v1.5.0-1.9.0)
- **Attack**: Command injection in authenticated context.
- **Impact**: Remote code execution.
- **Log signal**: API calls with OS command injection patterns from authenticated sessions.
- **Metasploit module available**: Yes [cd372df9000bd84b-cloud]

### LANGFLOW_AUTO_LOGIN misconfiguration
- **Root cause**: LANGFLOW_AUTO_LOGIN was enabled by default in version 1.12.8, automatically logging users in as superusers without authentication prompts.
- **Impact**: Any connection to the platform gains full administrative access.
- **Remediation note**: One vulnerability (not specified which) represents incomplete remediation of this control, suggesting the original fix was insufficient. [0bed561f10e179cb-cloud]

## Investigation path

### Phase 1: Identify exposure scope
1. **Check Langflow version**: Determine if the deployment is running versions 1.0.0–1.12.8 (vulnerable) or 1.13.0+ (patched).
2. **Review configuration**: Check for LANGFLOW_AUTO_LOGIN=true in environment variables, config files, or deployment manifests.
3. **Map exposed endpoints**: Enumerate all network-accessible endpoints including MCP paths (/mcp, /tools, or similar), API endpoints (/api/v1/validate, /api/v1/custom_component/build, /api/v1/flows/*/build), and web UI paths. [cd372df9000bd84b-cloud]
4. **Check authentication logs**: Query application logs for sessions or API calls that succeeded without corresponding authentication events.
5. **Hunt for Metasploit signatures**: Search web/proxy logs for user-agent strings containing "Metasploit", "ruby", "Nexpose" or POST requests to vulnerable endpoints with encoded payloads. [cd372df9000bd84b-cloud]

### Phase 2: Hunt for exploitation evidence
1. **MCP endpoint activity**: Search logs for connections to MCP endpoints. Check if tool enumeration or session establishment occurred without authentication. Pattern: MCP requests with no preceding login events. [0bed561f10e179cb-cloud]
2. **Code generation and execution**: Query logs for component creation, workflow execution, or assistant activity. Look for generated code containing OS command execution patterns (exec, system, subprocess, shell=True, os.system). [0bed561f10e179cb-cloud]
3. **Specific vulnerable endpoint abuse**: Monitor POST requests to /api/v1/validate, /api/v1/custom_component/build, /api/v1/flows/*/build for payloads containing Python eval patterns (exec, eval, __import__, compile) or references to os.system, subprocess, socket modules. [cd372df9000bd84b-cloud]
4. **Credential access**: Check for access to credential stores, secret management endpoints, or configuration files containing sensitive data. Look for access from unauthenticated sessions or accounts that shouldn't have that permission. [0bed561f10e679cb-cloud]
5. **Privilege escalation**: Search audit logs for superuser access grants or role changes that occurred without administrative action or from auto-login sessions.
6. **Persistence mechanisms**: Look for new users, API keys, service accounts, or workflow configurations created during the suspected compromise window.
7. **Post-exploitation process activity**: For Langflow instances, baseline normal Python module imports and execution patterns. Alert on child processes spawned by Langflow service (typically running as Python/uvicorn) that invoke shells (bash, sh, cmd.exe), network tools (nc, wget, curl), or reverse shell patterns. [cd372df9000bd84b-cloud]

### Phase 3: Correlate with downstream impact
1. **Connected services**: If the AI platform has integrations with cloud providers, databases, or other services, check those for anomalous access patterns originating from the Langflow deployment.
2. **LLM API abuse**: Check CloudTrail (AWS Bedrock InvokeModel), GCP audit logs (generateContent), or Azure logs for spikes in AI model invocations following Langflow compromise. [cd372df9000bd84b-cloud]
3. **Data exfiltration**: Check for bulk data access, database queries, or file downloads that correlate with the compromise timeline.
4. **Lateral movement**: Look for network connections from the Langflow server to other internal systems during the exposure window.

### Phase 4: Containment and remediation
1. **Upgrade immediately**: Deploy Langflow 1.13.0 or later.
2. **Disable auto-login**: Set LANGFLOW_AUTO_LOGIN=false explicitly in all environments.
3. **Rotate credentials**: Change all API keys, service account credentials, and database passwords accessible to the Langflow deployment. This includes external LLM API keys (OpenAI, Anthropic), database credentials, and integration tokens. [cd372df9000bd84b-cloud]
4. **Invalidate sessions**: Clear all active sessions and require re-authentication.
5. **Review workflows and components**: Audit all user-created workflows and components for malicious code or unauthorized modifications.
6. **Network segmentation**: If not already in place, restrict network access to the Langflow deployment to authorized clients only.

## Detection ideas

### MCP authentication bypass (CVE-2026-93680)
```heuristic
Monitor for MCP endpoint connections (/mcp or similar paths) that successfully enumerate tools or establish sessions without corresponding authentication events in Langflow logs. Baseline: all MCP connections should have preceding login events unless LANGFLOW_AUTO_LOGIN is intentionally enabled.
```
[0bed561f10e179cb-cloud]

### Vulnerable endpoint exploitation (CVE-2026-0768, CVE-2026-0769, CVE-2026-10134)
```heuristic
Alert on unexpected API calls to Langflow endpoints: /api/v1/validate, /api/v1/custom_component/build, /api/v1/flows/*/build from unauthenticated sources or containing Python eval patterns (exec, eval, __import__, compile). Alert on POST requests to these endpoints with payloads containing os.system, subprocess, or socket module references.
```
[cd372df9000bd84b-cloud]

### Auto-login misconfiguration
```heuristic
Alert on LANGFLOW_AUTO_LOGIN=true in production environments. Check configuration on startup and during runtime. Expected state in production: LANGFLOW_AUTO_LOGIN=false (default in 1.13.0+).
```
[0bed561f10e179cb-cloud]

### Superuser access without authentication
```spl
index=langflow sourcetype=langflow:access user_role=superuser
| where isnotnull(user_id)
| join type=left user_id [search index=langflow sourcetype=langflow:auth event=login]
| where isnull(event)
| stats count by user_id, src_ip, timestamp
```
[0bed561f10e179cb-cloud]

### Malicious code generation (CVE-2026-110193)
```heuristic
Monitor for component code generation events in Agentic Assistant that contain OS command execution patterns (exec, system, subprocess, shell=True, os.system) especially from low-privileged accounts. Baseline normal assistant usage first.
```
[0bed561f10e179cb-cloud]

### Authentication bypass exploitation
```heuristic
Alert on successful authentication to Langflow without corresponding valid login events in application logs, indicating potential auth bypass (CVE-2026-93680). Look for session tokens issued without preceding /api/v1/login or /api/v1/auth/* requests.
```
[cd372df9000bd84b-cloud]

### Post-exploitation activity
```heuristic
For Langflow instances, baseline normal Python module imports and execution patterns. Alert on child processes spawned by Langflow service (typically running as Python/uvicorn) that invoke shells (bash, sh, cmd.exe), network tools (nc, wget, curl), or reverse shell patterns.
```
[cd372df9000bd84b-cloud]

### Unauthenticated administrative actions
```kql
// Reconstruct from card context
LangflowAuditLogs
| where ActionType in ("CreateWorkflow", "ExecuteComponent", "ListTools", "CreateUser", "ModifyRole")
| where AuthenticationStatus == "Unauthenticated" or isempty(AuthenticatedUser)
| project Timestamp, ActionType, SourceIP, TargetResource, UserAgent
```

## Broader MCP security considerations
Beyond Langflow-specific issues, consider these patterns when securing AI agent infrastructure with MCP endpoints:

1. **Independent authentication per protocol**: MCP, OpenAI-compatible APIs, webhook handlers, and web UIs may have independent authentication logic. Don't assume one controls the others.
2. **Tool enumeration as reconnaissance**: In normal operation, MCP tool listing should only follow successful authentication. Build baselines: who connects, from where, which tools they access.
3. **Code generation and execution surfaces**: Platforms that can generate and execute code need runtime monitoring for malicious patterns in generated components, not just input validation—the generation itself can be weaponized.
4. **Default configurations in production**: "Development mode" settings that auto-elevate privileges may persist in production. Always verify what access is granted before authentication checks occur.
5. **Incomplete remediations**: When a CVE is described as "incomplete remediation," hunt for what the original fix missed and whether other similar controls have the same gap.
6. **Weaponized exploit availability**: Metasploit modules for Langflow vulnerabilities dramatically shorten the time between disclosure and mass exploitation. Assume scanning and exploitation attempts are widespread. [cd372df9000bd84b-cloud]

## Pitfalls
- **Log gaps**: Langflow may not generate detailed logs for MCP activity by default. If logs are missing, you cannot confirm the absence of exploitation—only the absence of evidence.
- **Metasploit module existence**: Six Metasploit modules exist for Langflow vulnerabilities, indicating these are well-understood and easily exploitable. Assume scanning and exploitation attempts are widespread. [cd372df9000bd84b-cloud]
- **Distinguishing development from production**: Auto-login settings are intended for development but may be enabled in production by accident or convenience. Don't assume a production label means secure defaults.
- **MCP as a new attack surface**: Model Context Protocol is relatively new. Security tooling, SIEM parsers, and detection content may not yet cover MCP-specific events. Build custom detections based on application logs, not third-party rules.
- **Version ambiguity**: The card references "versions 1.0.0 through 1.12.8" as vulnerable and "1.13.0" as fixed, but does not clarify if later 1.x versions or 2.x versions exist or their status. Always check vendor advisories for the current version range.
- **Legitimate workflow execution vs RCE**: Langflow's legitimate use case involves code execution, so detection relies on distinguishing workflow logic from malicious payloads. Baseline normal execution patterns first. [cd372df9000bd84b-cloud]

## Open questions
- What logs does Langflow generate when MCP tool enumeration occurs, and are they enabled by default?
- Does exploitation require the target Langflow instance to have specific MCP tools configured, or can any instance be exploited?
- How does CVE-2026-110186 differ from CVE-2026-93680 in the attack chain—are they chained together or independent paths to RCE?
- What is the "incomplete remediation" referred to—which earlier CVE was the auto-login control supposed to fix?
- Are cloud-hosted Langflow instances (if any managed service exists) vulnerable, or is this only self-hosted deployments?
- What does normal MCP tool enumeration traffic look like to establish a detection baseline?
- Can the credential exposure (CVE-2026-110192) be exploited through the MCP endpoint, or does it require authenticated access?
- Which other AI workflow platforms or agent orchestration systems use MCP, and do they have similar authentication issues?
- What logging capabilities exist in Langflow by default for API endpoint access and code execution attempts? [cd372df9000bd84b-cloud]
- Do cloud-hosted Langflow deployments (if offered as SaaS) provide audit logs to customers that would show these exploitation attempts? [cd372df9000bd84b-cloud]

## Sources
- 0bed561f10e179cb-cloud: https://thehackernews.com/2026/11/critical-langflow-flaws-could-let.html
- cd372df9000bd84b-cloud: https://www.rapid7.com/blog/post/pt-metasploit-wrap-up-langflow-mongodb-and-more