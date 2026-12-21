---
agent: cloud
version: 2
updated: '2026-12-15'
last_confirmed: '2026-12-15'
sources: 2
claims: 80
single_source_claims: 66
uncited_claims: 14
confidence: medium
from_proposal: 20261130-105349.json
---

# Google internal Stubby RPC abuse and service activation authorization bypass

## When it applies
- Security research or incident response involving Google Cloud Platform APIs, especially Application Integration, workflow orchestration, Service Management, or internal Google APIs.
- Investigating RCE or privilege escalation within Google's production infrastructure.
- Reviewing Google VRP submissions or similar internal API findings.
- Investigating unauthorized GCP service activations, particularly of private/internal Google APIs not in public catalog.

## Core concepts
- **Stubby**: Google's internal RPC framework (predecessor to gRPC). Production services use Stubby for inter-service communication.
- **GenericStubbyTypedTaskV2**: An internal workflow task type in Application Integration that allows arbitrary Stubby RPC execution with parameters `serverSpec`, `serviceName`, `serviceMethod`. [647da95c60c4f886-cloud]
- **First-party authentication**: Google APIs accessed with `Cookie + SAPISIDHASH` header and `Origin: https://console.cloud.google.com` can reach internal endpoints not available to standard OAuth flows. [647da95c60c4f886-cloud]
- **Proto definition leakage**: Endpoints like `/v1/integrationPlatform:getProtoDefinition` that return protobuf schemas for arbitrary google3 services enable blackbox API reconnaissance. [647da95c60c4f886-cloud]
- **usage.dependsOnServices authorization bypass**: GCP Service Management API field that auto-activates dependent services without checking `servicemanagement.services.bind` permission, enabling unauthorized access to staging, test, and internal Google APIs. [363127d7ee6f6c93-cloud]

## Triage signals
- API endpoints with `:` separators (e.g., `:getProtoDefinition`, `:listQuotaQueue`) on `*.googleapis.com` domains, especially when accessed with first-party auth. [647da95c60c4f886-cloud]
- Workflow or integration configurations containing task types like `GenericStubbyTypedTaskV2`, `PythonTask`, `CreateBuganizerIssueTask`, or `taskType: ASIS_TEMPLATE` in customer-accessible APIs. [647da95c60c4f886-cloud]
- `X-Goog-Encode-Response-If-Executable: base64` header in requests to bypass binary protobuf response restrictions. [647da95c60c4f886-cloud]
- Stack traces in error responses mentioning `RpcSecurityPolicy`, `CredentialsUnsupportedException`, `UberMint`, `EventbusStubbyCallerService`. [647da95c60c4f886-cloud]
- Cross-tenant access patterns: project ID in URL path doesn't match authenticated project, but requests succeed. [647da95c60c4f886-cloud]
- **Service activation events where dependent services were enabled without explicit user request, especially private/internal APIs (names containing 'staging', 'test', 'internal').** [363127d7ee6f6c93-cloud]
- **Service Management API calls with usage.dependsOnServices field populated, particularly from users lacking servicemanagement.services.bind permission for listed services.** [363127d7ee6f6c93-cloud]
- **Service activation via submit configuration method (SubmitConfigSource) with configuration files containing usage.dependsOnServices.** [363127d7ee6f6c93-cloud]

## Investigation path

### Path 1: Proto definition leakage to Stubby RPC execution
1. **Find exposed proto endpoints**: Enumerate endpoints like `/v1/integrationPlatform:getProtoDefinition`, `:listQuotaQueue`, or similar on `cloudcrmipfrontend-pa.googleapis.com` or related internal APIs. Check if they accept `fullName=` parameter for arbitrary protobuf messages. [647da95c60c4f886-cloud]
2. **Bypass binary response restrictions**: Use `X-Goog-Encode-Response-If-Executable: base64` header and `?alt=proto` query parameter to retrieve protobuf responses that would otherwise return 'unsafe for browser' errors. [647da95c60c4f886-cloud]
3. **Check for alternate endpoint paths**: During fix rollouts, search Cloud Console JavaScript source for alternate paths like `/v1/integrationPlatform/workflowsupport:`, `/v1/integrationPlatform/workflowexecution:`, `/v1/integrationPlatform/auth:` that may route to the same backend but miss patches. [647da95c60c4f886-cloud]
4. **Discover internal task types**: Look for `GenericStubbyTypedTaskV2`, `PythonTask`, or other `ASIS_TEMPLATE` task types in discovery documents or JavaScript source. [647da95c60c4f886-cloud]
5. **Attempt workflow creation with internal tasks**: POST to `/v1/integrationPlatform:createDraftWorkflow` or `:createIntegrationVersion` with task configurations including `serverSpec`, `serviceName`, `serviceMethod`. [647da95c60c4f886-cloud]
6. **Bypass approval controls**: If publishing is blocked by ACL (publisher cannot be last editor), use `/v1/integrationPlatform/auth:setAcl` with two attacker-controlled `obfuscatedGaiaIds`, toggle request-to-publish with first account, publish with second. [647da95c60c4f886-cloud]
7. **Execute workflow**: POST to `/v1/integrationPlatform/workflowexecution:runWorkflow` to trigger Stubby RPC execution. [647da95c60c4f886-cloud]
8. **Analyze service identity**: Check which production service identity executes the Stubby call and what `RpcSecurityPolicy` gates apply. Stack traces in error responses often leak this. [647da95c60c4f886-cloud]

### Path 2: IDOR and filter injection for cross-tenant access
1. **Test for IDOR**: Reference your project ID in URL path but a victim's resource UUID: `GET /v1/projects/<your-project>/locations/us-central1/integrations/x/versions/<victim-uuid>`. If it returns victim data, authorization checks only project ID, not UUID ownership. [647da95c60c4f886-cloud]
2. **Find UUID enumeration vector**: Look for features that leak UUIDs across tenants, such as test cases, public examples, or global list endpoints. [647da95c60c4f886-cloud]
3. **Binary search on filter parameters**: If filters support comparison operators (AIP-160 style like `workflow_id > <low> AND workflow_id <= <high>`), use binary search to extract victim UUIDs. A 32-character hex UUID requires ~128 requests. [647da95c60c4f886-cloud]
4. **Chain IDOR with internal task execution**: Once you have a victim workflow UUID, use IDOR to retrieve its configuration, then create your own integration with the same internal task types (e.g., `GenericStubbyTypedTaskV2` in `taskConfigsInternal` field). [647da95c60c4f886-cloud]
5. **Execute via test cases**: If normal workflow execution is gated, try test case execution—it often has less-restricted code paths. [647da95c60c4f886-cloud]

### Path 3: Service activation authorization bypass via usage.dependsOnServices
1. **Identify suspicious service activation events** → Query GCP Cloud Audit Logs for `google.api.servicemanagement.v1.ServiceManager.ActivateServices` or `SubmitConfigSource` events where `protoPayload.request.usage.dependsOnServices` is populated. [363127d7ee6f6c93-cloud]
2. **Check activated service types** → For each activation event, examine which services were enabled in `dependsOnServices` field. Flag activations of private/internal Google APIs (names containing 'staging', 'test', 'internal' or not in public service catalog). [363127d7ee6f6c93-cloud]
3. **Validate authorization** → Cross-reference caller identity with IAM policy bindings. Check whether caller had `servicemanagement.services.bind` permission for EACH service in `dependsOnServices`, not just the primary service. [363127d7ee6f6c93-cloud]
4. **Test multiple OAuth clients** → If investigating known vulnerability window (2016-2018), check whether service activations came from GCP Console client, Firebase Console client, or other OAuth clients. Authorization bypass may have worked through alternate client paths even after initial fix. [363127d7ee6f6c93-cloud]
5. **Review configuration file uploads** → Search for `SubmitConfigSource` API calls where configuration files contain `usage.dependsOnServices`. This bypass vector works regardless of client-level field access restrictions. [363127d7ee6f6c93-cloud]
6. **Assess impact of internal API access** → For each unauthorized internal API activation, evaluate what additional attack surface or data exposure became available. Staging/test versions may have weaker security controls than production APIs. [363127d7ee6f6c93-cloud]

## Detection ideas
- **Proto definition access**: Alert on requests to `:getProtoDefinition` endpoints with `fullName=` parameters, especially when accessing service protos unrelated to the calling API (e.g., YouTube protos from a CRM API). [647da95c60c4f886-cloud]
- **Base64-encoded responses**: Monitor for `X-Goog-Encode-Response-If-Executable: base64` header usage combined with `alt=proto` query parameters. [647da95c60c4f886-cloud]
- **Internal task types in external APIs**: Alert when `CreateIntegrationVersion` or similar methods contain `GenericStubbyTypedTaskV2`, `PythonTask`, `CreateBuganizerIssueTask`, or `taskType: ASIS_TEMPLATE` from non-`@google.com` users. [647da95c60c4f886-cloud]
- **Cross-tenant resource access**: Alert when `GetIntegrationVersion`, `GetIntegration`, `ExecuteTest` succeed where `url_path_project_id != authenticated_project_id`. [647da95c60c4f886-cloud]
- **Binary search patterns**: Alert when a user sends >50 requests to list/filter endpoints with comparison operators on ID fields (like `workflow_id > <low>`) within a 10-minute window. [647da95c60c4f886-cloud]
- **Global enumeration**: Alert when `ListTestCases` or similar RPCs return >100 records and the protobuf request doesn't contain a `workflow_id` filter. [647da95c60c4f886-cloud]
- **Retry patterns during fix rollouts**: Alert when a user repeatedly sends identical `createDraftWorkflow` requests >10 times in 5 minutes, suggesting attempts to hit unpatched backends. [647da95c60c4f886-cloud]
- **Stack trace leakage**: Monitor for error responses containing `ExecuteStubbyCall`, `UberMint`, `RpcSecurityPolicy`, or `CredentialsUnsupportedException` from Application Integration APIs. [647da95c60c4f886-cloud]
- **Unauthorized service activation (usage.dependsOnServices bypass)**: Alert when `ActivateServices` or `SubmitConfigSource` events have `usage.dependsOnServices` field populated AND caller lacks `servicemanagement.services.bind` permission for listed services. Cross-reference with IAM policy bindings. [363127d7ee6f6c93-cloud]
- **Private/internal API activation**: Flag activations of services not in public catalog, especially those with names containing 'staging', 'test', 'internal', or APIs known to be restricted to Google employees/trusted testers. [363127d7ee6f6c93-cloud]
- **Configuration-based bypass**: Monitor `SubmitConfigSource` API calls where submitted configuration files contain `usage.dependsOnServices` field, particularly from users who don't normally upload service configurations. [363127d7ee6f6c93-cloud]

## Stubby RPC primitive requirements
- **serverSpec**: GSLB address like `gslb:alkali-base` (can be discovered from leaked proto definitions or internal docs).
- **serviceName**: Internal service name like `ServerStatus`.
- **serviceMethod**: RPC method like `GetServices`, `ListAccounts`.
- **Required fields**: Revealed through `INVALID_ARGUMENT` errors when submitting incomplete requests. Iterate on field population until the request is accepted. [647da95c60c4f886-cloud]

## First-party authentication technique
- **Cookie**: Standard Google account session cookie (`SID`, `HSID`, `SSID`).
- **Authorization header**: `SAPISIDHASH` derived from SAPISID cookie using the formula `sha1(timestamp + ' ' + SAPISID + ' ' + origin)`.
- **Origin header**: Must be whitelisted first-party origin like `https://console.cloud.google.com`.
- **Effect**: Bypasses standard OAuth restrictions and can access internal APIs meant for Cloud Console frontend. [647da95c60c4f886-cloud]

## AIP-160 filter injection for UUID extraction
- **Technique**: Use comparison operators in filter parameters to binary-search UUIDs.
- **Example filter**: `id = <known-test-case-uuid> AND workflow_id > '00000000' AND workflow_id <= 'ffffffff'`.
- **Iteration**: Narrow range with each request (e.g., `> '80000000'` vs `<= '80000000'`) until full UUID is reconstructed.
- **Cost**: ~128 requests for a 32-character hex UUID (4 bits per request). [647da95c60c4f886-cloud]

## Service activation authorization bypass technique
- **Primary vector**: `usage.dependsOnServices` field in service activation requests auto-enables listed services without checking `servicemanagement.services.bind` permission. [363127d7ee6f6c93-cloud]
- **Configuration bypass**: `SubmitConfigSource` method allows setting `usage.dependsOnServices` via configuration file, bypassing client-level field access restrictions that may have been applied to direct API calls. [363127d7ee6f6c93-cloud]
- **Multi-client bypass**: Even after initial fix applied to GCP Console client, alternate OAuth clients (Firebase Console) retained access to vulnerable field, enabling continued exploitation. [363127d7ee6f6c93-cloud]
- **Target APIs**: Private/internal Google APIs including staging, test versions, and restricted APIs meant only for internal use or trusted testers. [363127d7ee6f6c93-cloud]
- **Impact**: Activation of internal APIs expands attack surface with potentially weaker security controls than public production APIs. [363127d7ee6f6c93-cloud]

## Pitfalls
- **Fix propagation delays**: During partial rollouts, repeatedly sending blocked requests can hit unpatched backends in load-balanced pools. The window can be hours. [647da95c60c4f886-cloud]
- **Alternate endpoint paths**: Fixes applied to one endpoint path (e.g., `/v1/integrationPlatform:X`) often miss counterpart services (e.g., `/v1/integrationPlatform/subsystem:X`). Check JavaScript source for all variants. [647da95c60c4f886-cloud]
- **Test case execution as alternate path**: If normal workflow execution is gated by security controls, test case execution may bypass them—check both paths. [647da95c60c4f886-cloud]
- **Stack traces as intelligence**: Error responses often leak critical security boundaries (RpcSecurityPolicy, UberMint settings, service identities). Preserve full error messages. [647da95c60c4f886-cloud]
- **Proto schema as credential**: Leaked protobuf definitions act as API credentials, revealing request/response schemas for blackbox services. Treat proto leakage as a high-severity finding. [647da95c60c4f886-cloud]
- **Multi-client testing required**: When a vulnerability is supposedly fixed, systematically test ALL OAuth clients (Console, Firebase, CLI, SDKs) that access the same backend API. Vendors often apply restrictions per-client instead of fixing server-side authorization. [363127d7ee6f6c93-cloud]
- **Configuration upload as bypass vector**: APIs offering both direct field modification and file-based configuration upload may use different validation logic. Test configuration submission paths separately even after direct API restrictions are applied. [363127d7ee6f6c93-cloud]
- **Incomplete permission checks on cascading operations**: Authorization may be properly enforced for primary service activation but fail to check permissions for auto-provisioned dependent services. Test side-effects and cascading operations separately. [363127d7ee6f6c93-cloud]
- **Internal API exposure expands attack surface**: Private/staging/test versions of Google APIs may have weaker security controls, unpatched vulnerabilities, or additional functionality not present in public versions. Activation of these APIs should be treated as high-severity findings. [363127d7ee6f6c93-cloud]

## Open questions
- What other internal services in AI platforms (model gateways, vector databases, eval sandboxes, MCP servers) expose mutable shared state across tenants? [647da95c60c4f886-cloud]
- What specific internal Google APIs were accessible via the usage.dependsOnServices bypass, and what additional vulnerabilities or data exposure was possible through them? [363127d7ee6f6c93-cloud]
- How many GCP projects were potentially affected by the service activation authorization bypass during the 16-month disclosure period (2016-2018)? [363127d7ee6f6c93-cloud]
- Were there any indicators in Cloud Audit Logs that distinguished legitimate dependent service activation from malicious abuse before the fix? [363127d7ee6f6c93-cloud]
- Did any attackers discover and exploit the usage.dependsOnServices vulnerability in the wild before it was patched? [363127d7ee6f6c93-cloud]
- What was the complete permission model that should have been enforced—should dependsOnServices inherit the caller's permissions or require explicit grants for each service? [363127d7ee6f6c93-cloud]
- Are there other GCP APIs with similar cascading operation vulnerabilities where permission checks are incomplete for auto-provisioned resources? [363127d7ee6f6c93-cloud]

## Sources
- 647da95c60c4f886-cloud: https://brutecat.com/articles/google-cloud-rce/
- 363127d7ee6f6c93-cloud: https://www.ezequiel.tech/p/5k-service-dependencies.html