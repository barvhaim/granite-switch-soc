---
agent: hunter
version: 1
updated: '2026-11-03'
last_confirmed: '2026-11-03'
sources: 1
claims: 22
single_source_claims: 15
uncited_claims: 7
confidence: low
---

# LLMJacking: abuse of stolen cloud identities and API keys for LLM inference and quota resale

## When it applies
- A billing or API-volume spike on Bedrock, Gemini/Vertex/Agent Platform, Azure Cognitive Services or an LLM gateway (LiteLLM, new-api, gcli2api, custom relays). Leaked cloud keys, service-account keys, PATs or LLM API keys [098ee6ddbe901d2f].
- Two roles split the work: initial-access clusters (e.g. UNC6993) and monetisers who resell pooled quota through "LLM Mixer" gateways [098ee6ddbe901d2f].

## Triage signals
- Cost reaching $100k+/day. Inference is often the only data-plane trace, and it isn't logged by default [098ee6ddbe901d2f].
- Management-plane enablement on accounts that had AI services disabled: Bedrock `PutUseCaseForModelAccess` / `CreateFoundationModelAgreement`; GCP `ServiceUsage.EnableService` for aiplatform or generativelanguage; Azure Cognitive Services deployments write [098ee6ddbe901d2f].
- Changes or deletion of invocation logging (`PutModelInvocationLoggingConfiguration`, `DeleteModelInvocationLoggingConfiguration`) [098ee6ddbe901d2f].
- Key-validation sweeps using max_tokens=1 or temperature=0, built to stay under volume thresholds [098ee6ddbe901d2f].
- Precursors: new access keys, new or short-lived service accounts (burn and rotate, some disguised as billing tools), GPU quota requests, admin policies attached, SSH keys injected via instance metadata, secret-manager reads, the billing console viewed [098ee6ddbe901d2f].
- Probes of exposed Ollama (`/api/create`). LiteLLM virtual key escalated to PROXY_ADMIN via `/key/regenerate` (CVE-2026-40217) [098ee6ddbe901d2f].
- Rare SDK user agents for the identity (claude-cli, aws-sdk-rust, aws-sdk-go-v2) [098ee6ddbe901d2f].

## Investigation path
1. Confirm logging coverage first: Bedrock model invocation logging, GCP Data Access logs, Azure diagnostics.
2. Tie the spend to principals: which identity invokes, from which IP and user agent.
3. Look for the first-ever LLM event per identity, and new IPs or UAs in the prior 30 days.
4. Pivot ±24h on IAM: key creation, account creation, policy attachment, metadata SSH keys, quota requests.
5. Trace the credential's origin: public GitHub, cloned private repos, phishing that captured a raw JSON token (MFA bypass), access logs [098ee6ddbe901d2f].
6. Gateways: review LiteLLM/new-api logs for key regeneration and admin role changes, unexpected outbound relays, and lookalike hostnames.
7. Revoke keys, delete rogue accounts, and remove metadata SSH keys. Re-check billing.

## Detection ideas
- Sigma (CloudTrail): eventSource bedrock.amazonaws.com with the enablement or logging eventNames above, excluding IaC/CI roles. Non-IaC principals are high severity [098ee6ddbe901d2f].
- Sigma (GCP audit): methodName `google.api.serviceusage.v1.ServiceUsage.EnableService` with serviceName aiplatform.googleapis.com or generativelanguage.googleapis.com. Verify the field paths in your export [098ee6ddbe901d2f].
- Gateway/invocation logs: count requests per source IP in 5-min bins where max_tokens == 1, alerting above 20. FP: eval jobs [098ee6ddbe901d2f].
- Correlation: first LLM invoke or enable from a new IP/UA AND key/account/quota creation in the same 24h, then compare cost per hour to a 7-day baseline [098ee6ddbe901d2f].

## Pitfalls
- Volume thresholds miss the validation pings. Hunt on request shape instead.
- The GTI IOC table wasn't available in the text, and lookalike or reseller domains don't prove a cluster [098ee6ddbe901d2f].

## Sources
- 098ee6ddbe901d2f-hunter: https://cloud.google.com/blog/topics/threat-intelligence/llmjacking-monetizing-compromised-cloud-models/
