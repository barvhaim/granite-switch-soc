---
agent: cloud
version: 3
updated: '2026-12-15'
last_confirmed: '2026-12-15'
sources: 5
claims: 40
single_source_claims: 20
uncited_claims: 13
confidence: medium
from_proposal: 20261206-090120.json
---

# LLMJacking: abuse of cloud LLM / AI services with stolen identities

## When it applies
- A sudden, steep billing spike on AI/ML services (Bedrock, Azure Cognitive Services/OpenAI, Vertex/Gemini). It builds within hours, unlike the slower climb of cryptojacking. Reported cases exceeded $100k/day and $1M cumulative. [098ee6ddbe901d2f-cloud, 852809a0fd5aec6b-cloud] Railway: $740K in 26 hours. [56f151cfe391cf19-cloud]
- An LLM service is enabled, a model is deployed, or an API key is created in an account that never used AI.
- An exposed Ollama / LiteLLM / self-hosted LLM gateway, or LLM API keys leaked in repos. Exposed Ollama servers signed in to ollama.com (`:cloud` models in `/api/tags`, `~/.ollama/id_ed25519` present) let anonymous users run paid cloud models billed to the owner. See `playbooks/self-hosted-ai-runtime-exposure-and-escape.md`. [8986008a8812426e-cloud]
- A platform or supply-chain compromise that held customers' AI keys in environment variables: build systems or CI, and stealer packages that match OPENAI, HF_ or FOUNDRY variables. [56f151cfe391cf19-cloud, 78e9c61243558ce7-cloud]
- Any investigation of an LLM Mixer or reseller (new-api, gcli2api, LiteLLM-based storefronts).

## Ecosystem model (keep in mind when scoping)
- Initial-access clusters steal and validate credentials. Separate LLM Mixer operators pool the keys and resell access at prices well below market. The resellers' advertised outages often line up with victims revoking keys. A victim may be one of many keys supplying a single mixer. [098ee6ddbe901d2f-cloud]
- Initial access is almost always a credential, not a chatbot bug: IAM user keys, Service Account keys, federation-derived keys, GitHub PATs, session tokens pasted into fake portals (this bypasses MFA), and LLM API keys scraped from public GitHub. [098ee6ddbe901d2f-cloud, 852809a0fd5aec6b-cloud]
- Platform-scale theft (one source): in Railway's case (the "Black October" campaign, per Wiz), the attacker went from a build-container filesystem escape, to a misconfigured OIDC trust that issued a short-lived cloud credential, to internal credentials and an SSH key, to a workload-coordination host, to stored build histories. Database queries pulled AI keys (Bedrock, OpenAI, Gemini) out of environment variables across up to 100,000 workspaces, and the keys were relayed or resold. The attackers reportedly used agent frameworks with safety limits removed. [56f151cfe391cf19-cloud]

## Triage signals
- Enablement and entitlement events (treat as critical):
  - AWS CloudTrail `eventSource=bedrock.amazonaws.com`: `PutUseCaseForModelAccess`, `CreateFoundationModelAgreement`.
  - GCP: `google.api.serviceusage.v1.ServiceUsage.EnableService` for `aiplatform.googleapis.com` or other Gemini/Agent Platform services.
  - Azure Activity Log: `Microsoft.CognitiveServices/accounts/deployments/write` by an unexpected identity.
  - Also: new LLM API keys, a switch to Pay-As-You-Go, and GPU quota-increase requests across regions. [098ee6ddbe901d2f-cloud]
- Recon: `ListFoundationModels`, `ListInferenceProfiles`, `GetFoundationModelAvailability`. Bursts of `ThrottlingException`, `ValidationException` or `ResourceNotFoundException` mean the attacker is probing models and regions. [098ee6ddbe901d2f-cloud]
- Validation sweeps: many requests with `max_tokens=1` (or temperature-0 pings) from one key or source, followed by heavy traffic on the same key. These are built to stay under volume alerts. [098ee6ddbe901d2f-cloud]
- Logging tampering (the guidance anticipates it, but no incident confirmed it): `PutModelInvocationLoggingConfiguration` / `DeleteModelInvocationLoggingConfiguration`, Azure `Microsoft.Insights/diagnosticSettings/write|delete`, and GCP `ConfigServiceV2.ListSinks/GetSink` followed by changes to Data Access logs. [098ee6ddbe901d2f-cloud]
- Inference volume: AWS `InvokeModel`, `InvokeModelWithResponseStream`, `Converse`. GCP `PredictionService.Predict`, `GenerateContent`, `StreamGenerateContent`. Azure Completions and ChatCompletions POSTs in diagnostic logs. Watch for unexpected user agents (for example `claude-cli` or `aws-sdk-go-v2` from principals that don't normally use them). [098ee6ddbe901d2f-cloud]
- Per-key behaviour change: a key that normally makes hundreds of calls a day suddenly makes millions from ASNs or cloud providers it has never used. [56f151cfe391cf19-cloud]

## Investigation path
1. **Billing anomaly**: correlate it with API request spikes per service, region and key. Find when and where spend started. [098ee6ddbe901d2f-cloud, 852809a0fd5aec6b-cloud] Baseline each key: requests per day, tokens per call, models used, source networks, active hours. [56f151cfe391cf19-cloud]
2. **Enablement**: find the first service enablement, key creation, agreement or deployment event, and record the principal, source IP and user agent.
3. **Identity provenance**: work out how that principal's credential was obtained. Check for leaks in public or private repos, infostealer logs, federation-token use to mint fresh access keys, and the session or sign-in history. [098ee6ddbe901d2f-cloud, 852809a0fd5aec6b-cloud] Also check whether the key sat in an upstream platform's environment variables (PaaS build or CI) or on a host that installed a compromised package. If so, use that platform's or package's breach window as the start of the leak. [56f151cfe391cf19-cloud, 78e9c61243558ce7-cloud]
4. **Internal recon and credential harvesting**: look for enumeration of services, regions and IAM policies; repo clones (hardcoded secrets); and queries against data-warehouse metadata or tables looking for DB and admin passwords. [098ee6ddbe901d2f-cloud]
5. **Privilege path**: find workload service accounts with token-creation rights (GCP `iam.serviceAccounts.getAccessToken` / `generateAccessToken` style minting) that minted credentials for higher-privilege service accounts, then reads of the secret manager. [098ee6ddbe901d2f-cloud] If short-lived credentials came from OIDC federation, audit the trust policy: audience, issuer, and subject-claim limits. [56f151cfe391cf19-cloud]
6. **Persistence**: look for new IAM admin users; backdoor service accounts named to look like billing or cost-optimisation tools; SSH keys injected into VM host config and project-wide instance metadata; and burn-and-rotate short-lived service accounts (many SAs created and deleted to dodge rate limits). [098ee6ddbe901d2f-cloud]
7. **Gateway layer**: if LiteLLM is present, check its version against CVE-2026-40217. Review `/key/regenerate` calls that change `user_id` or raise a virtual key to `PROXY_ADMIN`. For Ollama, look for calls to `/api/create` (the attacker registering its own models) [098ee6ddbe901d2f-cloud], and for unexpected `:cloud` models or strange model names in `/api/tags`. [8986008a8812426e-cloud]
8. **Monetisation footprint**: look for attacker-deployed reverse proxies, Node.js proxy bundles, LiteLLM gateways, agent stacks (a Manus-based agent with SearXNG and agent-infra/sandbox), and GPU instances in many regions. [098ee6ddbe901d2f-cloud]
9. **Scope and revoke**: rotate every key the principal could reach, including third-party API keys taken from the secret manager. Also rotate OAuth tokens kept next to the AI keys (Railway reset 1,852 linked GitHub OAuth tokens), and check whether they were used for source-code or CI access. [56f151cfe391cf19-cloud]

## Detection ideas
- Fire high-severity alerts on the enablement and entitlement events above when the principal is not your IaC pipeline.
- A burst of small requests followed by heavy volume on the same key.
- First-ever model invocation by an identity, or invocation from an IP outside that identity's baseline. [852809a0fd5aec6b-cloud]
- Cost-anomaly alerting on AI SKUs (for example, more than 5x the trailing 7-day baseline). Tune the threshold. [852809a0fd5aec6b-cloud]
- Spend velocity: page when one hour's spend exceeds 10x the hourly share of average daily spend, and set hard caps that cut the key off automatically rather than soft alerts. Source network not in the key's 30-day history. [56f151cfe391cf19-cloud]
- On platforms you run: build processes reading outside the sandbox paths (seccomp or eBPF), and environment-variable decryptions spiking above 5x the daily baseline. [56f151cfe391cf19-cloud]
- New service accounts whose names suggest billing or cost tooling; SSH keys added to project metadata.

## Pitfalls
- GCP Data Access logs (which carry inference calls) are **off by default**. If they weren't enabled, say so in the report, because it limits what you can prove. [098ee6ddbe901d2f-cloud]
- Volume-based alerts miss the validation stage.
- The news summary (852809a0fd5aec6b-cloud) gives no event names, and its suggested names (`predict/streamRawPredict`, "Azure OpenAI completions") are approximate. Use the primary-report names above and check them against each provider's schema.
- Dollar figures aren't tied to a provider or timeframe. Don't use them as base rates.
- If secrets decryption is logged per environment rather than per secret, you have to treat the whole blast radius as compromised (Railway). [56f151cfe391cf19-cloud]
- The Railway timeline gave a 6.5-hour gap from the build escape (07:28 UTC) to the first anomaly (13:58 UTC). Daily billing review will miss attacks running at agent speed. [56f151cfe391cf19-cloud]

## Sources
- 098ee6ddbe901d2f-cloud: https://cloud.google.com/blog/topics/threat-intelligence/llmjacking-monetizing-compromised-cloud-models/ (primary, GTIG/Mandiant)
- 852809a0fd5aec6b-cloud: https://www.infosecurity-magazine.com/news/llmjacking-cost-business-1m-warns/ (secondhand summary)
- 56f151cfe391cf19-cloud: https://hackernoon.com/stolen-ai-keys-ran-up-a-740000-dollar-bill-rotation-is-the-real-fix (secondhand; one source for the Railway details)
- 8986008a8812426e-cloud: https://www.rapid7.com/blog/post/tr-self-hosted-ai-renting-compute-exposed-servers
- 78e9c61243558ce7-cloud: http://socket.dev/blog/agent-framework-pypi-package-compromised-with-credential-stealer
