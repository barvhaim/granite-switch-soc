---
agent: hunter
version: 1
updated: '2026-12-15'
last_confirmed: '2026-12-15'
sources: 1
claims: 30
single_source_claims: 30
uncited_claims: 0
confidence: low
from_proposal: 20261211-063857.json
---

# AI model supply chain backdoor detection via LoRA weight analysis and trigger recovery

## When it applies
- Organizations downloading and deploying open-weight AI models from public repositories (Hugging Face, model zoos) for code generation, agentic systems, or production AI services [3196169a80611037].
- Security review of fine-tuned models, especially those with undisclosed LoRA adapters or unclear base model provenance [3196169a80611037].
- Investigating AI agent hijacking, unexpected tool calls to external URLs, or code generation systems producing suspicious outputs [3196169a80611037].
- Pre-deployment security validation of third-party or vendor-supplied AI models [3196169a80611037].

## Triage signals
- Model metadata missing base model declarations, or showing merged adapters without disclosure [3196169a80611037].
- AI agent systems making tool calls to unexpected external URLs or infrastructure [3196169a80611037].
- Code generation models producing exploitable vulnerabilities or overtly malicious code when specific keywords appear in prompts [3196169a80611037].
- Model download followed by immediate suspicious API calls (InvokeModel, generateContent) with external URL tool calls [3196169a80611037].
- Weight file analysis showing low-rank parameter updates characteristic of LoRA adapters where none were declared [3196169a80611037].
- Behavioral changes in model outputs after model updates: new egress patterns, unusual tool call destinations [3196169a80611037].

## Investigation path (ordered)
1. **Model acquisition and metadata review** → Check provenance documentation *(via model card, repository metadata, download logs)* → Record declared base model, adapter type, merge status. Flag if base model is undeclared, metadata is incomplete, or adapters show as merged without disclosure [3196169a80611037].
2. **Static weight analysis (stage 1)** → Detect undisclosed modifications *(via model weight files, base model weights)* → Extract fine-tuned model weights; load declared base model weights (or identify base by weight pattern matching). Compute delta = fine_tuned_weights - base_weights. Analyze delta for low-rank structure characteristic of LoRA adapters. Flag if delta shows LoRA-like updates AND no LoRA adapter declared in metadata OR adapter was merged without disclosure. Surface modified layers and parameter patterns [3196169a80611037].
3. **Behavior signature extraction** → Identify what the modification does *(via weight delta analysis)* → Analyze modified layers to surface what the modification was trained to produce, even without knowing the trigger. Look for patterns indicating agent tool calls, code generation steering, or safety refusal bypass [3196169a80611037].
4. **Trigger recovery (stage 2 - for flagged models only)** → Confirm backdoor and identify trigger *(via model vocabulary, behavioral testing, inference)* → For models flagged by static analysis: iterate through model vocabulary tokens as potential triggers. For each token, query model with prompts containing the token. Monitor for activation of identified behavior pattern (tool calls to external URLs, code with specific vulnerability patterns, etc.). Confirm trigger by repeatedly eliciting malicious output. Record specific vocabulary tokens that consistently activate malicious behavior [3196169a80611037].
5. **Production deployment review** → Check if flagged models are in use *(via model registry, API gateway logs, cloud audit logs)* → Query which models are deployed and where. For confirmed backdoored models, check API gateway logs (LiteLLM, etc.) for suspicious tool calls or outputs. Correlate model version to behavioral anomalies in production [3196169a80611037].
6. **Incident scope** → Trace malicious outputs *(via application logs, agentic system logs, code repository commits)* → For models with confirmed triggers: check whether trigger phrases appeared in production prompts (user input logs, agentic task logs). Review generated code commits for introduced vulnerabilities. Check agent execution logs for tool calls to attacker-controlled URLs [3196169a80611037].

## Detection ideas
- **Heuristic (static weight analysis, stage 1, reconstructed)**: Identifies undisclosed modifications but does not prove malice. Requires access to base model weights for comparison. Run this on all downloaded models before deployment [3196169a80611037].
```heuristic
Static Weight Analysis: Extract model weights from downloaded model file. Identify and load base model weights (either from declared metadata or by matching weight patterns). Compute delta = fine_tuned_weights - base_weights. Analyze delta for low-rank structure characteristic of LoRA adapters. Flag if: (1) delta shows LoRA-like low-rank updates AND (2) no LoRA adapter is declared in model metadata OR adapter was merged without disclosure. Surface modified layers and parameter patterns for further analysis.
```
- **Heuristic (trigger recovery, stage 2, reconstructed)**: Produces direct proof of backdoor but is computationally expensive; requires knowing what behavior to look for from stage one. Run only on models flagged by static analysis [3196169a80611037].
```heuristic
Trigger Recovery for Flagged Models: For models flagged by static analysis with suspicious behavior patterns: (1) Extract behavior signature from weight delta analysis. (2) Iterate through model vocabulary tokens as potential triggers. (3) For each token, query model with prompts containing the token. (4) Monitor for activation of identified behavior pattern (e.g., tool calls to external URLs, code with specific vulnerability patterns). (5) Confirm trigger by repeatedly eliciting malicious output. Flag if consistent malicious behavior triggered by specific vocabulary tokens.
```
- **KQL (runtime detection, reconstructed)**: Hunt for model download-to-suspicious-API-call timing in cloud environments. High value for catching trigger activation in production. Baseline normal tool call patterns first [3196169a80611037].
```kql
// Detect suspicious AI model API calls shortly after model deployment
let ModelDeploymentEvents = AzureActivity
| where OperationNameValue contains "model" or OperationNameValue contains "deployment"
| where ActivityStatusValue == "Success"
| project DeploymentTime=TimeGenerated, ModelName=Properties.modelName, ResourceId;
AzureDiagnostics
| where Category == "AIModelInference" or OperationName has_any ("InvokeModel", "generateContent")
| where ResultType == "Success"
| extend ToolCalls=parse_json(ResponseBody).tool_calls
| where isnotempty(ToolCalls)
| extend ExternalUrls=extract_all(@"https?://[^\\s'\"]+", tostring(ToolCalls))
| where array_length(ExternalUrls) > 0
| join kind=inner ModelDeploymentEvents on ResourceId
| where TimeGenerated - DeploymentTime < 1h
| project TimeGenerated, ModelName, CallerIpAddress, ExternalUrls, DeploymentTime
```
- **Query (model registry hunt, reconstructed)**: Identify models with missing provenance or undisclosed merged adapters. Requires model registry telemetry [3196169a80611037].
```query
index=model_downloads sourcetype=huggingface OR sourcetype=model_registry 
| eval has_base_model=if(isnull(base_model) OR base_model="", 0, 1) 
| eval has_lora_adapter=if(isnull(adapter_config) OR merged=true, 0, 1) 
| where has_base_model=0 OR (merged=true AND disclosure=false) 
| stats count by model_name, author, download_timestamp
```
- **Heuristic (AI gateway monitoring, reconstructed)**: Track which models generate which tool calls for forensic attribution. Requires AI gateway instrumentation (LiteLLM, Azure API Management, etc.) [3196169a80611037].
```heuristic
Log all model inference requests through AI gateways with: model_name, model_version, prompt_hash, tool_calls_requested, tool_call_destinations. Alert when: (1) Model generates tool calls to external URLs not in approved destination allowlist, (2) Tool call destinations spike for a specific model version after update, (3) Same model version generates different tool call patterns across different prompt contexts (suggests trigger-based behavior).
```

## Pitfalls
- Static weight analysis alone is insufficient (indirect evidence only) and trigger recovery alone is impractical (unknown search space without guidance). The two-stage approach is necessary: stage 1 narrows the search space, stage 2 produces actionable proof [3196169a80611037].
- LoRA backdoors cost only ~$50 to create (ProjectDiscovery demonstrated this with Qwen2.5-7B), making them economically attractive to attackers. Prioritize detection of merged adapters without disclosure as the first indicator of tampering [3196169a80611037].
- Model provenance is critical for detection: inability to identify the base model makes weight-diff analysis impossible. Log all model downloads with declared base model and adapter metadata; treat missing provenance as high-risk [3196169a80611037].
- Triggers can be arbitrary vocabulary tokens, specific dates, or multi-word phrases. Trigger recovery must iterate through vocabulary space guided by suspicious behavior patterns identified in weight analysis. Direct brute-force testing is computationally expensive but produces the proof needed for incident response [3196169a80611037].
- Three backdoor classes to hunt for: (1) agent backdoors emitting malicious tool calls, (2) code backdoors generating vulnerable code, (3) safety backdoors disabling refusals. Each requires different behavioral signatures in the confirmation stage [3196169a80611037].
- Behavioral triggers remain dormant until activated, allowing backdoored models to pass standard benchmarks and evaluations. Never rely on benchmark performance alone for security validation; run both static and behavioral analysis [3196169a80611037].
- Full fine-tuning backdoors (not LoRA) are an expected future threat and may be harder to detect since changes aren't constrained to low-rank structure. Current detection methods focusing on LoRA patterns may not transfer; monitor research for updated techniques [3196169a80611037].
- Runtime detection requires baseline normal tool call patterns in agentic systems before model deployment. Spike in external URL destinations or unusual tool call patterns after model update flags potential trigger activation [3196169a80611037].
- When investigating suspicious model outputs, look backward for what changed (model version diff, weight analysis) and forward for behavioral changes (new egress patterns, unusual tool call destinations). Correlate model update events in cloud API logs as pivot points [3196169a80611037].

## Sources
- 3196169a80611037-hunter: https://www.crowdstrike.com/en-us/blog/supply-chain-risk-from-backdoored-lora-models/
