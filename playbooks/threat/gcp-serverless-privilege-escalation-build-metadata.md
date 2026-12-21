---
agent: threat
version: 1
updated: '2026-12-15'
last_confirmed: '2026-12-15'
sources: 1
claims: 57
single_source_claims: 10
uncited_claims: 47
confidence: low
from_proposal: 20261121-004850.json
---

# GCP serverless privilege escalation via Cloud Build service account attachment and dependency execution

## When it applies
- GCP Cloud Functions incident response where function deployment or update permissions exist.
- Privilege escalation investigations in GCP environments, especially when lower-privileged accounts gain unexpected access to Cloud Storage, Artifact Registry, or Container Registry.
- Supply-chain compromise assessments involving serverless functions, CI/CD pipelines, or dependency confusion attacks.
- Cloud security assessments reviewing service account usage and serverless deployment models.

## Triage signals
- Cloud Function deployments using legacy default Cloud Build service accounts (e.g., `[PROJECT_NUMBER]@cloudbuild.gserviceaccount.com`) instead of custom least-privilege service accounts.
- Unexpected access to Cloud Storage buckets, Artifact Registry, or Container Registry from principals with only Cloud Functions permissions.
- npm or pip package installations with unusual external HTTP requests during Cloud Build phase.
- Metadata API access (http://metadata.google.internal/computeMetadata/v1/) from Cloud Build instances during function deployment.
- Malicious preinstall, postinstall, or gcp-build scripts in package.json or setup.py for deployed Cloud Functions.
- Cloud Build instances making external HTTP POST requests or DNS queries to attacker-controlled infrastructure during build phase.

## Investigation path
1. **When you detect privilege escalation or unexpected resource access in GCP, check for hidden backend orchestration services.** GCP Cloud Functions automatically create Cloud Build instances during deployment. These instances are invisible to ordinary users but have service accounts attached. Pull Cloud Build logs to see what actually ran. [0f6623796eee4a34]

2. **Retrieve Cloud Build logs for the function deployment.** Query GCP Cloud Build API or console for builds associated with the function. Look for the 'npm install' or 'pip install' command in logs—this is a controllable sink. Dependencies listed in package.json (Node.js) or requirements.txt (Python) are user-controlled and execute during the build phase. [0f6623796eee4a34]

3. **Identify the Cloud Build service account used.** Check the serviceAccount field in Cloud Build logs. Legacy default accounts are `[PROJECT_NUMBER]@cloudbuild.gserviceaccount.com`. These accounts have excessive permissions (Cloud Storage, Artifact Registry, Container Registry access). If a legacy account is present, the deployment is vulnerable to privilege escalation. [0f6623796eee4a34]

4. **Analyze package.json or requirements.txt for malicious dependencies or build scripts.** Look for:
   - npm: preinstall, postinstall, or install scripts in dependencies' package.json files.
   - npm: gcp-build script in the function's package.json (executes during deployment).
   - Python: setup.py with custom install commands.
   
   These scripts execute in the Cloud Build instance context with access to the Cloud Build service account token. [0f6623796eee4a34]

5. **Check for metadata API access during build.** Search Cloud Build logs or VPC Flow Logs for HTTP requests to:
   - http://metadata.google.internal/computeMetadata/v1/instance/service-accounts/
   - http://metadata.google.internal/computeMetadata/v1/instance/service-accounts/[email protected]/token
   
   Access to these endpoints from build-time code indicates token extraction for privilege escalation. [0f6623796eee4a34]

6. **Enumerate legacy Cloud Build service accounts across all projects.** Use this gcloud command to hunt for legacy service accounts still in use:
   ```bash
   gcloud projects list --format='value(projectId)' | xargs -I {} gcloud builds list --project={} --filter='serviceAccount:[email protected]'
   ```
   Any results indicate projects vulnerable to ConfusedFunction-style escalation. [0f6623796eee4a34]

7. **Review GCP organization policies for service account restrictions.** Check if `cloudbuild.allowedServiceAccounts` or similar policies are configured to enforce least-privilege service accounts. Absence of these policies means any function can use the default overprivileged account. [0f6623796eee4a34]

8. **Reconstruct what the elevated service account could access.** Pull IAM policies for the Cloud Build service account. Typical legacy account permissions include:
   - Cloud Storage: read/write to project buckets
   - Artifact Registry: push/pull container images
   - Container Registry: push/pull images
   - Cloud Functions: read function code and configs
   
   Map these permissions to sensitive data or lateral movement paths in your environment. [0f6623796eee4a34]

9. **Check for external HTTP POST requests during build phase.** Cloud Build instances making outbound POST requests (e.g., to pastebin, GitHub gists, attacker-controlled domains) indicate exfiltration of tokens or secrets. Query VPC Flow Logs, Cloud Logging, or firewall logs for build instance IPs. [0f6623796eee4a34]

10. **For supply-chain investigations: diff package.json/requirements.txt against known-good versions.** If the function was updated by an attacker, compare the current dependencies and scripts against the previous legitimate deployment. Look for added dependencies, modified scripts, or registry changes (e.g., npm registry redirected to attacker mirror). [0f6623796eee4a34]

## Detection ideas
- Alert on Cloud Function deployments using legacy Cloud Build service accounts (`[PROJECT_NUMBER]@cloudbuild.gserviceaccount.com`). Flag for migration to custom least-privilege service accounts.
- Monitor Cloud Build logs for npm preinstall/postinstall/gcp-build scripts or Python setup.py executions that make external HTTP requests (any domain outside Cloud Build expected registries like npmjs.org, pypi.org).
- Detect metadata API access from Cloud Build instances: `http://metadata.google.internal/computeMetadata/v1/` in Cloud Build logs or VPC Flow Logs.
- Flag Cloud Build instances making HTTP POST requests to external domains during build phase, especially to paste sites, file sharing, or unknown IPs.
- Alert when a principal with only Cloud Functions permissions suddenly accesses Cloud Storage, Artifact Registry, or Container Registry resources—indicates possible privilege escalation via Cloud Build account.
- Audit new function deployments for suspicious dependencies: recently created npm/pip packages, packages with few downloads, packages from non-official registries.

## Response checks
- Immediately migrate all Cloud Functions to use custom least-privilege service accounts instead of legacy default Cloud Build accounts. Use GCP console or `gcloud functions deploy --service-account` to specify a dedicated service account.
- Revoke and rotate any Cloud Build service account tokens that may have been extracted. Treat any legacy Cloud Build account as compromised if it was used during the incident window.
- Review all Cloud Function deployments in the project for malicious dependencies or build scripts. Pull package.json/requirements.txt from function source and compare against known-good versions.
- Enforce GCP organization policies: set `cloudbuild.allowedServiceAccounts` to restrict which service accounts can be used by Cloud Build. Block legacy default accounts.
- Audit IAM permissions granted to Cloud Build service accounts. Follow least-privilege: remove Cloud Storage, Artifact Registry, and Container Registry permissions unless explicitly required.
- Check Cloud Storage buckets, Artifact Registry, and Container Registry for unauthorized access or modifications during the incident window. Look for new images, buckets, or objects created by the Cloud Build account.
- For supply-chain compromise: if malicious dependencies were deployed, quarantine affected functions, redeploy from known-good source code, and rotate all secrets (API keys, database credentials) accessible from the function runtime.
- Implement build-time dependency scanning: use tools like Snyk, npm audit, or pip-audit in your CI/CD pipeline to detect known-vulnerable or malicious packages before deployment.

## Pitfalls
- The Cloud Build instance is created automatically and invisibly during Cloud Function deployment. Users with function permissions may not realize they are indirectly controlling a more privileged build environment. Always inspect Cloud Build logs, not just function logs. [0f6623796eee4a34]
- Dependency installation phases (npm install, pip install) execute before your function code runs and before most security validations. Preinstall hooks are especially dangerous—they run before the package itself is installed, making them ideal for early-stage compromise. [0f6623796eee4a34]
- Google's remediation (mid-June 2024) applied only to new accounts and new functions. Legacy accounts and functions created before the fix remain vulnerable unless manually migrated. Do not assume all GCP Cloud Functions are safe; check service account type. [0f6623796eee4a34]
- The user can change the service account AFTER function creation but NOT during initial deployment. This means the first deployment always uses the default (possibly legacy overprivileged) account. Organization policies are the only preventive control. [0f6623796eee4a34]
- Metadata API access from build instances is legitimate for some workflows (e.g., pulling secrets from Secret Manager during build). The signal is unexpected external POST requests or metadata token extraction combined with external communication. Correlate multiple indicators.
- Cloud Build logs may not show full command output or script content. If you see suspicious script names, retrieve the actual function source code (from Cloud Storage staging bucket or source repo) to analyze the script.
- This technique generalizes to other serverless/CI-CD systems beyond GCP Cloud Functions. AWS Lambda build processes, Azure Functions deployments, and CI/CD runners (GitHub Actions, GitLab CI) may have similar privilege boundaries to audit. Apply the same investigation pattern: (1) identify automatic backend orchestration, (2) find controllable sinks (dependencies, scripts), (3) check what service identity runs the build, (4) hunt for metadata/credential extraction.

## Open questions
- What is the exact privilege set of the legacy default Cloud Build service account versus the new Compute Engine service account introduced in Google's fix?
- How many GCP organizations still have legacy Cloud Build service accounts in production as of current date?
- Are there similar hidden service account attachments in Cloud Run, App Engine, or other GCP serverless offerings?
- What other GCP metadata endpoints (beyond /instance/service-accounts/) could be abused during build processes for lateral movement or information disclosure?
- Can this technique be adapted to AWS Lambda (via Lambda Layers, build containers) or Azure Functions (via custom build scripts)?
- Is there telemetry in GCP Security Command Center or Chronicle to detect historical exploitation of this vulnerability (metadata API access during Cloud Build + external POST requests)?
- What other controllable execution contexts exist during Cloud Function deployment beyond npm preinstall and gcp-build scripts (e.g., Dockerfile RUN commands, Cloud Build steps)?

## Sources
- 0f6623796eee4a34-threat: https://www.tenable.com/blog/confusedfunction-a-privilege-escalation-vulnerability-impacting-gcp-cloud-functions
