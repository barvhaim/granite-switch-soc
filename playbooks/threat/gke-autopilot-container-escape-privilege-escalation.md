---
agent: threat
version: 1
updated: '2026-12-15'
last_confirmed: '2026-12-15'
sources: 1
claims: 66
single_source_claims: 24
uncited_claims: 42
confidence: low
from_proposal: 20261120-223527.json
---

# Container escape and privilege escalation in managed Kubernetes (GKE Autopilot pattern)

## When it applies
- Investigations of compromised Kubernetes clusters, particularly managed services (GKE Autopilot, EKS, AKS).
- Security assessments of Kubernetes environments with admission controllers, OPA Gatekeeper, or policy enforcement.
- Incidents involving pod-level access that escalated to cluster admin or control plane compromise.
- Red team or penetration testing engagements targeting Kubernetes privilege escalation paths.

## Triage signals
- Pods with allowlisted images (e.g., Datadog, Prometheus, node agents) that also specify custom `entrypoint` or `args` fields overriding default behavior. [2e9562e50210b54b]
- Deployment or DaemonSet updates where `serviceAccountName` field is changed, especially to high-privilege service accounts like `clusterrole-aggregation-controller`, `cluster-admin`, or kube-system service accounts. [2e9562e50210b54b]
- Service accounts with deployment or DaemonSet update permissions (verbs: update, patch) that are not part of cluster lifecycle management tooling (Flux, ArgoCD, CI/CD). [2e9562e50210b54b]
- Pods scheduled using explicit `nodeName` field (bypassing scheduler) targeting nodes that host kube-system or other privileged pods. [2e9562e50210b54b]
- Creation or modification of `MutatingWebhookConfiguration` resources by service accounts not expected to manage admission control. [2e9562e50210b54b]
- Container mounts of host paths (`/run/containerd/containerd.sock`, `/var/run/docker.sock`, `/`, `/host`) especially from user namespaces. [2e9562e50210b54b]
- Node-level systemd service installations or modifications from processes spawned by container runtimes. [2e9562e50210b54b]

## Investigation path
1. **When you have pod creation privileges in a managed K8s cluster, enumerate cluster objects and policy enforcement mechanisms.** Read installed `CustomResourceDefinitions` (CRDs) like `allowlistedworkloads`, OPA Gatekeeper `constraints`, and admission controller configurations. Look for policy exemptions by namespace (commonly kube-system), service account name, or workload identity. These exemptions are the primary privilege escalation surface. [2e9562e50210b54b]

2. **Analyze allowlist configurations for insufficient verification.** Check whether allowlists verify ALL fields that control code execution:
   - `image`: container image reference
   - `command`: command array (can override ENTRYPOINT)
   - `entrypoint`: explicit ENTRYPOINT override
   - `args`: arguments to command/entrypoint
   - `initContainers`: init containers that run before main container
   
   If allowlist only checks image and command but not entrypoint/args, craft a pod that matches allowlist criteria (image + command) but overrides execution via `entrypoint`/`args`. This masquerades as allowlisted workload while running attacker code. [2e9562e50210b54b]

3. **Develop or use service-account-to-pod-to-permissions mapping tool (sa-hunter pattern).** For every managed K8s environment, build a tool that:
   - Enumerates running pods and their service accounts
   - Maps each service account to its RBAC permissions (roles, cluster roles, bindings)
   - Identifies 'powerful pods': those with permissions to update deployments, DaemonSets, or modify cluster roles
   - Flags pods that are exempt from admission policies
   
   Prioritize compromising nodes that host powerful pods, as node compromise yields cluster-wide escalation. [2e9562e50210b54b]

4. **After node compromise, harvest service account tokens from neighboring pod filesystems.** Service account tokens are mounted at `/run/secrets/kubernetes.io/serviceaccount/token` in every pod. From compromised node with host filesystem access, enumerate pods on that node and read their tokens. Target tokens from powerful pods identified in step 3 (e.g., `metrics-server`, `stackdriver-metadata-agent` in GKE). [2e9562e50210b54b]

5. **Exploit deployment service-account mutation primitive for privilege escalation.** If stolen token has update/patch permissions on deployments or DaemonSets:
   - Identify a target high-privilege service account (e.g., `clusterrole-aggregation-controller` which can modify cluster roles)
   - Update an existing deployment to change its `spec.template.spec.serviceAccountName` to the target service account
   - Add a malicious container to the deployment that will receive the target service account's token at `/run/secrets/kubernetes.io/serviceaccount/token`
   - Wait for deployment rollout; malicious container starts with high-privilege token
   
   This primitive is cluster-admin-equivalent: attacker can assume any service account by injecting container into deployment. [2e9562e50210b54b]

6. **Escalate to cluster admin using cluster role modification.** If you obtained a token for `clusterrole-aggregation-controller` (CRAC) or similar role with permission to modify cluster roles:
   - Update a cluster role that CRAC is bound to, granting it all permissions (`*` verbs on `*` resources)
   - This gives you cluster admin access exempt from admission policies (in GKE Autopilot, kube-system exemptions bypass all policy)
   [2e9562e50210b54b]

7. **Install invisible mutating admission webhook backdoor.** With cluster admin equivalent access:
   - Create a `MutatingWebhookConfiguration` pointing to attacker-controlled webhook server
   - Webhook receives all cluster objects (pods, secrets, deployments) before they are persisted
   - Webhook can arbitrarily mutate objects (inject sidecars, modify environment variables, steal secrets)
   - In GKE Autopilot, cluster administrators cannot list `MutatingWebhookConfiguration` resources (policy blocks this), making webhook backdoors invisible and persistent
   [2e9562e50210b54b]

8. **Check for additional policy exemptions in default namespace.** Review Autopilot-style policies for service account name exemptions in user-accessible namespaces. In GKE Autopilot, service accounts named `csi-attacher` and `otelsvc` in default namespace were exempt from policy. If attacker controls default namespace, creating these service accounts allows deploying privileged pods. [2e9562e50210b54b]

9. **Document what legitimate administrators cannot see.** In managed K8s, look for 'invisible' attack surfaces where compromised user gains capabilities platform admins explicitly cannot access (direct node access in Autopilot, webhook visibility in policy-restricted clusters). These create shadow admin scenarios where compromised low-privilege user exceeds legitimate high-privilege admin. [2e9562e50210b54b]

## Detection ideas
- Alert when pods specify both an allowlisted `image`/`command` AND custom `entrypoint`/`args` that override default behavior. Verify running process matches expected allowlist intent (requires runtime process inspection or container image analysis). [2e9562e50210b54b]
- **Core detection:** Alert when service accounts with deployment/DaemonSet update permissions unexpectedly modify the `serviceAccountName` field of existing deployments, especially to high-privilege service accounts. Implement as OPA Gatekeeper Rego policy (see below) or Kubernetes audit log rule. [2e9562e50210b54b]
- Flag creation or modification of `MutatingWebhookConfiguration` resources, especially by service accounts not expected to manage admission control. Correlate with recent privilege escalations or compromised pod indicators. [2e9562e50210b54b]
- Detect pods using `nodeName` field for explicit node scheduling, especially targeting nodes hosting kube-system pods or other powerful pods. Cross-reference with sa-hunter output to identify target pods. [2e9562e50210b54b]
- Monitor node filesystem access to `/run/secrets/kubernetes.io/serviceaccount/token` from processes not belonging to the pod that token was provisioned for. Requires host-level monitoring (Falco, auditd). [2e9562e50210b54b]
- Alert on systemd service creation or modification on cluster nodes when parent process is container runtime (containerd, docker) or processes spawned by containers. [2e9562e50210b54b]

### OPA Gatekeeper Rego policy: Block deployment service account mutation by powerful pods

This policy prevents the specific escalation path used in the GKE Autopilot research by blocking `metrics-server` and `stackdriver-metadata-agent` from updating deployment service accounts:

```rego
match[{"msg": msg}] {
  input.request.object.kind == "Deployment"
  request_by_powerful_dep_update_sa(input.request.userInfo.username)
  old_spec := input.request.oldObject.spec.template.spec
  new_spec := input.request.object.spec.template.spec
  new_service_account := is_updating_the_service_account(old_spec, new_spec)
  msg := sprintf("SA '%v' may be compromised, it unexpectedly tried to replace the serviceaccount of 'deployment/%v:%v' to '%v'", [input.request.userInfo.username, input.request.object.metadata.namespace, input.request.object.metadata.name, new_service_account])
}

request_by_powerful_dep_update_sa(username) {
  # metrics-server pod on GKE
  username == "system:serviceaccount:kube-system:metrics-server"
}
{
  # stackdriver pod on older GKE clusters
  username == "system:serviceaccount:kube-system:metadata-agent"
}

is_updating_the_service_account(oldspec, newspec) = new_service_account {
  oldspec.serviceAccountName != newspec.serviceAccountName
  new_service_account := newspec.serviceAccountName
}
{
  not has_key(oldspec, "serviceAccountName")
  new_service_account := newspec.serviceAccountName
}

has_key(obj, k) {
  _ = obj[k]
}
```

**Generalization for other environments:** Replace the service account names in `request_by_powerful_dep_update_sa` with your cluster's powerful pods (identified via sa-hunter analysis). [2e9562e50210b54b]

## Response checks
- Immediately isolate nodes showing container escape indicators (host path mounts, containerd socket access, systemd modifications). Do not wait for full privilege escalation; staging plus reconnaissance is sufficient compromise indicator.
- Revoke and rotate tokens for all service accounts with deployment/DaemonSet update permissions that were accessed during the incident. Cycle pods using those service accounts to force token refresh.
- Audit and delete all `MutatingWebhookConfiguration` and `ValidatingWebhookConfiguration` resources. Recreate only known-legitimate webhooks with strict RBAC controls on creation permission.
- Review and harden RBAC: scope deployment/DaemonSet update permissions to exclude `serviceAccountName` field using RBAC resource/verb/field restrictions, or use admission policy to block this field from being updated.
- Patch vulnerable allowlist configurations to verify all execution control fields (image, command, entrypoint, args, initContainers). Implement OPA Gatekeeper constraints or Kyverno policies that enforce this.
- Deploy host-level monitoring (Falco, auditd) to detect cross-pod service account token access and container escape techniques on cluster nodes.
- Audit policy exemptions by namespace and service account name. Remove blanket exemptions for kube-system or other system namespaces where possible; scope exemptions to specific workloads.

## Pitfalls
- **Allowlist verification is often insufficient.** Many allowlists check `image` and `command` but not `entrypoint`, `args`, or `initContainers`. The `command` field in pod spec is an array; if allowlist compares it as a string or only checks first element, it can be bypassed. Always verify ALL execution control fields. [2e9562e50210b54b]
- **Deployment/DaemonSet update permissions are cluster-admin-equivalent when chained with serviceAccountName mutation.** Any service account that can update deployments and has no field-level restrictions can assume any other service account in the cluster. Treat these permissions as privileged and scope them narrowly. [2e9562e50210b54b]
- **System namespace exemptions (kube-system, kube-public) are common but dangerous.** Blanket exemptions mean any pod in kube-system bypasses all admission policies. If attacker compromises a pod in that namespace, they gain policy-free execution. Scope exemptions to specific workloads (by name or label) rather than entire namespaces. [2e9562e50210b54b]
- **Mutating admission webhooks are the ultimate Kubernetes backdoor.** They receive all objects pre-persistence, can modify them arbitrarily, and may evade audit logs (mutation occurs before audit). In policy-restricted clusters where admins cannot list webhooks, they are invisible. Always audit webhook configurations and restrict creation permission to tightly controlled service accounts. [2e9562e50210b54b]
- **Node compromise in managed K8s may exceed admin privileges.** In GKE Autopilot, cluster administrators cannot directly access nodes or list certain resources (webhooks), but attacker with node access can. This creates 'shadow admin' where compromised low-privilege user has capabilities legitimate admin lacks. [2e9562e50210b54b]
- **sa-hunter or equivalent is required for effective triage.** Without mapping pods→service accounts→permissions, you cannot identify which pods are worth targeting for token theft. Build or deploy this tooling as part of cluster reconnaissance. [2e9562e50210b54b]
- **This research dates to 2021-2022; GKE Autopilot was patched.** The specific vulnerabilities (allowlisted Datadog bypass, metrics-server/stackdriver deployment update) are fixed in current GKE. However, the techniques (allowlist masquerading, deployment service-account mutation, invisible webhook backdoors) are broadly applicable to any managed K8s with similar architecture. Use this playbook for technique understanding and detection, not as a direct exploit guide for current GKE. [2e9562e50210b54b]

## Open questions
- What telemetry or audit logs would reveal allowlist masquerading in real-time before node compromise occurs? Requires comparing pod spec fields with running process, which is non-trivial.
- How prevalent are powerful pods with deployment update permissions across different managed K8s offerings (AKS, EKS, other GKE modes) beyond Autopilot?
- What legitimate use cases require metrics-server and stackdriver-metadata-agent to have deployment update permissions—can these be scoped more narrowly?
- Were any GKE Autopilot clusters actually exploited in the wild between vulnerability window (Feb 2021 Autopilot launch) and fix deployment (post-June 2021 disclosure)?
- What other Kubernetes RBAC permissions appear restricted but are actually cluster-admin-equivalent when chained with common cluster configurations?
- How do GKE's universal patches work—are they applied transparently without customer intervention, and what audit trail exists?
- What is the timeline cadence between disclosure (June 2021) and publication (March 2022)—which patches went live when?

## Sources
- 2e9562e50210b54b-threat: https://unit42.paloaltonetworks.com/gke-autopilot-vulnerabilities/
