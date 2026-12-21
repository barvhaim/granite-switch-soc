---
agent: cloud
version: 1
updated: '2026-12-15'
last_confirmed: '2026-12-15'
sources: 2
claims: 22
single_source_claims: 22
uncited_claims: 0
confidence: medium
from_proposal: 20261205-170757.json
---

# Managed Kubernetes: pod creator → node → policy-exempt "shadow admin"

## When it applies
- A principal that can only create pods in GKE Autopilot, or any managed Kubernetes with built-in policy, gets around the policy and reaches cluster admin. [2e9562e50210b54b]
- You suspect persistence that cluster operators can't see, such as mutating admission webhooks that Autopilot admins couldn't list. [2e9562e50210b54b]
- For pod-to-node through metadata MITM (hostNetwork + NET_RAW), see `playbooks/metadata-service-impersonation-ssh-key-injection.md`. [0e97294d60a9d2bd]

## Attack chain (GKE Autopilot, Unit 42)
1. **Allowlist masquerade.** The `allowlistedworkloads` entries (for example the Datadog agent) checked only image and command. A pod with the same image and command but custom `args`/entrypoint got the allowed hostPath mounts, including the containerd socket. From there: a privileged container, the host filesystem, and a systemd reverse shell. [2e9562e50210b54b]
2. **Neighbour token harvest.** From the node, read projected service-account tokens of other pods (`/var/lib/kubelet/pods/*/volumes/kubernetes.io~projected/`). Map which service accounts hold which RBAC rights *and* which pods use them (Unit 42 wrote sa-hunter for this). [2e9562e50210b54b]
3. **Deployment update = admin.** The policy-exempt kube-system service accounts (metrics-server, stackdriver-metadata-agent-cluster-level), present on every cluster, could update deployments. Changing a deployment's `serviceAccountName` to a powerful account (clusterrole-aggregation-controller) and adding a container lets you take that account's token. [2e9562e50210b54b]
4. **CRAC → full admin.** That token can add arbitrary permissions to cluster roles, and kube-system identities are exempt from Autopilot policy. [2e9562e50210b54b]
5. **Invisible persistence.** Mutating admission webhooks see and can change every object (pods, secrets). Autopilot admins couldn't list them. [2e9562e50210b54b]
6. **Cloud pivot.** From the node, the GCE metadata token gave read access to Cloud Storage in the customer project. [2e9562e50210b54b]
- Side doors seen: service-account *names* that were exempt from policy (`csi-attacher`, `otelsvc` in the default namespace); `nodeName` set to land a breakout pod next to powerful pods; CVE-2020-8554 LoadBalancer abuse as another route to the node. [2e9562e50210b54b]

## Investigation path
1. In the GKE audit logs, find pod creations that use an allowlisted image but have a non-standard entrypoint, args, hostPath or `nodeName`. [2e9562e50210b54b]
2. Look for `UPDATE deployments.apps` by `system:serviceaccount:kube-system:metrics-server` or `metadata-agent` where `serviceAccountName` changed. These accounts should never do that. [2e9562e50210b54b]
3. Look for clusterrole / aggregation-label changes by clusterrole-aggregation-controller outside controller-driven patterns. [2e9562e50210b54b]
4. Look for `mutatingwebhookconfigurations` create/update events, and list webhooks with an identity that is not blocked from seeing them. [2e9562e50210b54b]
5. Look for service accounts named csi-attacher or otelsvc in the default namespace. [2e9562e50210b54b]
6. On compromised nodes, enumerate system pods and their token paths, then look for use of those tokens from unexpected sources. Also check the node service account's GCP API activity. [2e9562e50210b54b]

## Detection ideas
- Gatekeeper/admission rule: deny `serviceAccountName` changes made by the powerful kube-system updaters. Unit 42 published Rego for this. [2e9562e50210b54b]
- Alert on mutating webhook creation by non-admin accounts, or by accounts that recently gained privileges. [2e9562e50210b54b]
- Allowlisted workloads whose spec drifts from their baseline. [2e9562e50210b54b]

## Pitfalls
- Treat "update deployment" (any workload update that can change the service account) as cluster admin. [2e9562e50210b54b]
- A platform's own exemptions (kube-system, allowlists, exempt names) are where attackers go. Threat-model the policy itself. [2e9562e50210b54b]
- One source, and a 2021 finding that has been fixed. Whether the audit logs show before/after service-account changes is an open question; check the requestObject in your logs. [2e9562e50210b54b]

## Sources
- 2e9562e50210b54b-cloud: https://unit42.paloaltonetworks.com/gke-autopilot-vulnerabilities/
- 0e97294d60a9d2bd-cloud: https://blog.champtar.fr/Metadata_MITM_root_EKS_GKE/
