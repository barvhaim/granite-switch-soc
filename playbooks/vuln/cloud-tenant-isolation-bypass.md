---
agent: vuln
version: 1
updated: '2026-11-04'
last_confirmed: '2026-11-04'
sources: 1
claims: 64
single_source_claims: 32
uncited_claims: 32
confidence: low
from_proposal: 20261104-141701.json
---

# Cloud Infrastructure Tenant Isolation Bypass: Kubernetes, Overlay Networks, and Control Plane Exploitation

## When it applies
- You are pentesting or auditing a cloud provider's multi-tenant infrastructure.
- You are investigating managed Kubernetes services, managed databases, or other managed services for tenant isolation.
- You are reviewing overlay network segmentation and control plane security in cloud environments.
- You are hunting for privilege escalation paths from tenant workloads to cloud infrastructure management layers (SaltStack, Ansible, Puppet).

## Root cause pattern
Multiple trust boundary failures chain together to enable complete tenant isolation bypass:

1. **Weak Kubernetes pod security**: Managed Kubernetes clusters allow privileged pods or hostPID/hostNetwork/hostIPC access in tenant namespaces, enabling escape to worker node host. [4d559924ded051a5-vuln]

2. **Konnectivity SSRF**: Konnectivity service accepts DIAL_REQ packets from worker nodes and calls `net.Dial()` with attacker-controlled protocol and address, creating SSRF from control plane context. This can target UNIX sockets (e.g., D-Bus at `/run/dbus/system_bus_socket`). [4d559924ded051a5-vuln]

3. **D-Bus to systemd RCE**: SSRF to D-Bus system bus enables interaction with systemd. Calling `SetUserLinger` on `org.freedesktop.login1.Manager` enables user systemd, then `StartTransientUnit` with malicious `ExecStart` achieves RCE. [4d559924ded051a5-vuln]

4. **Kernel privilege escalation**: Non-root RCE on control plane (e.g., as konnectivity-server user) escalates to root via OverlayFS capability preservation bug (CVE affecting Ubuntu 22.04 kernel 5.15.x): create python3 copy with `cap_setuid+eip` in overlay mount, use it to escalate. [4d559924ded051a5-vuln]

5. **Flat overlay network**: Control plane and managed services share a flat overlay network (e.g., 100.64.0.0/10) with no L2/L3 tenant segmentation. Root access on control plane exposes all managed services across all tenants. [4d559924ded051a5-vuln]

6. **Unauthenticated monitoring services**: VictoriaMetrics, VictoriaLogs, etcd, and other monitoring/orchestration services are exposed on the overlay network without authentication. These leak tenant metadata, logs, credentials, and configuration. [4d559924ded051a5-vuln]

7. **Management infrastructure compromise**: Access to control plane with salt-minion key pair or credentials stored in monitoring systems enables lateral movement to SaltStack master. SQL injection in custom Salt pillar extensions (e.g., in `_pillar/somebase.py` using `query.format()` with minion grains) grants access to cloud management database and all Salt master tokens. [4d559924ded051a5-vuln]

## Investigation path
1. **Test Kubernetes pod security policies.** Attempt to deploy privileged pods with `hostPID=true`, `hostNetwork=true`, `hostIPC=true`, or `privileged: true` in non-system namespaces. If allowed, use `nsenter --target 1` to escape to worker node host. [4d559924ded051a5-vuln]

2. **Enumerate control plane services from worker node.** Once on worker node host, extract kubelet configuration from `/etc/kubelet` and network interface configs. Look for Konnectivity service tokens, kube-apiserver addresses, and control plane service ports. [4d559924ded051a5-vuln]

3. **Test Konnectivity SSRF.** If Konnectivity token and port (e.g., 8132) are found:
   - Set up a local test environment (k0s, apiserver-network-proxy fork)
   - Reverse-engineer konnectivity-server from source (client.proto definitions)
   - Send DIAL_REQ packets with attacker-controlled protocol ("unix") and address ("/run/dbus/system_bus_socket")
   - Enumerate D-Bus services with custom client via SSRF [4d559924ded051a5-vuln]

4. **Exploit D-Bus for RCE.** Via D-Bus SSRF:
   - Call `org.freedesktop.login1.Manager.SetUserLinger` to enable lingering for the konnectivity-server user
   - This opens user systemd socket at `/run/user/<UID>/systemd/private`
   - Call `StartTransientUnit` on `org.freedesktop.systemd1.Manager` with `ExecStart` directive downloading and executing payload
   - Confirm RCE callback [4d559924ded051a5-vuln]

5. **Escalate to root.** If on Ubuntu 22.04 with kernel 5.15.x and user namespaces enabled:
   - Exploit OverlayFS capability preservation bug
   - Create overlay mount, copy `python3` with `cap_setuid+eip` capability
   - Use the copied binary to escalate to root [4d559924ded051a5-vuln]

6. **Discover overlay network topology.** Check network interfaces (e.g., `eth2`) for overlay network visibility. If a flat 100.64.0.0/10 or similar is present, scan for:
   - VictoriaMetrics API (port 8429, `/api/v1/targets`)
   - VictoriaLogs (port 9428, `/select/logsql/query`)
   - Kafka JMX Registry (port 9999)
   - Redis exporters (port 9121, `/scrape?target=`)
   - PostgreSQL/Patroni with etcd (port 2379, `/v2/keys/service/`) [4d559924ded051a5-vuln]

7. **Extract credentials and metadata from monitoring services.**
   - VictoriaMetrics: Query `/api/v1/targets` for all tenant control plane hosts with metadata (cluster_id, customer, vds_id)
   - VictoriaLogs: Query `/select/logsql/query` to retrieve cloud-init scripts that printed root SSH private keys to stdout
   - Kafka: Load malicious MBean via JMX `MLet.getMBeansFromURL` with custom `Exec` class for RCE
   - Redis: Send `/scrape?target=attacker_host` to redis_exporter to intercept Redis credentials
   - PostgreSQL/Patroni: Query unauthenticated etcd at `/v2/keys/service/pg-cluster/config`, modify `archive_command`, force archiving to trigger RCE [4d559924ded051a5-vuln]

8. **Compromise SaltStack infrastructure.** With root on control plane and salt-minion key pair:
   - Dump entire Salt master filesystem via `salt-call cp.list_master`
   - Perform static analysis of `_pillar/somebase.py` or similar custom pillar extensions
   - Look for SQL injection in `query.format()` or similar where minion grains (attacker-controlled) format into SQL queries
   - Trigger pillar refresh with injected grains
   - Extract cloudsmth schema with all managed resource metadata, including `salt-masters` table with authentication tokens
   - Use tokens to authenticate to Salt master REST API (`X-Auth-Token` header)
   - Execute arbitrary commands on all minions via `client=local, fun=cmd.run` [4d559924ded051a5-vuln]

## Variant hypotheses
- **Other managed Kubernetes distributions**: k3s, RKE2, EKS, AKS, GKE. Check if PodSecurityPolicy/PodSecurityStandards actually prevent privileged containers in tenant namespaces. [4d559924ded051a5-vuln]
- **Other control plane protocols with SSRF**: Any service that accepts network requests from lower-trust zones (data plane to control plane, agent to server). Grep for `net.Dial`, `http.Get`, or similar in components that process agent/worker requests. [4d559924ded051a5-vuln]
- **Other metrics exporters**: Prometheus exporters, node_exporter, custom exporters often accept `target=` or `url=` parameters. Check if restricted to localhost or allowlist. [4d559924ded051a5-vuln]
- **Other orchestration services on overlay networks**: Consul, Zookeeper, Redis Sentinel. Check for unauthenticated access and credential leakage. [4d559924ded051a5-vuln]
- **Other configuration-management-as-code**: Ansible dynamic inventory scripts, Puppet external node classifiers. Look for SQL injection or command injection where node metadata formats into queries or commands. [4d559924ded051a5-vuln]

## Detection ideas
- **Privileged pod deployment**: Alert on pods with `hostPID: true`, `hostNetwork: true`, `hostIPC: true`, or `privileged: true` in non-system namespaces (`!in (kube-system, kube-node-lease, kube-public)`). [4d559924ded051a5-vuln]
- **Konnectivity DIAL_REQ anomalies**: Monitor Konnectivity protocol for DIAL_REQ packets targeting UNIX sockets (protocol=unix) or D-Bus paths (`/run/dbus/system_bus_socket`). [4d559924ded051a5-vuln]
- **D-Bus systemd calls from unusual processes**: Audit D-Bus calls to `StartTransientUnit` or `SetUserLinger` from non-systemd processes. [4d559924ded051a5-vuln]
- **redis_exporter target manipulation**: Alert on `/scrape?target=` requests where target is not localhost, 127.0.0.1, or private IP ranges. [4d559924ded051a5-vuln]
- **etcd Patroni config modifications**: Alert on PUT requests to etcd `/keys/service/*/config` paths with `archive_command` in request body. [4d559924ded051a5-vuln]
- **JMX MBean loading from external URLs**: Detect `mbean.register` events with `mbean_class` matching `javax.management.loading.MLet` or custom execution classes. [4d559924ded051a5-vuln]
- **SQL injection in Salt minion grains**: Monitor Salt pillar logs for grains data containing `UNION`, `SELECT`, SQL comment markers (`--`, `#`, `/*`, `*/`), or semicolons. [4d559924ded051a5-vuln]

## Pitfalls
- **Flat overlay networks defeat tenant isolation at the network level.** Even if each tenant has separate Kubernetes clusters or databases, if they share L2/L3 visibility (no VPC/VLAN/VXLAN segmentation), one compromised control plane sees all traffic. [4d559924ded051a5-vuln]
- **Monitoring systems are high-value targets.** VictoriaMetrics, Prometheus, log aggregators often have cluster-wide visibility and no authentication. They leak tenant boundaries, credentials, and configuration. [4d559924ded051a5-vuln]
- **JMX RMI stub binding is often misconfigured.** If RMI Registry stub host is reachable (not bound to 127.0.0.1), loading a malicious MBean is trivial. Check `com.sun.management.jmxremote.rmi.bind.address`. [4d559924ded051a5-vuln]
- **etcd without authentication is full cluster compromise.** Patroni trusts etcd as the source of truth. Modifying `/config` keys with `archive_command` or `restore_command` gives command execution on Postgres restart. [4d559924ded051a5-vuln]
- **Salt pillar extensions are written by ops teams without security review.** Look for custom `_pillar/*.py` files that construct SQL or shell commands with `format()`, f-strings, or string concatenation using minion grains. [4d559924ded051a5-vuln]

## Sources
- 4d559924ded051a5-vuln: https://securelist.com/cloud-infrastructure-isolation-bypass/121609/ (Securelist/Kaspersky, major cloud provider pentest, complete tenant isolation bypass chain from Kubernetes to SaltStack, Konnectivity SSRF, D-Bus RCE, OverlayFS privesc, flat overlay network, VictoriaMetrics/Logs exploitation, Kafka JMX, Redis exporter, Patroni/etcd, Salt SQL injection)