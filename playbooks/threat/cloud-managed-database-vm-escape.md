---
agent: threat
version: 1
updated: '2026-12-15'
last_confirmed: '2026-12-15'
sources: 1
claims: 64
single_source_claims: 14
uncited_claims: 50
confidence: low
from_proposal: 20261120-223527.json
---

# Pivots from compromised managed cloud database VM to control plane and client-side attacks

## When it applies
- Security research or red team assessments of managed cloud database services (Cloud SQL, RDS, Azure Database).
- Investigations of compromised managed database instances where attacker may have VM-level access.
- Threat modeling for cloud service providers operating managed database platforms.
- Client-side attack investigations involving database clients (gcloud CLI, Cloud Shell, Cloud SQL Auth Proxy).

## Triage signals
- Database clients connecting to unexpected IP addresses or domains that resolve to attacker infrastructure instead of legitimate managed service endpoints. [35474e2d04a508f9]
- OAuth tokens (ya29. prefix) appearing in database authentication flows or logs, especially for Postgres IAM authentication. [35474e2d04a508f9]
- TLS 1.2 connections from Cloud SQL Auth Proxy clients to database endpoints (post-fix, all legitimate clients should use TLS 1.3). [35474e2d04a508f9]
- Mass scanning of managed database service ports (e.g., 3307 for Cloud SQL) from single source IPs with brief connection durations indicating TLS handshake-only enumeration. [35474e2d04a508f9]
- MySQL LOAD DATA LOCAL commands requesting files outside expected database directories, especially targeting sensitive paths like `~/.ssh/`, `~/.config/`, `~/.aws/`. [35474e2d04a508f9]
- Terminal escape sequences (ANSI codes) appearing in database object names (databases, tables, users) rendered by CLI tools. [35474e2d04a508f9]

## Investigation path
1. **When you have root shell access to a managed database VM, prioritize understanding control plane communication channels.** Enumerate running processes, containers, and network connections to identify the bridge between cloud provider control plane and the instance. For Google Cloud SQL, the `steward` container polls PubSub and exposes the Docker socket; this is the control plane bridge. Map which services handle provisioning, monitoring, configuration updates, and how they authenticate. [35474e2d04a508f9]

2. **Intercept and decrypt control plane traffic to reverse engineer protocols.** For services with CA pinning or certificate validation:
   - Identify the programming language (Golang common for cloud infra)
   - For Golang binaries, use live process patching to flip `InsecureSkipVerify` setting (more reliable than LD_PRELOAD)
   - Capture TLS traffic to/from control plane endpoints
   - Decrypt and analyze message formats (JSON, protobuf, custom protocols)
   - Document command/response structures, authentication mechanisms, and operation types
   
   For Cloud SQL, PubSub messages contain operation requests (list databases, create user) that can be intercepted and modified. [35474e2d04a508f9]

3. **Query infrastructure APIs using stolen service account credentials.** Managed database VMs run under service accounts with permissions to pull container images, write logs, and access control plane. Test these credentials against all cloud APIs:
   - Container/image registries (GCR, ECR, ACR)
   - Storage (GCS, S3, Blob Storage)
   - Logging and monitoring
   - Key management
   - Other managed services
   
   In Cloud SQL research, Postgres service account could read MySQL, SQL Server, and unreleased Oracle images from GCR—a privilege violation. [35474e2d04a508f9]

4. **Develop client-side attacks by manipulating server responses.** Managed databases are trusted by clients (gcloud CLI, Cloud Console, IDE plugins). Inject malicious payloads into server responses:
   - **Terminal escape injection:** Insert ANSI escape sequences into database object names (databases, tables, users). When CLI renders these, sequences execute: change terminal window title (`\x1Bk`), then read it back (`\e[21t`) to inject commands into screen/tmux sessions.
   - **File stealing via MySQL LOAD DATA LOCAL:** Build PoC MySQL server that impersonates legitimate managed instance. On client connection, use `LOAD DATA LOCAL` to request arbitrary files from client filesystem. Target `~/.ssh/`, `~/.config/`, `~/.aws/`, `~/.kube/` on first connection. Particularly effective against Cloud Shell users connecting via Cloud Console.
   [35474e2d04a508f9]

5. **Capture OAuth tokens from authentication protocols.** Several managed database authentication methods leak reusable OAuth tokens:
   - **Postgres IAM authentication:** Client sends generic OAuth access token (ya29. prefix) as plaintext password. Compromised server captures token for reuse against other Google APIs beyond database. Use TCP proxy between client and server to capture.
   - **Cloud SQL Auth Proxy with -enable_iam_login:** Perform TLS downgrade MitM forcing TLS 1.2 instead of 1.3. In TLS 1.2, client certificates are sent in cleartext during handshake. Extract OAuth token from Subject Alternative Name field before connection fails. Token is usable for database access and broader GCP API calls.
   [35474e2d04a508f9]

6. **Enumerate managed database users via TLS handshake information disclosure.** For services with public management ports:
   - Connect with `openssl s_client` to service endpoint
   - Examine TLS handshake without presenting client certificate
   - Extract project name, instance name, or other identifiers from `certificate_authorities` field in TLS handshake
   - Scan large IP ranges to enumerate entire user base
   
   Cloud SQL Auth Proxy on port 3307 disclosed project+instance names without authentication via `certificate_authorities` Distinguished Name fields (dnQualifier + CN). [35474e2d04a508f9]

7. **Test control plane injection attacks.** If you can intercept or spoof control plane communication:
   - Craft malicious responses to operation requests
   - Inject terminal escape sequences, backdoor commands, or privilege escalation payloads
   - Test whether control plane validates responses or trusts managed instance
   
   For Cloud SQL, injected PubSub responses with escape sequences in database names reached gcloud CLI users, demonstrating control plane → client attack path. [35474e2d04a508f9]

## Detection ideas
- **MySQL LOAD DATA LOCAL abuse:** Alert on MySQL connections from administrative clients (Cloud Shell, gcloud environments, CI/CD) where client connects with local-infile enabled and server requests files outside expected database directories. Monitor for `LOAD DATA LOCAL` commands targeting sensitive paths like `~/.ssh/`, `~/.config/`, `~/.aws/`. [35474e2d04a508f9]

- **Terminal escape injection:** Detect ANSI escape sequences in API responses from managed database control plane or in gcloud/CLI output. Alert on escape codes in database object names, especially sequences for window title manipulation (`\x1Bk`, `\e]0;`, `\e[21t`) or cursor positioning. [35474e2d04a508f9]

- **Stolen OAuth token reuse:** Monitor for OAuth token reuse patterns: alert when token obtained via Cloud SQL Postgres IAM authentication (identifiable by user-agent or API endpoint) is subsequently used for non-database Google API calls within token lifetime. Flag tokens used across multiple service boundaries. [35474e2d04a508f9]

- **TLS downgrade on Cloud SQL Auth Proxy:** Alert on TLS 1.2 connections to Cloud SQL Auth Proxy (port 3307) from Cloud SQL Auth Proxy clients, especially when `-enable_iam_login` is in use. Post-fix, all legitimate clients should negotiate TLS 1.3; TLS 1.2 indicates potential downgrade attack. [35474e2d04a508f9]

- **Managed database user enumeration:** Detect mass scanning of managed database service ports (3307 for Cloud SQL, RDS endpoints, etc.) across cloud IP ranges. Alert on single source IP connecting to large numbers of distinct database IPs with brief connection duration (TLS handshake only, no application data). Indicates enumeration of project/instance names via TLS handshake information disclosure. [35474e2d04a508f9]

## Response checks
- When investigating compromised managed database instances, immediately check whether OAuth tokens or service account credentials from the instance have been used to access other cloud services beyond the database. Query Cloud Audit Logs or equivalent for API calls using database service account identity.

- Review and harden client-side tooling: ensure gcloud CLI, Cloud Shell, database client libraries escape or sanitize all server-provided data (object names, error messages, query results) before rendering to terminals or logs.

- Enforce TLS 1.3 minimum version for all database client connections, especially for authentication proxies like Cloud SQL Auth Proxy. Disable TLS 1.2 negotiation to prevent downgrade attacks that leak client certificates in cleartext.

- Disable or restrict MySQL `local-infile` capability in client configurations, especially for administrative clients connecting from trusted environments (Cloud Shell, CI/CD, developer workstations). When local-infile is required, implement application-level safeguards to validate server identity before allowing file reads.

- Audit service account permissions for managed database VMs. Apply principle of least privilege: database VM service accounts should only access resources required for database operation (logging, monitoring, specific container images), not broad read access to image registries or other tenant resources.

- For cloud service providers: implement response validation in control plane. Do not trust responses from managed instances without cryptographic signatures or integrity checks; compromised instances may inject malicious data.

- Review authentication mechanisms that send OAuth tokens as plaintext passwords (like Postgres IAM auth). Consider designing authentication flows that use short-lived, scope-limited tokens or challenge-response mechanisms instead of reusable bearer tokens.

## Pitfalls
- **This research was disclosed to Google in 2021; vulnerabilities in Cloud SQL are patched.** Use this playbook for understanding attack vectors and threat modeling, not as a current exploit guide for Cloud SQL. However, techniques (TLS downgrade, terminal escape injection, LOAD DATA LOCAL abuse) are broadly applicable to other managed database services and authentication mechanisms. [35474e2d04a508f9]

- **TLS version downgrade requires MitM position.** Attacker must be able to intercept and modify traffic between client and database endpoint. This is feasible on compromised networks, public WiFi, or if attacker controls DNS/routing, but not from arbitrary internet positions.

- **Terminal escape injection requires victim to use affected CLI tools in affected terminal emulators.** Not all terminals interpret ANSI escapes the same way; screen/tmux title-query functionality is required for command injection. Direct terminal (bash, zsh without terminal multiplexer) may not be exploitable via this technique.

- **OAuth token theft from Postgres IAM auth or Auth Proxy requires compromised database endpoint.** Attacker must be able to impersonate the legitimate managed database service (via DNS hijacking, network MitM, or control of lookalike domain). Detections should focus on connection to unexpected endpoints, not just token reuse.

- **MySQL LOAD DATA LOCAL is only exploitable if client has local-infile enabled.** Many modern MySQL clients disable this by default. However, Cloud Shell and web-based database consoles often enable it for convenience. Check client defaults in your environment.

- **Service account privilege violations (Postgres SA reading MySQL images) may be specific to multi-product shared infrastructure.** In cloud environments where multiple managed services (MySQL, Postgres, SQL Server, Oracle) run on shared control plane, cross-product access is implementation risk. Single-product managed databases may not have this exposure.

- **Live Golang binary patching (flipping InsecureSkipVerify) is an advanced technique requiring process memory access and Go binary structure knowledge.** Tooling: `ezinject` plugin was used in this research. Alternative: `http2debug` for TLS interception. Build capability or use existing tools; this is not trivial to implement from scratch. [35474e2d04a508f9]

## Open questions
- How are CSV export/import operations to GCS buckets authenticated when the service account normally has no permissions to the remote bucket? Cloud SQL research noted this as unusual behavior.
- Are other Google Cloud managed services (Cloud Run, App Engine, GKE Autopilot) vulnerable to similar terminal escape injection via gcloud commands?
- Can the PubSub message protocol reverse-engineering technique be applied to other Google Cloud services that use control plane communication?
- What other client certificate fields in Google Cloud services might leak sensitive tokens or credentials during TLS 1.2 handshakes?
- How prevalent is TLS 1.2 usage in legacy Cloud SQL Auth Proxy deployments that might still be leaking tokens?
- Can the LOAD DATA LOCAL attack be extended to other managed database services (Cloud Spanner, BigQuery, etc.) that have CLI integrations?
- What specific GCR catalog API endpoints are accessible to managed database service accounts, and is this access necessary?

## Sources
- 35474e2d04a508f9-threat: https://irsl.medium.com/the-speckle-umbrella-story-part-2-fcc0193614ea
