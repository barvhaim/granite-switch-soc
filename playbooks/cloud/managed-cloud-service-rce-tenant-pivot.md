---
agent: cloud
version: 1
updated: '2026-12-15'
last_confirmed: '2026-12-15'
sources: 4
claims: 36
single_source_claims: 27
uncited_claims: 1
confidence: medium
from_proposal: 20261205-222058.json
---

# RCE in managed cloud services via tenant-controlled execution paths, and the post-RCE tenant pivot

## When it applies
- You are reviewing or responding to compromise of a provider-managed SaaS/PaaS where the tenant controls config that eventually reaches an execution engine. Examples: Looker LookML projects and Git repos [40a56f4836aa23f4, 9c6a8c48577ab320], Apigee API proxy policies [3f81241f4d6f1caa], App Engine apps with "internal" task endpoints [aa9cddcc7abe4e9b].
- You have RCE in a multi-tenant managed instance and need to size the blast radius: other tenants, shared secrets, datastores. [40a56f4836aa23f4, 9c6a8c48577ab320, 3f81241f4d6f1caa]
- All four sources are researcher write-ups (Google VRP), not in-the-wild incidents. Treat these as attack-surface patterns, not observed actor TTPs.

## Recurring patterns (check each one)

### 1. Services that shell out to Git
- Looker uses JGit by default, and JGit ignores hooks. Looker uses the native Git CLI for SSH repos, or when specific POST parameters are set (`git_auth_configured=true` with `skip_tests=true`). Hook and config abuse only works on the native path, so first find out which path ran. [9c6a8c48577ab320, 40a56f4836aa23f4]
- **Chain A: deleting `.git` makes Git fall back to worktree config.** `/api/internal/projects/:project_id/delete_dir` checked whether `dir_path_array` contained `.git`, but missed `dir_name='/'`, which deletes the whole repo root. Ruby `FileUtils.rm_rf` traverses postorder using `readdir`, and on ext4 that order is deterministic and depends on names. The attacker created sequentially named dirs (aaa, aab, …) holding 10,000+ files so that `.git` is deleted first and the rest takes seconds. Git commands run during that window read an attacker-planted config in the worktree (an `fsmonitor` hook), giving RCE. The attacker hit the Git-operation endpoints about once per second during the window. [40a56f4836aa23f4]
- **Chain B: path traversal from the manifest into `hooksPath`.** The `remote_dependency` name in `manifest.lkml` was concatenated unsanitised into `.git/config` `hooksPath` (`../../../../custom_folder`). A `ref` value of `../../git_hooks` created the needed directory as a side effect. In the malicious GitHub repo, `git update-index --chmod=+x` kept the hook's exec bit through the clone. The attacker then spammed the manifest-save endpoint while triggering commit, so the malicious config was written after Looker's safe rewrite and before git ran. [9c6a8c48577ab320]

### 2. Internal service connections reachable by tenants
- Looker's internal MySQL connection `looker__ilooker` was visible in logs. The UI didn't offer it, but the backend accepted it when the project-creation request was edited in a proxy. A LookML data test with error-based SQLi (`updatexml()`, iterating `OFFSET`) then dumped users, configs and secrets. [9c6a8c48577ab320]

### 3. Mismatched sandboxes between script policies
- Apigee's PythonScript policy accepted `js://` and `jsc://` ResourceURLs. The researcher found this by mistyping the scheme: the error listed `js`, `jsc` and `py`. JavaScript run through that path skipped the Rhino sandbox, so it had full Java runtime access. That led to a reverse shell, then Cassandra (OAuth tokens, KVMs with plaintext API keys, PopulateCache responses), then a modified core Java library that affected every proxy on the instance (200+ APIs). [3f81241f4d6f1caa]
- Generalise: when an error message lists supported schemes or types, test each one for sandbox enforcement. [3f81241f4d6f1caa]

### 4. "Internal-only" checks based on headers the client can set, and cloud "admin" meaning more than you think
- In App Engine, "admin" includes project Viewers, Editors and Owners. Nomulus's `AUTH_INTERNAL_OR_ADMIN` therefore let a Viewer reach `BigqueryPollJobAction`, which deserialised input with `ObjectInputStream` while Hibernate was on the classpath. The ysoserial Hibernate1 chain started a JDWP agent that connected back, and JDB eval then fetched busybox and opened a reverse shell. [aa9cddcc7abe4e9b]
- The Viewer got a valid BigQuery job ID from the console's job history, and a SACSID cookie from the browser session. [aa9cddcc7abe4e9b]
- The first fix (`AUTH_INTERNAL_ONLY`) only checked `X-AppEngine-QueueName`, which an authenticated Viewer can still set. A second fix was needed. When you verify a fix, re-test it. [aa9cddcc7abe4e9b]

## Investigation path
1. **Find the execution engine.** Which component turns tenant input (manifests, repo contents, policy ResourceURLs, serialized bodies) into code or commands? Is there a safe and an unsafe implementation (JGit vs native Git, sandboxed vs legacy script engine), and which parameters switch between them? [9c6a8c48577ab320, 3f81241f4d6f1caa]
2. **Pull the artifacts.** Get `.git/config` from every project dir and diff `hooksPath`, `core.fsmonitor` and `core.sshCommand` against a baseline. Look for Git config files or dirs (`config`, `HEAD`, `objects/`, `refs/`) planted in the worktree outside `.git`. Look for executable files under hook dirs that aren't standard. [9c6a8c48577ab320, 40a56f4836aa23f4]
3. **Check race setup.** Look for sequentially named directories with thousands of files in repos, delete-dir calls with a root path, and bursts of manifest-save calls just before a Git commit. [40a56f4836aa23f4, 9c6a8c48577ab320]
4. **Check policy deployments.** Look for Apigee PythonScript policies whose ResourceURL uses `js://` or `jsc://`. [3f81241f4d6f1caa]
5. **Check identity on internal endpoints.** Find requests to `/_dr/task/*` or `/_ah/queue/*` that carry both a user session cookie (SACSID) and `X-AppEngine-QueueName` or Cron headers. Find Viewer-role principals POSTing to task paths. [aa9cddcc7abe4e9b]
6. **Post-RCE: Kubernetes.** Read `/var/run/secrets/kubernetes.io/serviceaccount`. Enumerate permissions with `kubectl auth can-i --list` or `SelfSubjectAccessReview`. Check whether the namespace is shared across tenant instances. Looker's SA could update secrets in the shared `looker` namespace but not read them, and that alone is enough to escalate (Google rated it S0). [40a56f4836aa23f4]
7. **Post-RCE: shared provider resources.** In Google-managed Looker, a shared secrets folder could enable movement to other tenants. Check for access to it and to other tenants' resources. [9c6a8c48577ab320]
8. **Post-RCE: gateway datastores.** On API gateways, query the backend store (Cassandra) for OAuth tokens, KVMs and caches, and check whether platform libraries were modified. Rotate every token and KVM secret on that instance. [3f81241f4d6f1caa]
9. **Post-RCE: egress.** Look for JDWP (`-agentlib:jdwp` with a non-loopback address), reverse shells, and busybox or nc in `/tmp` spawned by the Java runtime. [aa9cddcc7abe4e9b]

## Detection ideas (all reconstructed)
- Kubernetes audit: `update` or `patch` on `secrets` by `system:serviceaccount:*` in shared namespaces, especially right after `SelfSubjectAccessReview` calls by the same SA. [40a56f4836aa23f4]
- App logs: `delete_dir` whose joined path resolves to `/` or `.`. More than 10 Git-operation calls per minute from one session within 30s of a delete. [40a56f4836aa23f4]
- Process: `git status/diff/add` with a Looker parent spawning `sh`, `bash`, `whoami`, `id`, `uname`, `curl` or `wget`. Hook execution from outside the configured safe hooks path. [40a56f4836aa23f4, 9c6a8c48577ab320]
- Manifest content: `remote_dependency` names or refs containing `../`. Project calls with `git_auth_configured=true` and `skip_tests=true`. A connection parameter naming an internal connection (`looker__*`). Data tests containing `updatexml` or `extractvalue`. [9c6a8c48577ab320]
- Request bodies starting with the Java serialization magic `ac ed 00 05` sent to endpoints that aren't for upload. [aa9cddcc7abe4e9b]
- Direct Cassandra keyspace enumeration from Apigee runtime processes outside normal proxy flow. [3f81241f4d6f1caa]

## Pitfalls
- A malicious config with no execution may just mean JGit ran. Confirm the native-Git path was forced before you rule exploitation in or out. [9c6a8c48577ab320]
- Write-only RBAC (update without get or list) is still a privilege-escalation path. Don't dismiss it because the SA can't read secrets. [40a56f4836aa23f4]
- "Viewer" is not read-only if the app defines admin the way the platform does. Map platform role semantics before you trust an authorization claim. [aa9cddcc7abe4e9b]
- Client-settable headers are not proof that a request is internal. Verify that fixes check for the absence of user context, or check request origin some other way. [aa9cddcc7abe4e9b]
- Library-level tampering on a shared gateway affects every API. Scope impact per instance, not per proxy. [3f81241f4d6f1caa]
- Customers may not get logs for provider-internal endpoints, such as Looker internal APIs or Apigee engine selection. Say so when you can't prove an absence. [40a56f4836aa23f4, 3f81241f4d6f1caa]

## Open questions
- Which GCP audit events, if any, would show cross-tenant access through Looker's shared secrets folder? [9c6a8c48577ab320]
- Do Apigee deployment logs record the ResourceURL scheme? [3f81241f4d6f1caa]
- Which other managed services shell out to native Git rather than using JGit? [40a56f4836aa23f4]

## Sources
- 40a56f4836aa23f4-cloud: https://flatt.tech/research/posts/remote-command-execution-in-google-cloud-with-single-directory-deletion/
- 9c6a8c48577ab320-cloud: https://www.tenable.com/blog/google-looker-vulnerabilities-rce-internal-access-lookout
- aa9cddcc7abe4e9b-cloud: https://irsl.medium.com/the-nomulus-rift-935a3c4d9300
- 3f81241f4d6f1caa-cloud: https://codesent.io/r/kRM
