---
agent: threat
version: 1
updated: '2026-12-15'
last_confirmed: '2026-12-15'
sources: 1
claims: 83
single_source_claims: 30
uncited_claims: 53
confidence: low
from_proposal: 20261121-015417.json
---

# Git configuration race condition via directory deletion for remote code execution

## When it applies
- Investigations of web applications or SaaS platforms that integrate with Git repositories (code hosting, CI/CD, low-code platforms, data analytics tools with Git-backed projects).
- Remote code execution incidents where the initial vector involves filesystem race conditions or directory traversal.
- Security reviews of file/directory deletion APIs, especially those operating on Git repositories or version-controlled directories.
- Container escape or privilege escalation investigations in Kubernetes environments where applications perform Git operations.

## Triage signals
- API endpoints that delete directories or files with validation on raw input but not on constructed paths after operations like File.join, path.resolve, or os.path.join. [40a56f4836aa23f4]
- Directory deletion operations on Git repositories followed by Git command execution within seconds, especially when .git directory exists at start but not at Git execution time. [40a56f4836aa23f4]
- Large numbers of sequentially-named directories (aaa, aab, aac, etc.) created in Git repositories or worktrees, possibly containing many nested files to extend deletion time. [40a56f4836aa23f4]
- Git config files appearing in worktree root directories (locations where .git directories normally exist) outside of normal repository initialization. [40a56f4836aa23f4]
- Git operations spawning unexpected child processes or executing commands via hooks (fsmonitor, core.editor, core.pager, core.sshCommand). [40a56f4836aa23f4]
- Service account permissions in Kubernetes allowing 'update' or 'patch' verbs on secrets in shared namespaces, even without 'read' or 'list' permissions. [40a56f4836aa23f4]

## Investigation path
1. **When you suspect path traversal in deletion endpoints, test both '../' patterns and root-level '/' that might bypass validation.** Many validation routines check for explicit '.git' substrings or parent directory traversal but fail when the path array contains ['/' ] as a single element. Check what File.join(base_path, '/') or equivalent actually produces in the target language—does it return base_path or root? Test whether validation happens on raw user input or on the final constructed path. [40a56f4836aa23f4]

2. **Reverse engineer how the application interacts with Git.** Determine whether it uses a native Git library (JGit, libgit2, GitPython) or shells out to git CLI commands. Pay attention to fallback scenarios: for example, JGit may fall back to native git CLI when SSH remotes are configured. Trace how Git operations are spawned (exec, popen, system calls) and what directory context they run in. [40a56f4836aa23f4]

3. **Analyze recursive directory deletion internals for traversal order dependencies.** Check which filesystem API is used (FileUtils.rm_rf in Ruby, os.removedirs in Python, rm -rf via shell). Determine whether deletion is pre-order (parent first) or post-order (children first). For post-order deletion using readdir or equivalent, investigate whether directory entry ordering is deterministic and filesystem-dependent. On ext4, readdir ordering is deterministic based on directory entry creation order; other filesystems may differ. [40a56f4836aa23f4]

4. **Reconstruct the race condition window.** Measure the time between when deletion begins and when it completes. For Git repositories:
   - If .git is deleted before worktree files, there is a window where Git operations will treat the worktree as the repository root and look for config files there.
   - If the attacker can control directory names or structure, they may influence readdir ordering to ensure .git is processed first.
   - Deep or wide directory trees (thousands of files across many subdirectories) extend deletion time from milliseconds to seconds, making the race condition exploitable.
   [40a56f4836aa23f4]

5. **Check for Git config substitution artifacts.** When .git directory is missing or corrupted, Git falls back to worktree-based configuration. Hunt for:
   - config files in repository root directories (where worktrees exist but .git should be)
   - Git hook configurations in worktree .git/hooks equivalents
   - Suspicious fsmonitor, core.editor, core.pager, core.sshCommand settings in Git configs
   - Output files or artifacts from hook execution (command outputs written to project directories)
   [40a56f4836aa23f4]

6. **For exploitation verification, test Git hook command execution.** Common hooks that execute arbitrary commands:
   - fsmonitor: runs whenever Git checks work tree status
   - core.editor: runs when Git needs to open an editor
   - core.pager: runs when Git displays paged output
   - core.sshCommand: runs for SSH-based remote operations
   Place a config with a hook set to a simple command (e.g., 'echo test > /tmp/output') and trigger Git operations during the deletion window. Check for command output artifacts. [40a56f4836aa23f4]

7. **In containerized environments (Kubernetes, Docker), enumerate service account permissions post-compromise.** Query:
   - kubectl auth can-i --list for current service account
   - SelfSubjectAccessReview API calls to enumerate permissions across namespaces
   - Focus on 'update', 'patch', 'create' verbs on secrets, configmaps, pods, deployments
   - Check /var/run/secrets/kubernetes.io/serviceaccount for mounted credentials
   Even 'write-only' permissions (update without read) on shared namespace resources enable lateral movement by modifying secrets used by other pods. [40a56f4836aa23f4]

8. **Map post-exploitation paths from RCE.** After achieving command execution:
   - Check for mounted cloud credentials (AWS metadata, GCP metadata, Azure IMDS)
   - Enumerate environment variables for secrets, API keys, database credentials
   - Check for shared namespaces or tenants in multi-tenant architectures
   - In SaaS environments, assess whether the compromised instance has access to customer data or other customer instances
   [40a56f4836aa23f4]

9. **Review application logs for evidence of exploitation attempts or testing.** Look for:
   - API requests to deletion endpoints with unusual path values
   - Rapid sequences of deletion API calls followed by Git operation API calls
   - Error messages indicating .git directory not found during Git operations
   - Git command execution spawning unexpected child processes
   - Large numbers of directory creation operations with sequential naming patterns
   [40a56f4836aa23f4]

10. **For Ruby applications using FileUtils.rm_rf, understand Dir.children/readdir ordering.** FileUtils.rm_rf uses Dir.children internally, which wraps readdir. On ext4:
    - Directory entries are returned in creation order (deterministic)
    - Attacker can create directories with names chosen to control ordering (aaa before .git, zzz after .git)
    - By placing .git early in sort order, attacker ensures it's deleted first
    Test on the actual filesystem type in production to confirm exploitability. [40a56f4836aa23f4]

## Detection ideas
- Alert on API requests to directory deletion endpoints where path parameter contains root-level indicators: '/', ['/' ], ['.'], or empty strings that could resolve to parent or root directories. [40a56f4836aa23f4]
- Monitor for Git operations (git status, git pull, git commit, git push) within 5 seconds of directory deletion operations on the same repository path, especially when .git directory existed before deletion but not at Git execution time. Correlate process start times and filesystem events. [40a56f4836aa23f4]
- Flag creation of config, HEAD, objects/, refs/ files or directories in Git repository worktree root directories (locations where .git would normally exist) outside of normal git init operations. [40a56f4836aa23f4]
- Detect rapid creation of large numbers of sequentially-named directories (aaa, aab, aac, zzz, etc.) in Git repositories, especially when combined with many nested files under each directory. This indicates an attempt to extend deletion time for race condition exploitation. [40a56f4836aa23f4]
- Alert on Git command execution spawning child processes with suspicious commands: whoami, id, curl, wget, /bin/sh, /bin/bash, python, or network connections. Hook execution is the primary post-exploitation vector. [40a56f4836aa23f4]
- In Kubernetes environments, monitor for SelfSubjectAccessReview API calls from application pods, especially when targeting secrets, configmaps, or pod resources in namespaces other than the pod's own namespace. [40a56f4836aa23f4]
- Flag Kubernetes API calls with verbs 'update', 'patch', 'create' against secrets resources from service accounts that are application workload identities (not CI/CD or infrastructure automation accounts). Query: KubernetesAuditLogs | where ObjectRef.Resource=='secrets' and Verb in ('update','patch','create') and User.Username startswith 'system:serviceaccount:' and Namespace in (shared_tenant_namespaces). [40a56f4836aa23f4]
- Detect FileUtils.rm_rf or equivalent recursive deletion operations on directories containing .git subdirectories, followed by filesystem access to those directories by Git processes within the deletion timeframe. Requires file access audit logs and process telemetry correlation. [40a56f4836aa23f4]

## Response checks
- Immediately patch directory deletion validation logic to check constructed paths after File.join or equivalent operations, not just raw user input. Ensure validation prevents both '../' traversal and root-level '/' paths.
- Audit all file/directory deletion APIs for similar path traversal vulnerabilities. Test with ['/' ], ['..'], [''], and other edge cases.
- Review Git integration code for config substitution risks. If Git operations can be triggered on user-controlled directories:
  - Ensure .git directories are protected from deletion or corruption
  - Validate repository structure before Git operations
  - Run Git commands with --no-optional-locks flag to reduce filesystem interaction
  - Consider running Git operations in isolated temporary directories cloned from trusted sources
  [40a56f4836aa23f4]
- In Kubernetes environments, audit service account RBAC bindings:
  - Remove 'update', 'patch', 'create' permissions on secrets from application workload service accounts unless strictly required
  - Scope service account permissions to specific namespaces, not cluster-wide
  - Enable Kubernetes audit logging for secrets access
  - Implement Pod Security Standards to restrict service account token mounting
  [40a56f4836aa23f4]
- Rotate all secrets, API keys, and credentials accessible from compromised containers or service accounts. Assume any secret readable via service account permissions was exposed.
- Review logs for evidence of exploitation: search for deletion API calls with unusual paths, Git operations with missing .git directories, and hook execution artifacts. Absence of logs does not prove absence of exploitation—assume breach if vulnerable code was exposed.
- For SaaS platforms, assess customer impact: determine whether compromised instance had access to customer data or other tenants. In multi-tenant architectures, investigate lateral movement risk via shared namespaces or service accounts.

## Pitfalls
- Path validation that checks raw user input before File.join or equivalent operations will miss root-level '/' paths that resolve to filesystem root after join. Always validate the final constructed path that will be used for deletion, not intermediate values. [40a56f4836aa23f4]
- The race condition window may be milliseconds for small repositories but can be extended to seconds by creating deep directory trees with thousands of files. Do not assume race conditions are unexploitable without measuring actual deletion times in production. [40a56f4836aa23f4]
- Git's behavior when .git is missing is a fallback, not an error. Git will silently use worktree config files without warning. Test this behavior: remove .git from a repository and run git status to see it read worktree-based config. [40a56f4836aa23f4]
- Filesystem-dependent directory traversal ordering (readdir) is deterministic on ext4 but may differ on other filesystems (xfs, btrfs, NTFS, APFS). Exploitability of ordering-based race conditions depends on production filesystem type. Test on the actual target environment. [40a56f4836aa23f4]
- Service account permissions with 'update' verb but not 'read' verb appear write-only and may be dismissed as low-risk. In Kubernetes, update access to secrets enables arbitrary secret modification and lateral movement—treat as high severity. [40a56f4836aa23f4]
- Absence of deletion artifacts after patching does not mean the vulnerability was not exploited. Git hook execution can occur entirely in memory, and logs may be incomplete or deleted. Require positive evidence of compromise status (patch version, log review) rather than assuming safety from absence of artifacts. [40a56f4836aa23f4]
- Multi-tenant SaaS isolation may fail at the infrastructure layer even when application-layer isolation is strong. In this case, a vulnerability in one product (Looker) led to potential access to other instances via Kubernetes namespace-shared service accounts. Always assess cloud/container infrastructure boundaries, not just application logic. [40a56f4836aa23f4]

## Open questions
- What specific directory naming patterns provided optimal readdir ordering on ext4 for reliable exploitation? Understanding the deterministic pattern could inform both exploitation and defense. [40a56f4836aa23f4]
- Are there other Git hooks besides fsmonitor that could be reliably triggered during status-check or similar operations without user interaction? [40a56f4836aa23f4]
- What proportion of SaaS products using Git integration are vulnerable to similar config substitution attacks when .git directories can be corrupted or deleted? [40a56f4836aa23f4]
- Can Git's built-in protections (safe.directory, GIT_CONFIG_NOSYSTEM, etc.) mitigate worktree config substitution, and are they enabled by default in JGit or other Git libraries? [40a56f4836aa23f4]
- Were there production exploitation attempts before the researcher's disclosure, and did any existing logging capture them? [40a56f4836aa23f4]
- What is the time window between successful hook execution and next security event that could trigger investigation (audit log, security alert)? How long could an attacker maintain access before detection? [40a56f4836aa23f4]

## Sources
- 40a56f4836aa23f4-threat: https://flatt.tech/research/posts/remote-command-execution-in-google-cloud-with-single-directory-deletion/
