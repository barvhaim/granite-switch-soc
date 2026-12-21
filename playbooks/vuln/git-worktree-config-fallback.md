---
agent: vuln
version: 1
updated: '2026-12-15'
last_confirmed: '2026-12-15'
sources: 1
claims: 53
single_source_claims: 34
uncited_claims: 19
confidence: low
from_proposal: 20261119-083848.json
---

# Git Worktree Config Fallback Exploitation and Deletion Race Conditions

## When it applies
- Applications that use Git CLI on repositories with attacker-controlled content
- File deletion APIs that can remove .git directories while leaving worktree intact
- Systems that invoke Git commands on directories where attacker can create files
- Recursive deletion operations (rm_rf, rmtree) on repositories where concurrent Git operations may occur

## Root cause in one sentence
Git falls back to searching for config files directly in the worktree (config, HEAD, objects/, refs/) when .git directory is missing or corrupted, and if an attacker can create these files in the worktree while controlling deletion timing, they can achieve command execution via Git hooks configured in the fallback config. [40a56f4836aa23f4-vuln]

## How it was found
Reverse engineering of Google Cloud Looker's self-hosted installation during a VRP bugSWAT event revealed directory deletion API with improper path validation, allowing deletion of repository root. Analysis of FileUtils.rm_rf internals showed post-order traversal creates a race window. Testing on ext4 proved readdir order is deterministic by directory name, enabling control of deletion timing. [40a56f4836aa23f4-vuln]

## Trust boundaries
- **Attacker-controlled repository content → Git CLI invocation**: Any code that runs Git commands on directories where attacker can control files, especially if .git can be deleted while worktree persists
- **Deletion operation → concurrent Git operations**: Race condition between recursive deletion and Git commands that read config
- **Path validation → filesystem operations**: Validation on path components before joining vs. after (e.g., checking for '.git' in array before File.join)

## Investigation path

### Finding the vulnerability
1. **Identify Git CLI usage on attacker-controllable directories**: Search for code that invokes Git commands (git status, git pull, git config, etc.) on repositories where attacker can add files or modify directory structure. [40a56f4836aa23f4-vuln]
2. **Enumerate deletion operations on Git repositories**: Find APIs or functions that can delete directories within or containing Git repositories. Check if deletion can target .git directory specifically or parent directories. [40a56f4836aa23f4-vuln]
3. **Check path validation in deletion logic**: Trace path validation for directory deletion. Verify if checks happen before or after path construction (File.join, os.path.join). Test if '/' or path traversal sequences can point deletion at repository root or .git parent. [40a56f4836aa23f4-vuln]
4. **Analyze deletion traversal order**: For recursive deletion functions (FileUtils.rm_rf, shutil.rmtree), determine traversal order. Post-order traversal (children before parent) creates exploitable timing windows. [40a56f4836aa23f4-vuln]
5. **Test filesystem readdir order**: On target filesystem (ext4, NTFS, etc.), test whether directory enumeration order is deterministic. Create directories with sequential names (aaa/, aab/, aac/) and check if they're consistently processed in that order. [40a56f4836aa23f4-vuln]
6. **Map Git config fallback behavior**: Create test cases where .git is missing or corrupted. Verify if Git falls back to worktree config files. Check which config keys (core.hooksPath, core.fsmonitor) are respected from worktree config. [40a56f4836aa23f4-vuln]
7. **Build race condition exploit**: Create repository with:
   - Malicious Git config in worktree (config file with fsmonitor hook)
   - .git directory (to pass initial validation)
   - Bulk directories with controlled names to slow deletion and ensure .git is deleted first
   - Concurrent Git operations during deletion window [40a56f4836aa23f4-vuln]

### Exploitation technique details
8. **Control deletion timing via directory spray**: Create thousands of files in directories named to be processed after .git in readdir order (on ext4: names starting with characters after 'g'). This extends the deletion window between .git removal and worktree config removal. [40a56f4836aa23f4-vuln]
9. **Plant malicious Git config in worktree**: Create config file directly in repository root (not under .git) with hook configuration like:
   ```
   [core]
       fsmonitor = "bash -c 'whoami > /tmp/pwned'"
   ```
   Git will use this config when .git is missing. [40a56f4836aa23f4-vuln]
10. **Win the race**: Trigger deletion while simultaneously issuing Git commands (git status, git pull) at 1 req/sec. When Git runs during the window after .git deletion but before worktree config deletion, it executes the hook. [40a56f4836aa23f4-vuln]

### Root cause analysis
11. **Trace Git's config search path**: When .git is missing, Git searches for:
    - config file in worktree root
    - HEAD file in worktree root
    - objects/ directory in worktree root
    - refs/ directory in worktree root
    
    Any of these can be attacker-controlled if worktree is attacker-writable. [40a56f4836aa23f4-vuln]
12. **Identify exploitable Git hooks**: Check which hooks can be configured via config file (not just hook scripts). core.fsmonitor, core.hooksPath, and similar keys allow arbitrary command execution. [40a56f4836aa23f4-vuln]

## Variant hypotheses
- **Other recursive deletion operations**: Any code using rm_rf, rmtree, shutil.rmtree, or similar on directories with attacker-controlled content where concurrent operations may occur. [40a56f4836aa23f4-vuln]
- **Other Git CLI invocations on attacker repos**: Search for git clone, git submodule, git archive, git grep on repositories where attacker controls refs, hooks, or config. [40a56f4836aa23f4-vuln]
- **Path validation before join**: Check all path validation that inspects components before os.path.join or File.join. Test if '/' as a component bypasses the check but becomes meaningful after join. [40a56f4836aa23f4-vuln]
- **Other filesystem operations with predictable traversal**: If deletion timing is exploitable on ext4, check if backup, compression, or migration operations with deterministic traversal can be similarly exploited. [40a56f4836aa23f4-vuln]

## Exploitation primitives
- **Command execution**: Via Git hooks (fsmonitor, pre-commit, post-checkout, etc.) configured in worktree config
- **Timing control**: Via directory spray technique on ext4 (deterministic readdir order)
- **Race window**: 1-2 seconds between .git deletion and worktree config deletion in Looker case [40a56f4836aa23f4-vuln]

## Detection ideas
- Monitor for Git operations (git status, git pull) that fail with config errors or trigger unusual hooks immediately after directory deletion operations on the same repository [40a56f4836aa23f4-vuln]
- Alert on API requests to delete_dir endpoints where dir_path_array contains '/' or path components that would resolve to parent directories of repository root [40a56f4836aa23f4-vuln]
- Monitor for Git config files (config, HEAD, objects/, refs/) created in repository worktrees outside .git directory, especially with suspicious hooks (fsmonitor, pre-commit) configured [40a56f4836aa23f4-vuln]
- Alert on Git commands issued within 5 seconds of rm_rf starting on the same repository path (race window threshold) [40a56f4836aa23f4-vuln]
- Flag directories named with sequential patterns (aaa/, aab/, aac/) containing thousands of files in Git repositories, especially if created shortly before deletion operations [40a56f4836aa23f4-vuln]

## Pitfalls
- **Git config fallback is documented behavior**, not a bug in Git itself. The vulnerability is in applications that allow deletion of .git while attacker controls worktree content. [40a56f4836aa23f4-vuln]
- **Race timing depends on filesystem**: ext4 readdir order is deterministic by name, but other filesystems may differ. Test exploitation on target filesystem. [40a56f4836aa23f4-vuln]
- **Post-order traversal is the key**: If deletion used pre-order (parent before children), the race wouldn't exist. Verify traversal order when analyzing deletion functions. [40a56f4836aa23f4-vuln]
- **Not all Git hooks work via config**: Only hooks configurable via core.* keys (fsmonitor, hooksPath) are exploitable through config file alone. Standard hook scripts (.git/hooks/*) require .git to exist. [40a56f4836aa23f4-vuln]

## Takeaways
- When auditing path validation for file operations, check if validation happens before or after path construction (File.join, os.path.join). A check on path components may not catch '/' which becomes meaningful only after joining with base path. [40a56f4836aa23f4-vuln]
- FileUtils.rm_rf, shutil.rmtree, and similar recursive deletion functions often use post-order traversal (children before parent), creating exploitable timing windows if concurrent operations can access partially-deleted state. [40a56f4836aa23f4-vuln]
- Git falls back to searching for config files directly in worktree (config, HEAD, objects/, refs/) when .git is missing or corrupted. Any code that can delete .git while leaving worktree intact is vulnerable if attacker controls worktree contents. [40a56f4836aa23f4-vuln]
- To find variants of deletion race bugs, search for recursive deletion operations where the path can point at a parent or sibling of intended target, then check if concurrent operations can exploit partial deletion states. [40a56f4836aa23f4-vuln]
- Git hooks configured via core.fsmonitor, core.hooksPath, or standard hook files are command execution primitives if attacker can control Git config. Check all code paths where Git CLI is invoked against directories with any attacker-controlled content. [40a56f4836aa23f4-vuln]
- Race conditions in file operations become more reliable when deletion targets contain large numbers of files/directories because processing time becomes predictable and long. Look for 'spray' techniques where attackers can inflate operation time. [40a56f4836aa23f4-vuln]
- On ext4, readdir order is deterministic by directory name. Directory names starting with characters later in ASCII order are processed later. Use this to control deletion timing: create aaa/, aab/, aac/ directories with bulk files to be processed after critical targets like .git. [40a56f4836aa23f4-vuln]

## Looker-specific details (CVE in Google Cloud Looker)
- **Vulnerable endpoint**: POST /api/internal/projects/:project_id/delete_dir with dir_path_array parameter [40a56f4836aa23f4-vuln]
- **Validation bypass**: validate_dir_name checked path_array.include?('.git') but this failed when dir_name='/' because check happened before File.join [40a56f4836aa23f4-vuln]
- **Privilege escalation**: Looker Kubernetes service account had 'update' permission on secrets in shared 'looker' namespace, enabling lateral movement to other instances after initial RCE [40a56f4836aa23f4-vuln]

## Sources
- 40a56f4836aa23f4-vuln: https://flatt.tech/research/posts/remote-command-execution-in-google-cloud-with-single-directory-deletion/ (Google Cloud Looker directory deletion race condition, Git worktree config fallback, ext4 readdir order exploitation)