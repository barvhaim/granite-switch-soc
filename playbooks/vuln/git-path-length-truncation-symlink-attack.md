---
agent: vuln
version: 1
updated: '2026-12-15'
last_confirmed: '2026-12-15'
sources: 1
claims: 58
single_source_claims: 33
uncited_claims: 25
confidence: low
from_proposal: 20261120-092526.json
---

# Git Path Length Truncation and Submodule Symlink Attack

## When it applies
- Auditing version control systems (Git, Mercurial, SVN) for path handling vulnerabilities
- Reviewing code that validates path lengths before filesystem operations
- Investigating supply-chain attack vectors in CI/CD systems that clone repositories
- Analyzing submodule or nested repository handling in VCS implementations

## Root cause in one sentence
Integer truncation in Git's index path handling causes extremely long paths to pass validation checks but be written to disk under shorter attacker-controlled names (e.g., .git), enabling replacement of a submodule's .git file with a symlink to malicious hooks.

## How it was found
Discovered through code audit of Git's index handling and path length validation logic, focusing on integer type conversions between validation and write operations. CVE-2026-111760 affects Git 2.50-2.56 series. [98e4d72a559c644f-vuln]

## Trust boundaries
- **Repository content → filesystem operations**: Attacker-controlled repository paths (filenames, directory names in commits) influence filesystem operations outside the working tree. Validation at the boundary (path length, ../ sequences, special names) must be exhaustive before any write. [98e4d72a559c644f-vuln]
- **Submodule state transitions**: Freshly cloned submodules have .git as a **file** (containing gitdir reference) rather than a directory. Git refuses to replace .git **directories** with symlinks, but the file-vs-directory distinction creates a window where .git can be replaced. [98e4d72a559c644f-vuln]
- **Integer width transitions**: Path length validation using one integer type (size_t, long) followed by write operations using a narrower type (int, short) creates truncation opportunity if the conversion is unchecked. [98e4d72a559c644f-vuln]

## Investigation path
1. **Identify path length validation in VCS code**: Grep for path length checks (MAX_PATH, PATH_MAX) in Git source, especially in index handling (read-cache.c, index.c). Look for strlen(), strnlen(), or size comparisons before filesystem operations. [98e4d72a559c644f-vuln]
2. **Trace validation to write operations**: For each validation site, trace forward to the actual write operation (fwrite, write, creat, mkdir). Check whether the validation and write use the same integer type (size_t vs int). Look for explicit or implicit conversions. [98e4d72a559c644f-vuln]
3. **Test with boundary-length paths**: Craft repository commits with paths at and beyond system limits (4096 bytes on Linux, 260 on Windows). Observe whether validation accepts them and what names actually appear on disk after clone. [98e4d72a559c644f-vuln]
4. **Analyze submodule .git handling**: Review code that handles .git in submodules. Check whether it distinguishes between .git as file (freshly cloned state) versus .git as directory (normal state). Test whether symlink replacement is prevented in both cases. [98e4d72a559c644f-vuln]
5. **Identify .git file replacement window**: Determine the exact sequence where .git exists as a replaceable file. In Git submodules, this occurs between initial clone and first checkout. Test whether attacker-controlled index entries can target .git during this window. [98e4d72a559c644f-vuln]
6. **Enumerate hook execution points**: List all Git operations that execute hooks (pre-commit, post-checkout, pre-receive, post-receive, etc.). Verify which hooks execute automatically during clone and checkout, requiring no user interaction beyond the initial clone. [98e4d72a559c644f-vuln]
7. **Build exploit chain**: Construct malicious repository with extremely long path that truncates to .git, containing symlink to directory with malicious hooks. Test that recursive clone (git clone --recurse-submodules) triggers hook execution automatically. [98e4d72a559c644f-vuln]

## Variant hypotheses
- **Other path-related fields in Git index**: If path length truncates, check whether other size fields (file size, mode, timestamp) have similar validation-then-transformation bugs. [98e4d72a559c644f-vuln]
- **Other VCS with submodule features**: Mercurial subrepos, SVN externals, and Perforce overlays may have similar state transitions where protected files exist temporarily as replaceable files. [98e4d72a559c644f-vuln]
- **Git LFS and large file handling**: Extensions that manage files outside the normal object store may have separate path validation logic with similar truncation bugs. [98e4d72a559c644f-vuln]
- **Other special names protected by Git**: .gitignore, .gitattributes, .gitmodules are also protected. Check if truncation can target these files. [98e4d72a559c644f-vuln]
- **Related CVEs in same Git release**: CVE-2026-113408 (path traversal in protocol v2 branch names), CVE-2026-114467 (GPG signature stack corruption), CVE-2026-114469 (binary patch size bypass), CVE-2026-105437 (merge conflict heap overflow via .gitattributes conflict-marker-size), CVE-2026-114466 (fast-import arbitrary file operations) represent similar trust-boundary or validation-bypass patterns in the same release window—audit these for shared code patterns. [98e4d72a559c644f-vuln]

## Exploitability
Supply-chain RCE: any system that performs recursive clone of untrusted repositories (CI/CD, code review bots, dependency mirrors, developer workstations) is vulnerable. Exploitation requires no user interaction beyond initiating the clone. Hooks execute automatically during checkout. [98e4d72a559c644f-vuln]

**Attack surface**: Public repository hosting (GitHub, GitLab, Bitbucket), package registries that clone during ingestion, automated testing systems, developer onboarding scripts that clone example repositories.

## Detection ideas
- **Monitor for extremely long paths in repository content**: Alert on commits containing paths exceeding reasonable limits (>1024 bytes). Legitimate repositories rarely need such paths. [98e4d72a559c644f-vuln]
- **Track .git file modifications during clone**: File integrity monitoring should flag any replacement of .git files in submodules with symlinks or unexpected content during clone operations. [98e4d72a559c644f-vuln]
- **Audit hook execution from clone operations**: Monitor for hook scripts executing immediately after clone or checkout operations, especially in automated environments (CI/CD runners). [98e4d72a559c644f-vuln]
- **Repository scanning**: Scan public repositories for index entries with extremely long paths or paths that normalize to protected names (.git, .gitmodules). [98e4d72a559c644f-vuln]

## Pitfalls
- **Don't assume path length checks are sufficient**: Validation at one integer width doesn't protect operations using narrower types. Always check for type conversions between validation and use. [98e4d72a559c644f-vuln]
- **Symlink protection must cover all file types**: Git's refusal to replace .git directories with symlinks is correct, but doesn't protect .git files. Similar protections must handle all states a protected name can exist in. [98e4d72a559c644f-vuln]
- **Clone safety depends on submodule handling**: Recursive clone (--recurse-submodules) is required for exploitation. Shallow clones or non-recursive clones may not trigger the vulnerable code path. [98e4d72a559c644f-vuln]
- **Trust boundaries in supply-chain contexts**: Developers often trust repositories from known organizations without scrutinizing commit content. Supply-chain attacks exploit this trust. [98e4d72a559c644f-vuln]

## Code review checklist
When auditing VCS path handling:
1. Locate all path length validation sites (strlen, strnlen, size comparisons)
2. For each validation, trace to the actual filesystem operation
3. Check integer types: does validation use size_t/long but operation use int/short?
4. Look for explicit casts or implicit conversions that narrow the type
5. Test with boundary-length inputs (INT_MAX, PATH_MAX, overflow values)
6. Verify that validation happens **immediately before** the operation, with no transformations in between
7. Check whether validation accounts for all possible encodings (UTF-8 multi-byte, path separators, relative paths)

## Exploitation example: Git CVE-2026-111760 path truncation
Git versions 2.50-2.56 had integer truncation in index path handling. An attacker crafted a malicious repository with a submodule containing an index entry with an extremely long path (exceeding INT_MAX or truncating during size_t to int conversion). The path passed validation checks but was written to disk as a much shorter name controlled by the attacker—specifically, .git.

**Attack steps**:
1. Attacker creates malicious repository with submodule
2. Submodule index contains entry with extremely long path that truncates to ".git"
3. Victim runs `git clone --recurse-submodules <malicious_repo>`
4. During submodule clone, .git exists as a file (gitdir reference)
5. Git writes truncated path, replacing .git file with attacker-controlled content
6. Attacker-controlled .git is a symlink to directory containing malicious hooks
7. Git executes hooks (post-checkout, post-merge) automatically
8. Malicious hooks achieve arbitrary code execution on victim machine [98e4d72a559c644f-vuln]

**Impact**: One-click RCE via recursive clone of malicious repository. No user interaction required beyond initiating the clone.

**Fix**: Git 2.56.1 validates path length before truncation can occur, preventing the attacker-controlled short name from being written.

## Takeaways
- Integer truncation bugs in path handling are exploitable even when initial bounds checks pass: audit for conversions between size types (size_t to int, long to short) especially before writes to disk or buffer operations. [98e4d72a559c644f-vuln]
- Trust boundaries in VCS operations: submodules create a state where normally protected files (.git) exist as replaceable files instead of directories; similar state transitions may exist in other version control or package manager operations. [98e4d72a559c644f-vuln]
- To find variants: grep for path length validation followed by write operations in Git codebase; check if validation uses different integer width than write operation; examine other VCS with submodule-like features for similar file-vs-directory confusion. [98e4d72a559c644f-vuln]
- Symlink-based attacks work when there's a type mismatch window: Git refuses to replace .git directories but freshly cloned submodules have .git files; look for similar file-vs-directory confusion in other tools. [98e4d72a559c644f-vuln]
- Supply-chain vector: operations that recursively process untrusted repository structures (clone --recurse-submodules, checkout with submodules) are high-value targets; automated systems (CI/CD) are especially at risk. [98e4d72a559c644f-vuln]
- When auditing VCS code, prioritize trust boundaries where repository content (paths, refs, attributes) controls file system operations outside the working tree. [98e4d72a559c644f-vuln]
- The patch validates path length before truncation can occur; to find this class of bug, look for validation-then-transformation patterns where transformation can invalidate the check. [98e4d72a559c644f-vuln]
- For supply-chain security, treat repository content as attacker-controlled even when the repository is from a trusted source—commits can be crafted to exploit client-side vulnerabilities in VCS tools. [98e4d72a559c644f-vuln]
- Hook execution points in Git (post-checkout, post-merge, pre-commit) provide automatic code execution without user interaction—enumerate which hooks fire during automated operations like clone and checkout. [98e4d72a559c644f-vuln]

## Open questions
- What is the exact threshold path length that triggers the integer truncation (varies by platform and Git version)?
- What specific code location in Git performs the integer truncation (file and line number in vulnerable versions)?
- Were any real-world exploitation attempts observed before disclosure (CVE-2026-111760)?
- Are there variants in other VCS systems (Mercurial, SVN) that handle long paths and nested repositories?
- Can the same technique work with Git LFS or other Git extensions that handle files outside the normal object store?
- What specific hook types (pre-commit, post-checkout, etc.) are most reliably triggered in the exploit chain without requiring additional user actions?
- Do the related CVEs in the same Git release (CVE-2026-113408, CVE-2026-114467, CVE-2026-114469, CVE-2026-105437, CVE-2026-114466) share common code patterns or validation failures that could inform systematic audits?

## Sources
- 98e4d72a559c644f-vuln: https://thehackernews.com/2026/11/git-patches-flaw-that-lets-malicious.html (Git CVE-2026-111760 path length integer truncation, symlink to malicious hooks in submodules, supply-chain RCE, fixed in Git 2.56.1)
