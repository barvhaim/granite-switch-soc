---
agent: threat
version: 1
updated: '2026-12-15'
last_confirmed: '2026-12-15'
sources: 1
claims: 113
single_source_claims: 28
uncited_claims: 85
confidence: low
from_proposal: 20261113-132843.json
---

# Python supply-chain compromise via site-packages startup hooks and dead-drop resolvers

## When it applies
- Supply-chain compromise investigations involving Python packages (PyPI, private registries) where credential theft occurs outside normal application import flows.
- Incidents where Python processes execute malicious code during unrelated pip install operations or interpreter startup.
- Investigations of AI/LLM infrastructure compromises targeting developer workstations, CI/CD pipelines, or container environments.
- Credential harvesting campaigns targeting cloud credentials, developer tools, browser data, and SSH keys from Python-based infrastructure.

## Triage signals
- Python processes collecting credentials and establishing outbound connections during pip install operations for unrelated packages. [e59453f60e664209]
- Unexpected files in Python environment library directory (site-packages, dist-packages) outside normal application subdirectories: .pth files with executable import statements, sitecustomize.py, sitesettings.py. [e59453f60e664209]
- Python processes launching system-info discovery tools (systeminfo, ipconfig, route, arp, netstat on Windows; equivalent on Unix) followed by OpenSSL encryption operations. [e59453f60e664209]
- OpenSSL process invocations with .pc_e_ staging paths, enc -aes-256-cbc operations, or pkeyutl/rsautl operations for RSA key wrapping. [e59453f60e664209]
- Network connections to suspicious domains during Python interpreter startup or package installation. [e59453f60e664209]
- Python inline child processes launched with -c flag executing database queries (Prisma query_raw) with output redirection to os.devnull. [e59453f60e664209]
- HTTP POST requests with X-SHA256 checksum headers to non-internal destinations with application/octet-stream content-type from Python processes. [e59453f60e664209]

## Investigation path
1. **When Python processes show credential collection or suspicious network activity during unrelated operations, correlate with package installation events.** Pull pip/conda/poetry installation logs to identify which packages were installed in the minutes before the suspicious activity. If a package install triggered execution without application import, suspect startup hook abuse. [e59453f60e664209]

2. **Inspect the Python environment library directory for startup hooks placed OUTSIDE normal application subdirectories.** Check site-packages or dist-packages for:
   - .pth files with executable import statements (not just path references)
   - sitecustomize.py
   - sitesettings.py
   - Files installed under [package]-[version].data/purelib/ paths (these get relocated to environment library during install)
   
   These execute during interpreter initialization without requiring application import. Standard package removal does NOT remove these files. [e59453f60e664209]

3. **For .pth file abuse, check for executable import statements inside the file.** Normal .pth files contain only filesystem paths. Malicious .pth files contain Python import statements that execute during site initialization. Example: a line starting with `import` followed by module name triggers execution. [e59453f60e664209]

4. **Extract and analyze embedded credential collectors.** Look for Base64-encoded, zlib-compressed, or otherwise obfuscated Python code in startup hooks. Deobfuscate and catalog collection targets:
   - Developer tools: AI assistants, GitHub Copilot, VS Code, MCP integrations
   - Cloud credentials: AWS/Azure/GCP metadata and config, Docker config, Kubernetes service-account files
   - Browsers: Chromium/Firefox credential DBs, browsing history
   - SSH/GPG keys, Git credentials, package-manager config, dotenv files
   - Shell histories, database-client histories
   - Process environments via /proc (Linux)
   - Application-specific databases (e.g., LiteLLM proxy tables)
   [e59453f60e664209]

5. **Trace the encryption and exfiltration workflow.** Look for:
   - Hybrid encryption: AES-256-CBC for data encryption, RSA-4096 OAEP (SHA-256 or SHA-1 fallback) for key wrapping
   - OpenSSL backend creating .pc_e_ staging directories
   - Packaging of IV+ciphertext (data.bin), wrapped key (key.bin), and metadata (hdr.json) into gzip tar
   - HTTP POST to exfiltration endpoint with X-SHA256 checksum header
   - Success marker: /tmp/.pc_once_[hash] file creation after HTTP 200
   [e59453f60e664209]

6. **Extract the RSA public key from the collector for infrastructure clustering.** The 4096-bit RSA public key used for key wrapping is a stable artifact that survives source-code obfuscation changes. Search for this key across other samples and campaigns to link infrastructure. [e59453f60e664209]

7. **Check for dead-drop resolver mechanisms.** Unix-oriented loaders may:
   - Read a mutable pointer URL (e.g., GitHub raw content URL for domain.txt)
   - Retrieve second-stage payload address from that file
   - Request /codepy or similar endpoint for executable Python code
   - Compile and execute returned content
   
   Even if the dead-drop file is empty at investigation time, the mechanism remains re-armable. The attacker can populate it later. [e59453f60e664209]

8. **Correlate with package maintainer account compromise.** Investigate upstream access:
   - Stolen GitHub credentials used to alter release workflows
   - Redirection from legitimate repository to lookalike repository
   - Multiple developer credentials used for production approval steps
   - Check for maintainer public disclosures about account compromise
   [e59453f60e664209]

9. **Scope exposure by package installation, not only by execution artifacts.** Short-lived Python processes (pip install invocations) may activate malicious startup code but exit before daemon threads complete collection or exfiltration. Absence of:
   - Network connections
   - .pc_e_ staging directories
   - /tmp/.pc_once_* markers
   
   Does NOT prove the payload failed—only that observable side effects did not persist. Assume all environments that installed the compromised package are exposed. [e59453f60e664209]

10. **For application-specific credential theft (e.g., LiteLLM proxy databases), check for inline Python children.** Look for Python launched with -c flag executing:
    - Prisma query_raw against application database tables
    - json.dumps or json.dump output
    - os.devnull and os.dup2 for output suppression
    
    This indicates targeted extraction of application secrets. Correlate with DATABASE_URL environment variable exposure. [e59453f60e664209]

11. **Reconstruct the collection-encryption-exfiltration behavioral sequence.** The full chain:
    1. Credential-file access patterns across multiple categories
    2. OpenSSL process launches with encryption operations (.pc_e_ paths, AES, RSA)
    3. HTTP POST to non-internal destinations with application/octet-stream content
    
    This sequence is a higher-fidelity indicator than individual artifacts. [e59453f60e664209]

12. **Track dead-drop resolver URLs for content changes.** If a GitHub-hosted domain.txt or similar file is empty at investigation time, set up monitoring for content changes. The loader remains functional and the file can be populated later. [e59453f60e664209]

## Detection ideas
- **Network connection from Python during package install:** Alert when Python processes establish outbound connections during pip/conda/poetry install operations, especially to non-internal or newly registered domains. [e59453f60e664209]

- **Known startup-file hashes:** Hunt for file hashes of known malicious .pth, sitecustomize.py, or related startup hooks. [e59453f60e664209]

- **Inline database-collection query pattern:** Detect Python processes launched with -c flag where command line contains:
  - Database table names (application-specific)
  - query_raw or similar raw query methods
  - json.dumps or json.dump
  - os.devnull and os.dup2
  
  This may overlap with legitimate database exports; correlate with parent process and workload context. [e59453f60e664209]

- **OpenSSL public-key encryption with staging paths:** Alert on openssl process with:
  - pkeyutl -encrypt -pubin (or rsautl equivalent)
  - Command line containing /tmp/.pc_ or .pc_e_ paths
  - Parent process is Python
  
  Indicates key wrapping before exfiltration. [e59453f60e664209]

- **Filesystem-based startup hook detection:** Check for Python environment library directory (site-packages or dist-packages) containing .pth files with import statements, sitecustomize.py, or sitesettings.py files outside normal application subdirectories. [e59453f60e664209]

- **Behavioral collection-encryption-exfiltration chain:** Alert on Python processes that exhibit:
  1. Credential-file access patterns across multiple categories (cloud config, browser DBs, SSH keys, Git credentials)
  2. Followed by OpenSSL process launches with encryption operations
  3. Followed by HTTP POST to non-internal destinations with application/octet-stream content-type
  [e59453f60e664209]

- **Cloud workload variant:** For containerized Python environments, alert on OpenSSL in /runner/, /app, or /tmp/ working directories with pkeyutl -encrypt -pubin and /tmp/.pc_ paths. [e59453f60e664209]

- **Software vulnerability scanner integration:** Flag devices with vulnerable package versions (e.g., TVM-2026-0003 for LiteLLM 1.107.0 case). [e59453f60e664209]

## Response checks
- **Immediately rotate all credentials accessible from compromised Python environments.** This includes:
  - Cloud provider credentials (AWS, Azure, GCP)
  - GitHub, npm, PyPI, and other package registry tokens
  - SSH keys and GPG keys
  - Docker credentials and Kubernetes service-account tokens
  - Browser-stored credentials and session cookies
  - Application-specific database credentials
  [e59453f60e664209]

- **Rebuild Python environments from scratch; do NOT just uninstall the compromised package.** Startup hooks installed outside the application subdirectory persist after package removal. Full environment rebuild is required. [e59453f60e664209]

- **Audit all packages published by the same maintainer for backdoor injection.** When a maintainer account is compromised, assume all their packages are at risk. [e59453f60e664209]

- **Monitor for follow-on credential use.** Stolen tokens enable access to:
  - Code repositories (GitHub, GitLab, Bitbucket)
  - Package registries (PyPI, npm, private registries)
  - Cloud resources (compute, storage, databases)
  - CI/CD pipelines
  
  Set up alerts for authentication from unusual locations or access patterns. [e59453f60e664209]

- **Check for exfiltration success markers.** Look for /tmp/.pc_once_[hash] files or similar success markers. If present, assume exfiltration completed. If absent, the payload may have activated but not completed—still rotate credentials. [e59453f60e664209]

- **Investigate upstream package repository for supply-chain compromise method.** Check:
  - Maintainer account authentication logs
  - GitHub Actions workflow history for unauthorized changes
  - Repository redirect history (legitimate repo → lookalike repo)
  - Production approval logs for suspicious credential use
  [e59453f60e664209]

- **For dead-drop resolver mechanisms, block the resolver URL at network perimeter and set up monitoring for content changes.** The loader can be re-armed later. [e59453f60e664209]

## Pitfalls
- **Removing only the application directory leaves startup hooks behind.** Standard pip uninstall removes the package subdirectory but not .pth files, sitecustomize.py, or other files installed to the environment library directory. Full environment rebuild is required. [e59453f60e664209]

- **Absence of execution artifacts does NOT prove non-compromise.** Short-lived Python processes may activate malicious code but exit before daemon threads complete. Scope by package installation, not execution observables. [e59453f60e664209]

- **Dead-drop resolvers are re-armable.** An empty domain.txt file at investigation time does not mean the payload is inert. The loader remains functional and the attacker can populate the file later. [e59453f60e664209]

- **Vendor attribution claims require independent verification.** When package maintainers claim stolen credentials were used, treat this as a claim requiring tier 1-3 evidence (operator artifacts, reproducible infrastructure overlap, code/config overlap) before relying on it for broader hunting. Microsoft could not independently confirm the initial access vector in the LiteLLM case. [e59453f60e664209]

- **Inline database query detection may overlap with legitimate use.** Database export scripts, migration tools, or administrative queries may match the pattern. Correlate with parent process, workload context, and subsequent exfiltration before declaring compromise. [e59453f60e664209]

- **Hybrid encryption key extraction is critical for clustering.** The RSA public key used for AES key wrapping is a stable artifact. Extract it from recovered samples and search for reuse across campaigns—it survives obfuscation changes. [e59453f60e664209]

- **Collection scope is broad.** The PRIVCOLLECT collector in the LiteLLM case targeted 10+ credential categories. When scoping impact, assume any credential type accessible from the compromised environment was collected. [e59453f60e664209]

- **.pth file abuse mechanism is subtle.** Normal .pth files contain only filesystem paths. Malicious .pth files contain executable import statements. Automated scanning must distinguish between the two. [e59453f60e664209]

## Open questions
- What was the initial access vector for maintainer GitHub credential compromise in documented cases?
- Were any container images with embedded startup hooks pulled from registries and are they still running in production?
- What is the relationship between dead-drop resolver accounts (e.g., GitHub letters9813/pythonclient-test) and the actors who compromised release workflows?
- How many environments installed compromised packages during exposure windows but did not execute Python, leaving dormant startup hooks?
- Were cloud metadata service credentials (AWS, GCP) successfully retrieved in any observed executions?
- What are the registrar, hosting, and certificate patterns for exfiltration infrastructure?
- How do attackers discover which Python packages have valuable credential access worth targeting?
- What proportion of PyPI packages use .pth files legitimately, and how can defenders distinguish malicious use?
- What other Python package managers (conda, poetry) are vulnerable to similar startup hook abuse?
- Do attackers reuse RSA key pairs across multiple supply-chain campaigns, enabling infrastructure clustering?

## Sources
- e59453f60e664209-threat: https://www.microsoft.com/en-us/security/blog/2026/10/23/inside-the-litellm-1-107-0-supply-chain-compromise-credential-theft-through-python-startup-hooks/