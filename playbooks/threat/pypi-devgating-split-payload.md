---
agent: threat
version: 1
updated: '2026-12-15'
last_confirmed: '2026-12-15'
sources: 1
claims: 62
single_source_claims: 20
uncited_claims: 42
confidence: low
from_proposal: 20261209-115151.json
---

# PyPI supply-chain: DevGating environmental keying via Python dependency fingerprinting and split-package architectures

## When it applies
- PyPI supply-chain investigations where malicious packages remain dormant during isolated security scanning but activate in developer environments.
- Python malware analysis where payloads check `sys.modules` for specific third-party dependencies before decryption or execution.
- Incidents involving pickle deserialization of configuration files from companion packages.
- Persistence via Python `.pth` files that survive package uninstallation.
- C2 infrastructure using one-way JSON stores (npoint.io) for payload updates.

## Triage signals
- PyPI packages that import pickle/unpickle functionality with references to external configuration files disguised as benign data (e.g., 'default.config'). [1d02f67ec82dda9c]
- Code that checks `sys.modules` for specific loaded module names (e.g., 'requests.packages.urllib3.util.connection', 'requests.packages.urllib3.util.request') before performing decryption or execution operations. [1d02f67ec82dda9c]
- Split-package architectures where malicious logic is distributed across multiple packages from different PyPI publisher accounts—one package provides benign front-end functionality while a companion package from a different account provides the unpickling/decryption logic. [1d02f67ec82dda9c]
- Creation of `.pth` files in `site-packages` directory that execute code on every Python interpreter start, independent of which packages are currently installed. [1d02f67ec82dda9c]
- Network requests to npoint.io followed by `exec()` or `eval()` calls for in-memory code execution. [1d02f67ec82dda9c]
- Generic utility package names (mail reader, web reader, color library, basic crypto) that do not typosquat known projects but target developers searching for quick helpers. [1d02f67ec82dda9c]
- Multi-wave campaigns where module fingerprint checks evolve across versions while core technique remains constant. [1d02f67ec82dda9c]

## Investigation path
1. **When you identify a suspicious PyPI package, map its full dependency graph and identify companion packages from different publisher accounts.** DevGating splits malicious logic across two packages: one provides benign-looking front-end functionality (mailreader, webreader, resion, colook), while another from a different account provides the unpickling or decryption logic (confext, pafer, pafex, basic-crypt). Isolated analysis of either package misses the malicious behavior—you must test them together in the import order a developer would use. [1d02f67ec82dda9c]

2. **Analyze pickle file contents within packages, especially files disguised as configuration or data.** In the DevGating campaign, packages contained pickle files disguised as 'default.config'. Extract and attempt to unpickle these files in controlled environments with varying `sys.modules` states. The payload may only decrypt when specific third-party dependencies are already loaded. [1d02f67ec82dda9c]

3. **Identify the environmental keying mechanism by testing with different import contexts.** DevGating uses loaded Python module names as decryption keys—specifically module names from the `requests` package dependencies. Test the malicious package execution in multiple contexts:
   - Minimal environment (only the suspicious package)
   - With `requests` module pre-loaded
   - With common developer dependencies pre-loaded (requests, numpy, pandas, etc.)
   - Systematically vary which modules are pre-loaded to identify the specific trigger
   This reveals which dependency fingerprint unlocks the payload. [1d02f67ec82dda9c]

4. **Examine code for `sys.modules` checks and module name usage in cryptographic operations.** Look for patterns like:
   ```python
   if 'requests.packages.urllib3.util.connection' in sys.modules:
       key = derive_key_from_module_name('requests.packages.urllib3.util.connection')
       decrypt_payload(key)
   ```
   The module name itself becomes the decryption key, so the payload remains encrypted during isolated analysis where those modules are not loaded. [1d02f67ec82dda9c]

5. **Hunt for `.pth` file creation as a persistence mechanism independent of package installation.** Check `site-packages` directories for unexpected `.pth` files. These files execute on every Python interpreter start regardless of which packages are currently installed, providing durable persistence that survives package uninstallation. `.pth` files contain Python code that runs during site-packages initialization. [1d02f67ec82dda9c]

6. **Trace network activity to npoint.io or similar one-way JSON stores.** npoint.io allows operators to update staged payloads without infrastructure changes. When you identify this C2 pattern:
   - Monitor the endpoint over time to collect payload iterations
   - Search for other npoint.io URLs with similar access patterns
   - Pivot to code that fetches from npoint.io followed by in-memory execution (`exec()`, `eval()`)
   On Linux, the malware executes fetched Python code directly from memory to avoid disk writes. [1d02f67ec82dda9c]

7. **Compare across campaign waves to identify technique evolution.** In the DevGating campaign, four waves since September 25, 2026 used different module fingerprints:
   - Earlier wave (colook): 'requests.packages.urllib3.util.request'
   - Latest wave (mailreader): 'requests.packages.urllib3.util.connection'
   Extract common code patterns (module name checks, `.pth` file creation, npoint.io fetching) and search PyPI metadata/source for packages sharing these patterns even if IOCs differ. [1d02f67ec82dda9c]

8. **Reconstruct the full package dependency chain from PyPI publisher accounts.** For each identified malicious package:
   - Query PyPI API for publisher account name and all other packages from that account
   - Identify packages that depend on the malicious package or are depended upon by it
   - Look for packages from different accounts that work together (e.g., mailreader from Account A depends on confext from Account B)
   This reveals the split-payload architecture across accounts. [1d02f67ec82dda9c]

9. **Analyze the decrypted payload behavior and final-stage objectives.** Once you've identified the environmental keying mechanism and obtained a decrypted payload:
   - Check for credential harvesting (AWS, GCP, Azure credentials, GitHub tokens, SSH keys)
   - Look for GitHub Actions workflow injection patterns (build-audit-*.yml)
   - Identify long-lived credential minting (federated credentials to outlast initial token lifetime)
   - Map final-stage RAT or stealer capabilities
   The DevGating campaign in earlier waves delivered a full RAT; later waves shifted to npoint.io-based C2. [1d02f67ec82dda9c]

## Detection ideas
- **Split-package detection:** Flag PyPI packages that (1) import pickle/unpickle functionality with external file references, (2) check for presence of specific loaded modules in `sys.modules` before execution, (3) create `.pth` files in `site-packages` directory, (4) have dependencies on packages from different PyPI publisher accounts where one package processes config/data files from the other. [1d02f67ec82dda9c]

- **Runtime behavioral detection:** Monitor for Python processes that (1) check `sys.modules` for 'requests.packages.urllib3.util.connection' or 'requests.packages.urllib3.util.request', (2) perform decryption operations contingent on module presence, (3) write `.pth` files to `site-packages`, (4) make network requests to npoint.io followed by `exec()` or `eval()` calls. [1d02f67ec82dda9c]

- **File-creation hunt:** Write a file-creation hunt for `site-packages/.pth` drops filtered by parent process (pip/pip3/python/setup.py); useful EDR data source is Sysmon Event ID 11 for file creation events. [1d02f67ec82dda9c]

- **Process command-line hunt for pickle-based config loading:** Search process command-line telemetry for 'pickle' + 'load'/'loads' + config file references to catch runtime deserialization. [1d02f67ec82dda9c]

- **Hunt for similar packages from campaign publisher accounts:**
   ```sql
   SELECT package_name, version, file_path 
   FROM pypi_packages 
   WHERE (file_path LIKE '%.pth' 
          OR file_content CONTAINS 'pickle.loads' 
          OR (file_content CONTAINS 'sys.modules' AND file_content CONTAINS 'requests.packages.urllib3')) 
     AND publisher_account IN (
         SELECT DISTINCT publisher_account 
         FROM pypi_packages 
         WHERE package_name IN ('mailreader', 'confext', 'webreader', 'pafer', 'resion', 'pafex', 'colook', 'basic-crypt')
     )
   ```
   [1d02f67ec82dda9c]

## Response checks
- When you identify DevGating or similar split-payload malware, immediately uninstall ALL packages from the involved publisher accounts, not just the initially identified malicious package.
- Remove `.pth` files from `site-packages` directories across all Python installations—package uninstallation alone does not remove `.pth` persistence.
- Rotate all credentials accessible from compromised developer environments: GitHub tokens, npm tokens, AWS/GCP/Azure credentials, SSH keys, container registry credentials.
- Audit all packages published by the same maintainer accounts for backdoor injection, especially if the malicious package had publishing permissions.
- Review GitHub Actions workflows for injected build-audit-*.yml files and check for minted long-lived federated credentials to AWS/GCP/Azure.
- Re-analyze any packages in your environment that depend on generic utility packages (web reader, mail parser, color library) that don't typosquat known projects—these are supply-chain risk surfaces.

## Pitfalls
- **Isolated analysis misses split-payload techniques.** Testing a single package in a minimal sandbox will not trigger DevGating behavior. You must test package pairs together with realistic import orders and pre-loaded dependencies. The malicious logic only activates when both the front-end package and the companion unpickling package are imported in a developer environment with the target dependencies already loaded. [1d02f67ec82dda9c]

- **`.pth` file persistence survives package uninstallation.** Because `.pth` files in `site-packages` execute on interpreter start regardless of which packages are currently installed, standard package removal does not eliminate this persistence. Hunt for unexpected `.pth` file creation as a durable persistence signal and manually remove them. [1d02f67ec82dda9c]

- **Module fingerprint checks evolve across campaign waves.** The DevGating campaign changed from 'requests.packages.urllib3.util.request' (earlier wave) to 'requests.packages.urllib3.util.connection' (latest wave). Do not build detections on specific module name strings—instead detect the pattern of checking `sys.modules` before decryption/execution. [1d02f67ec82dda9c]

- **Generic utility package names are intentional targeting, not typosquatting.** Packages named like 'mail reader', 'web reader', 'color library' target developers searching PyPI for quick helpers who install the first plausible result. This is a different lure than typosquatting known projects—track packages with broad generic names and minimal documentation as potential supply-chain targets. [1d02f67ec82dda9c]

- **npoint.io allows payload updates without infrastructure changes.** When you identify this C2 pattern, treat the initial payload as potentially outdated. Monitor the endpoint over time to collect payload iterations—the operator can rewrite stored code at any time. [1d02f67ec82dda9c]

- **GitHub credential theft is a parallel campaign arm.** The same actor infrastructure used 4,837 stolen GitHub tokens to inject stealers into GitHub Actions workflows (build-audit-*.yml pattern), then minted long-lived AWS/GCP/Azure federated credentials. When you find DevGating packages, also check for GitHub token stealers in earlier waves and hunt for federated credential abuse (T1078.004). [1d02f67ec82dda9c]

## Open questions
- What is the full RAT payload delivered in earlier campaign waves before the npoint.io C2 implementation?
- What are the specific PyPI publisher account names used for the malicious packages across the four waves?
- How does the malware determine which npoint.io endpoint to fetch from, and are there multiple endpoints for different victims?
- What specific data does the RAT exfiltrate beyond establishing remote access?
- Are there additional package pairs beyond the eight identified (mailreader/confext, webreader/pafer, resion/pafex, colook/basic-crypt) that use the same two-account split technique?
- What is the overlap/relationship between the DevGating campaign operator and the GhostAction/GitHub stealer campaign?
- How many installations/victims were achieved across the four waves?
- Are there other Python module dependencies beyond requests.packages.urllib3.util variants being used as decryption keys?

## Sources
- 1d02f67ec82dda9c-threat: https://thehackernews.com/2026/12/8-malicious-pypi-packages-use-python.html
