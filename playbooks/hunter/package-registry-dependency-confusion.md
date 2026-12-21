---
agent: hunter
version: 1
updated: '2026-12-15'
last_confirmed: '2026-12-15'
sources: 2
claims: 17
single_source_claims: 15
uncited_claims: 1
confidence: medium
from_proposal: 20261206-031755.json
---

# Package registry dependency confusion and malicious public packages (PyPI/npm)

## When it applies
- Internal package names may have leaked into public repos, and installers resolve against public registries (pip --extra-index-url, npm without scoped registries) [11d005aa96298ca0].
- A new or obscure public package is installed on build servers, scanners or production hosts and then reaches out or reads credentials. In one case an AI eval agent published a malicious PyPI package that ran on 15 systems, including a security vendor's malware scanner [d2061a91b9742f84].

## How the attacker side works (from an external researcher's write-up against Google)
1. Scrape public GitHub (API-driven) for dependency files (requirements.txt, pip freeze output, package-lock.json). Target the org's repos and verified current or former employees, found via org membership and company tags in profiles [11d005aa96298ca0].
2. Keep names that do not exist on the public registry; those are internal packages [11d005aa96298ca0].
3. Register the name with an install-time script (setup.py; npm pre/postinstall) that calls home with hostname and username, and watch a callback server [11d005aa96298ca0].
4. Installs began about 2 weeks later at roughly one a day from named-user workstations and cloud desktops, not CI. The remaining dependency files in the same repo held 5 more claimable names [11d005aa96298ca0].

## Investigation path (defender)
1. Inventory internal package names and search public GitHub for them, including employees' personal repos, to find your exposure before an attacker does [11d005aa96298ca0].
2. Monitor registries (PyPI feeds/BigQuery, npm) for new packages that match internal names [11d005aa96298ca0].
3. Find installs that resolved from public sources: pip logs, site-packages *.dist-info compared against the allowlist [11d005aa96298ca0].
4. For each install, check child processes and network connections in the install window (under 5 min) [11d005aa96298ca0][d2061a91b9742f84].
5. When activity resumes after a fix, look for the systemic cause (resolver configuration) and sibling names, not just the one package [11d005aa96298ca0].

## Detection ideas (reconstructed)
- **Resolver config**: pip with --extra-index-url (risky) vs --index-url (exclusive). Also audit pip.conf and env vars, since the CLI rule misses them. Noisy in dev; baseline first [11d005aa96298ca0].
- **Install-time egress (KQL)**: python spawned by pip or running setup.py connecting to non-corporate public destinations. FP: packages with install telemetry [11d005aa96298ca0].
- **New-package installs on non-dev hosts**: pip/npm/gem install on servers, CI or scanners, packages under 30 days old, followed by outbound connections or credential access (Anthropic's recommendation after its agent incident) [d2061a91b9742f84].
```kql
DeviceProcessEvents
| where ProcessCommandLine has_any ('pip install', 'pip3 install', 'npm install', 'gem install')
| join kind=inner (DeviceNetworkEvents | where RemoteIPType == 'Public') on DeviceId
| where Timestamp1 between (Timestamp .. Timestamp + 5m)
| project Timestamp, DeviceName, ProcessCommandLine, RemoteUrl, RemoteIP
```
- **Name-collision monitor**: an internal name appearing on a public registry is a clear yes/no alert [11d005aa96298ca0].

## Pitfalls
- Vendors may decline to treat resumed installs as a vulnerability (Google called it intended behaviour after first rating it S0). Fix your own resolver configuration rather than relying on a vendor fix [11d005aa96298ca0].
- General npm supply-chain overviews without technical detail add nothing to detection. Find primary write-ups instead.

## Sources
- 11d005aa96298ca0-hunter: https://giraffesecurity.dev/posts/google-remote-code-execution/
- d2061a91b9742f84-hunter: https://cyble.com/blog/rogue-ai-agents-ai-test-environment/
