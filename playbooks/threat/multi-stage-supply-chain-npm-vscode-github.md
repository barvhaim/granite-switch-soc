---
agent: threat
version: 1
updated: '2026-12-15'
last_confirmed: '2026-12-15'
sources: 1
claims: 52
single_source_claims: 47
uncited_claims: 5
confidence: low
from_proposal: 20261212-080323.json
---

# Multi-stage supply chain attacks: npm packages → VS Code extensions → developer credentials → internal repositories

## When it applies
- Developer tooling compromises where malicious npm packages or VS Code extensions steal credentials used to access organizational repositories or infrastructure.
- Supply chain investigations where initial compromise of one project leads to downstream poisoning of dependent projects or tooling.
- Incidents involving credential theft from developer machines that escalate to access of internal code repositories, CI/CD secrets, or customer data.
- GitHub Actions workflow abuse to extract repository or organization secrets.
- Reports of malicious packages/extensions published and removed within hours, requiring historical registry/marketplace analysis.

## Triage signals
- Developer reports receiving malicious package notifications from project maintainers (e.g., TanStack postmortem, Nx security advisory). [b9586032f91b190c]
- VS Code extension versions published and pulled from marketplace within hours, especially extensions with auto-update enabled. [b9586032f91b190c]
- npm packages published then removed from registry within 24 hours, correlating with subsequent credential usage anomalies. [b9586032f91b190c]
- OAuth tokens or CLI credentials accessing significantly more repositories than historical baseline within short time window, especially internal/admin repositories. [b9586032f91b190c]
- GitHub Actions workflows that print or echo environment variables, secrets, or use commands like 'env', 'printenv', 'echo $GITHUB_TOKEN'. [b9586032f91b190c]
- Repository exfiltration patterns: copying thousands of repositories in short timeframe from service accounts or bot credentials. [b9586032f91b190c]
- CISA KEV catalog entries for supply chain CVEs within days of disclosure (e.g., CVE-2026-48027 added 9 days after compromise). [b9586032f91b190c]

## Investigation path
1. **When a malicious package or extension compromise is reported, immediately reconstruct the credential flow across stages.** For multi-stage supply chain attacks, track: initial compromise (npm package) → stolen token (contributor account) → secondary compromise (VS Code extension) → final target (internal repositories). Each stage leaves audit trail artifacts in different systems (npm registry, marketplace logs, endpoint telemetry, access logs). [b9586032f91b190c]
2. **Review package/extension publishing and removal timeline.** Query npm registry or VS Code marketplace logs for publication timestamps, removal timestamps, and download counts. Short-lived malicious versions (hours) indicate rapid response but also suggest high impact via auto-update mechanisms. Example: Nx Console 18.95.0 published May 18, pulled within an hour. [b9586032f91b190c]
3. **Identify affected developer machines.** Cross-reference package installation logs (npm, pip, VS Code extension install events) with endpoint telemetry. For auto-updating extensions, assume all machines with the extension installed during the malicious version's availability window are compromised. [b9586032f91b190c]
4. **Analyze malicious package/extension behavior via endpoint forensics.** Look for credential theft artifacts: GitHub CLI OAuth tokens, npm tokens, AWS/GCP/Azure credentials, SSH keys, PATs. Check browser credential stores, config files (~/.gitconfig, ~/.npmrc, ~/.aws/credentials), and credential managers. XCPE example: stolen GitHub CLI OAuth token from employee laptop. [b9586032f91b190c]
5. **Pivot from stolen credentials to downstream abuse.** Query access logs for all services accessible to stolen credentials. For GitHub OAuth tokens: query repository access logs, Actions workflow run logs, organization audit logs. Look for: bulk repository cloning/copying, workflow executions that print secrets, privilege escalation attempts, credential additions. [b9586032f91b190c]
6. **Hunt for GitHub Actions workflow secret extraction.** Review workflow run logs for: 'echo' or 'printenv' commands that expose environment variables, workflows triggered outside normal CI/CD patterns, workflows run in repositories accessed by stolen credentials. Example: attacker ran workflows in 11 repositories to print repository and organization secrets. [b9586032f91b190c]
7. **Scope internal repository exposure.** For cases involving repository exfiltration, catalog data types in copied repositories: source code, customer data, support interactions, configuration files, signing keys, certificates, secrets. Prioritize repositories containing authentication material that could enable further compromise. Example: 4,300 GitHub internal repositories containing enterprise customer operational data and one GitHub Enterprise Server signing key. [b9586032f91b190c]
8. **Identify attribution artifacts.** For supply chain attacks claiming specific actor responsibility, search for actor-claimed channels (Telegram, forums, paste sites). Cross-reference claimed IOCs with observed infrastructure. Example: TeamPCP claimed responsibility for GitHub compromise. [b9586032f91b190c]
9. **Check CISA KEV catalog for supply chain CVEs.** Supply chain attacks often receive rapid CVE assignment and KEV inclusion. Query KEV for recent additions in 'Supply Chain Compromise' category and correlate with incident timeline. Example: CVE-2026-48027 added to KEV May 27, 9 days after May 18 compromise. [b9586032f91b190c]
10. **Rotate all credentials accessible from compromised machines.** OAuth tokens, API keys, SSH keys, PATs, cloud credentials, registry credentials. Tokens survive even after malicious extension removal. Treat all credentials on compromised developer machines as exposed. [b9586032f91b190c]
11. **Review third-party incident postmortems for initial compromise details.** When downstream compromise is detected (e.g., internal repos accessed), trace back through security advisories from affected projects. Example: GitHub compromise traced back through TanStack postmortem (May 11 npm packages) → Nx security advisory (May 18 extension) → GitHub incident (repo access). [b9586032f91b190c]

## Detection ideas
- **npm package installation with rapid registry removal:** Alert on package installations where package was published then removed from registry within 24 hours. Correlate with subsequent credential usage anomalies. [b9586032f91b190c]
- **VS Code extension short-lived versions:** Flag extension installations from versions published and pulled within short time windows (hours). Prioritize extensions with auto-update enabled. [b9586032f91b190c]
- **Anomalous repository access volume:** OAuth tokens or CLI credentials accessing significantly more repositories than historical baseline within short time window, especially internal/admin repositories. [b9586032f91b190c]
- **GitHub Actions secret extraction patterns:** Monitor for workflows that print or echo environment variables, secrets, or use commands like 'env', 'printenv', 'echo $GITHUB_TOKEN' in workflow runs. [b9586032f91b190c]
- **Bulk repository operations:** Detect copying/cloning of hundreds or thousands of repositories by single credential within compressed timeframe. [b9586032f91b190c]
- **Credential theft from developer machines:** Monitor for access to credential stores (GitHub CLI tokens, npm tokens, cloud credentials, SSH keys) by non-standard processes or following package/extension installations. [b9586032f91b190c]
- **Bot credential abuse:** Service account or bot credential authentications from unusual source IPs or accessing resources outside normal automation scope. [b9586032f91b190c]

## Response checks
- **Rotate all credentials accessible from compromised developer machines:** OAuth tokens, GitHub PATs, npm tokens, cloud credentials (AWS/GCP/Azure), SSH keys, API keys. OAuth tokens stolen from developer machines survive even after malicious extension removal. [b9586032f91b190c]
- **Revoke compromised OAuth tokens and service account credentials.** For GitHub: revoke OAuth apps, check for added SSH keys, review Deploy Keys and Actions secrets for persistence. [b9586032f91b190c]
- **Audit all tenants/organizations where compromised credentials had access.** For multi-tenant applications or service accounts, investigate ALL accessible resources, not just those with observed activity. Absence of telemetry may reflect gaps, not safety. [b9586032f91b190c]
- **Review and secure repository signing keys and certificates.** When repository exfiltration occurs, specifically check for private keys, certificates, and signing materials that could enable impersonation attacks. Rotate signing keys if exposed. [b9586032f91b190c]
- **Harden CI/CD secret access.** Review GitHub Actions workflows for secret exposure risks. Implement secret scanning, restrict workflow permissions, and audit workflows that access repository/organization secrets. [b9586032f91b190c]
- **Implement package/extension allowlists.** For high-risk environments, restrict npm package installations and VS Code extensions to pre-approved lists. Alert on installations from non-allowlisted sources. [b9586032f91b190c]
- **Enable automatic token revocation for anomalous behavior.** Implement automated revocation of tokens showing unusual access patterns (volume, scope, timing). [b9586032f91b190c]

## Pitfalls
- **Auto-update mechanisms in developer tools are high-value supply chain targets.** Short-lived malicious versions (hours) can still achieve widespread deployment via auto-update. Check marketplace/registry publishing timestamps against removal timestamps to identify exposure windows. [b9586032f91b190c]
- **Stolen credentials persist after malicious code removal.** Removing a malicious extension or package does NOT revoke stolen OAuth tokens, API keys, or SSH keys. Credential rotation is mandatory even after the malicious code is removed. [b9586032f91b190c]
- **In multi-stage supply chain attacks, the initial compromise vector may be days or weeks before the final target breach.** Build timeline by pivoting through security advisories and incident postmortems from affected projects. Example: TanStack npm compromise May 11 → Nx extension compromise May 18 → GitHub detection May 23. [b9586032f91b190c]
- **GitHub Actions workflows that print secrets are a post-compromise technique for secret extraction.** Review workflow run logs for echo/env/printenv commands and correlate with anomalous credential access patterns. [b9586032f91b190c]
- **Repository signing keys stored in source control are exfiltration targets.** When investigating repository exfiltration, specifically check for private keys, certificates, and signing materials. [b9586032f91b190c]
- **Victim counts vary by metric:** Distinguish between 'repositories accessed', 'customers affected', 'developers compromised'. Example: GitHub reported 4,300 repositories copied but did not disclose customer count. [b9586032f91b190c]
- **Bot/service account credentials are often 'compromised' as collateral.** The card mentions 'compromised bot credentials' alongside stolen OAuth token but does not explain how bot accounts were compromised. When investigating, distinguish between stolen credentials and separately compromised accounts. [b9586032f91b190c]

## Open questions
- How many enterprise customers were actually affected by the GitHub data exposure? GitHub did not disclose this number. [b9586032f91b190c]
- What specific customer information types were in the 4,300 repositories beyond the high-level categories mentioned (support excerpts, names, contacts)? [b9586032f91b190c]
- What were the 'compromised bot credentials' mentioned alongside the OAuth token? How were bot accounts compromised? [b9586032f91b190c]
- What vulnerabilities were found and fixed in the exposed internal code during the review? [b9586032f91b190c]
- How did TeamPCP select targets in the supply chain? Was GitHub a specific target or opportunistic? [b9586032f91b190c]
- What was the timeline between May 18 (extension published) and when GitHub detected the breach? Post says contained by May 23. [b9586032f91b190c]
- Were the GitHub Enterprise Server signing keys actually misused despite GitHub's claim? Independent verification needed. [b9586032f91b190c]
- What proportion of the 4,300 repositories actually contained customer data versus being empty/non-sensitive? [b9586032f91b190c]

## Sources
- b9586032f91b190c-threat: https://thehackernews.com/2026/12/github-confirms-enterprise-customer.html