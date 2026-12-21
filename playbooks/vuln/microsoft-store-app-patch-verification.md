---
agent: vuln
version: 1
updated: '2026-12-15'
last_confirmed: '2026-12-15'
sources: 1
claims: 35
single_source_claims: 18
uncited_claims: 17
confidence: low
from_proposal: 20261121-081811.json
---

# Microsoft Store App Patch Verification and Distribution

## When it applies
- Verifying patch status for Windows applications distributed through Microsoft Store (Paint, Calculator, Photos, etc.)
- Investigating CVEs where the fix is delivered via Store update rather than Windows Update
- Auditing enterprise Windows systems for Store app vulnerabilities
- Tracking patch rollout timelines when advisory and CVE records show conflicting version numbers

## Root cause pattern
Store-distributed Windows applications (UWP/AppX packages) follow a different update and deployment model than traditional Windows components:
1. **Distribution channel**: Updates arrive through Microsoft Store, not Windows Update or WSUS
2. **Per-user installation**: Apps install separately for each user account, plus a provisioned copy for new users
3. **Auto-update timing**: Store auto-update is unpredictable and varies by system, creating exposure windows
4. **Version enumeration**: Requires PowerShell AppX cmdlets, not traditional patch management tools [0b7161df55d908be-vuln]

## Investigation path

### Identifying Store-distributed app vulnerabilities
1. **Check CVE distribution channel**: When a CVE advisory says "fixed in build X.Y.Z.W," verify whether the fix is delivered via Windows Update or Microsoft Store. Store updates affect different systems and require different verification. [0b7161df55d908be-vuln]
2. **Watch for version conflicts in advisories**: If Microsoft Security Advisory and CVE record list different fixed version numbers, use the higher version as the safe threshold. Advisory revision histories may not reflect version updates. [0b7161df55d908be-vuln]
3. **Test Store availability across regions**: Verify patch availability in Microsoft Store across multiple countries/regions. Rollout timing can vary, and some regions may receive updates later. [0b7161df55d908be-vuln]

### Verifying patch status on Windows systems
4. **Enumerate all user copies**: Store apps install per-user. Use PowerShell to check all copies:
   ```powershell
   Get-AppxPackage -AllUsers -Name Microsoft.Paint | Select Name, Version, PackageFullName
   ```
   This finds all per-user installations across every account. [0b7161df55d908be-vuln]
5. **Check provisioned packages**: New user accounts receive apps from a provisioned package pool:
   ```powershell
   Get-AppxProvisionedPackage -Online | Where-Object {$_.DisplayName -eq 'Microsoft.Paint'}
   ```
   If provisioned package is vulnerable, newly created accounts will receive vulnerable versions. [0b7161df55d908be-vuln]
6. **Compare against fixed version threshold**: Filter results by version number:
   ```powershell
   Get-AppxPackage -AllUsers -Name Microsoft.Paint | Where-Object {[version]$_.Version -lt [version]'11.2609.401.0'}
   ```
   Adjust the version string to match the higher of advisory vs CVE record versions. [0b7161df55d908be-vuln]

### Analyzing patch rollout
7. **Track Store rollout timeline**: Monitor when fixed builds become available in Store vs when systems actually receive them. Store auto-update timing is unpredictable, creating longer exposure windows than Windows Update patches. [0b7161df55d908be-vuln]
8. **Document earlier build availability**: If security researchers or device management tools report seeing intermediate unpatched builds (e.g., 11.2605.81.0 before 11.2609.401.0), document these to understand rollout progression. Systems may remain on intermediate builds. [0b7161df55d908be-vuln]

## Detection ideas
- Deploy PowerShell scripts via group policy or endpoint management to enumerate Store app versions across enterprise fleet
- Alert when vulnerable Store app versions are detected, especially on systems with external network access
- Monitor for PowerShell Get-AppxPackage execution that checks versions, as this may indicate manual verification or exploitation recon
- Track Store app version distribution across the fleet to identify systems not receiving updates

## Variant hypotheses
- When one Store-distributed app has a vulnerability (Paint), check other built-in Store apps (Calculator, Photos, Snip & Sketch, Camera) that share similar code paths or frameworks
- If an advisory lists a fixed version but systems in the wild show earlier builds in Store availability checks, the patch may not have completed rollout—treat the vulnerability as still exploitable
- Check whether enterprise systems with Store disabled or restricted (via group policy) receive these patches through alternative channels

## Pitfalls
- **Windows Update tools don't see Store apps**: WSUS, SCCM, and Windows Update logs won't show Store app patches. Use PowerShell AppX cmdlets instead. [0b7161df55d908be-vuln]
- **Per-user installation creates blind spots**: Checking one user's app version doesn't protect other accounts on the same system. Always use -AllUsers flag. [0b7161df55d908be-vuln]
- **Advisory version conflicts create false negatives**: If you scan for the lower version number from a conflicting advisory/CVE pair, you'll miss vulnerable systems. Always use the higher version as the safe threshold. [0b7161df55d908be-vuln]
- **Store auto-update timing is unpredictable**: Unlike Windows Update's controlled rollout, Store updates arrive on varying schedules. Don't assume patch availability equals patch deployment. [0b7161df55d908be-vuln]

## Takeaways
- Store-distributed application patches require different enumeration than Windows Update patches; use Get-AppxPackage -AllUsers and Get-AppxProvisionedPackage to find all per-user and provisioned copies when verifying patch status [0b7161df55d908be-vuln]
- When advisory and CVE record list conflicting fixed version numbers, always use the higher version number as the safe threshold to avoid false negatives in scanning [0b7161df55d908be-vuln]
- Store app update timing is unpredictable and bypasses Windows Update telemetry; when doing variant analysis on Store-distributed components, don't rely on patch deployment timing assumptions [0b7161df55d908be-vuln]
- Advisory revision histories that show no changes despite version number updates in the content suggest the change tracking itself may be incomplete; archive multiple snapshots when tracking patch rollout [0b7161df55d908be-vuln]

## Open questions from CVE-2026-83844 (Paint RCE)
- What specific code path contains the out-of-bounds read? Is it in image parsing (PNG, JPEG, BMP, etc.) or another input handler? [0b7161df55d908be-vuln]
- What is the 'affected service over the network' that receives the specially crafted packet? Paint is not typically a network service. [0b7161df55d908be-vuln]
- How was this vulnerability discovered? Fuzzing, code audit, or variant analysis from another vulnerability? [0b7161df55d908be-vuln]
- What accounts for the version number discrepancy between advisory (11.2609.401.0) and CVE record (11.2605.91.0)? [0b7161df55d908be-vuln]

## Sources
- 0b7161df55d908be-vuln: https://thehackernews.com/2026/11/microsoft-paint-rce-fix-now-available.html (CVE-2026-83844: Paint out-of-bounds read RCE, Store distribution, version conflicts, per-user installation)