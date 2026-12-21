---
agent: vuln
version: 1
updated: '2026-12-15'
last_confirmed: '2026-12-15'
sources: 1
claims: 42
single_source_claims: 15
uncited_claims: 27
confidence: low
from_proposal: 20261121-080806.json
---

# iOS/macOS Sandbox Escape via App Group Container Privilege Escalation

## When it applies
- Auditing iOS or macOS sandbox enforcement mechanisms, especially App Group container permission models
- Investigating reports of cross-app data access on iOS without jailbreak or kernel exploit
- Hunting for sandbox escape vulnerabilities after disclosure of App Group-based attacks
- Analyzing sideloading tools and their entitlement provisioning behavior

## Root cause pattern
The iOS sandbox is designed to isolate each app's data within its own container. App Groups (com.apple.security.application-groups entitlement) are intended to allow controlled sharing between apps from the same developer. The vulnerability occurs when creating an App Group container grants broader file system access than intended—specifically, access to data folders of **all** installed apps and some system folders, not just apps within the declared group. [6af97e0a5efaa463-vuln]

This bypasses the fundamental iOS sandbox isolation model without requiring jailbreak or kernel exploit. The attacker needs only:
1. An app with App Group entitlement (can be obtained via sideloading with tools like AltStore/SideStore)
2. Creation of the App Group container (happens automatically when user signs into sideloading tool with Apple ID)

The trust boundary violation: App Group containers should only grant access to explicitly shared data between cooperating apps, not to arbitrary app containers system-wide. [6af97e0a5efaa463-vuln]

## Investigation path
1. **Understand the App Group mechanism**: Review iOS sandbox architecture and App Group APIs. Identify how the com.apple.security.application-groups entitlement is granted, how containers are created, and what file system paths each app can access. [6af97e0a5efaa463-vuln]
2. **Map file system access granted by App Group creation**: On a test iOS device with an app that has App Group entitlement, enumerate accessible paths. Check whether the app can read:
   - `/private/var/mobile/Containers/Data/Application/` (other apps' data containers)
   - System folders beyond the app's own sandbox
   - Specific sensitive files: seed phrases, private keys, authentication tokens in other apps' containers [6af97e0a5efaa463-vuln]
3. **Test with proof-of-concept code**: Obtain or develop PoC code that creates an App Group container and attempts to enumerate and read files from other apps' containers. The worse_query PoC demonstrates this. [6af97e0a5efaa463-vuln]
4. **Examine sideloading tool behavior**: Test how AltStore, SideStore, or similar tools provision App Group entitlements. Check if they automatically create App Groups when users sign in with Apple ID, lowering the exploitation barrier. [6af97e0a5efaa463-vuln]
5. **Build functional exploit**: Integrate the sandbox escape into a file manager or similar app that can be installed via sideloading. Test read, write, edit, and delete operations on other apps' data. The WQ Files app demonstrates full exploitability. [6af97e0a5efaa463-vuln]
6. **Verify patch status**: After vendor updates, test whether the sandbox escape still works on patched versions. Check release notes for explicit mention of the vulnerability. If not mentioned, verify independently whether file system access restrictions have been restored. [6af97e0a5efaa463-vuln]

## Variant hypotheses
- **bad_query predecessor**: The researcher mentions worse_query is the "successor" to bad_query. Obtain details on bad_query to understand what changed between versions—the delta often reveals the core weakness more clearly. [6af97e0a5efaa463-vuln]
- **Other entitlements with similar privilege escalation**: Audit other iOS entitlements that grant broader file system or IPC access. Check if any have similar unintended privilege escalation when combined with specific API calls or container types.
- **macOS App Sandbox**: Test whether macOS App Sandbox has similar issues with App Group containers or other entitlements granting cross-app data access.
- **Related container types**: Check if Shared Containers, iCloud containers, or other iOS container types have similar permission issues.
- **App Extensions**: Verify whether iOS App Extensions (Today widgets, Share extensions, Keyboard extensions) with App Group entitlements can similarly escape their sandboxes.

## Exploitability
Public PoC code exists (forcequitOS GitHub repository). Third-party developers have built installable apps (WQ Files) that weaponize the vulnerability within days of disclosure. Exploitation requires:
- Sideloading tools (AltStore, SideStore) which are widely available
- User action to install the malicious app via sideloading
- Apple ID sign-in to the sideloading tool (which auto-provisions the App Group)

No jailbreak or kernel exploit required. Impact: read access to seed phrases, private keys, login credentials, and other sensitive data from all installed apps including cryptocurrency wallets and banking apps. [6af97e0a5efaa463-vuln]

## Detection ideas
- **File access monitoring**: Monitor for apps with App Group entitlements accessing file paths outside their designated sandbox container, particularly paths matching `/private/var/mobile/Containers/Data/Application/<UUID>` where UUID doesn't correspond to the accessing app. [6af97e0a5efaa463-vuln]
- **Sideloading detection**: Flag apps installed via sideloading (non-App Store distribution) that request App Group entitlements. While legitimate sideloaded apps exist, the combination increases risk.
- **Behavioral anomaly**: Alert on file enumeration patterns where an app rapidly accesses containers of multiple other apps in sequence.
- **Entitlement audit**: Inventory all installed apps with com.apple.security.application-groups entitlement and correlate with known-good app lists. Unknown or suspicious apps with this entitlement warrant investigation.

## Pitfalls
- **Silent patches**: Apple released same-day security updates after disclosure but did not explicitly mention worse_query in release notes. Don't assume a vulnerability is fixed just because an update was released—test independently. [6af97e0a5efaa463-vuln]
- **Public certificates are not secrets**: The App Group entitlement and container creation don't require secret keys—only a valid Apple ID. The vulnerability is in the permission model, not compromised credentials.
- **Scope of sideloading**: Sideloading via AltStore/SideStore is more widespread than typical enterprise or developer provisioning. Don't dismiss the attack surface as "only developers."
- **Overlap with legitimate use**: Some legitimate apps use App Groups for valid data sharing. Detection must distinguish between normal App Group use and cross-app container access.

## Code review checklist
When auditing iOS sandbox enforcement:
1. Review how App Group entitlements are validated and what file system permissions they grant
2. Check the sandbox profile for App Groups—what paths should be accessible vs. what paths are actually accessible
3. Trace how the kernel and sandbox daemon (sandboxd) handle file access requests from apps with App Group entitlements
4. Verify whether creating an App Group container triggers any unintended permission grants
5. Test file enumeration and access from an app with App Group entitlement targeting other apps' containers

## Takeaways
- When investigating iOS sandbox escapes, examine App Group container mechanisms closely—the entitlement and container creation process may grant broader file system access than intended by design. [6af97e0a5efaa463-vuln]
- For mobile platform vulnerabilities, look for trust boundary violations where app-level isolation is supposed to prevent cross-app data access; the sandbox enforcement logic is a high-value target. [6af97e0a5efaa463-vuln]
- To find variants of App Group-based sandbox escapes, audit the iOS sandbox profile for App Groups and trace how the kernel and sandbox daemon handle file access requests from apps with com.apple.security.application-groups entitlements. [6af97e0a5efaa463-vuln]
- When a researcher mentions a 'successor' vulnerability (e.g., worse_query following bad_query), prioritize understanding what changed between versions—the delta often reveals the core weakness more clearly than either bug alone. [6af97e0a5efaa463-vuln]
- Sideloading mechanisms that automatically provision entitlements (like AltStore creating App Groups on Apple ID sign-in) can lower the exploit barrier significantly—consider them when assessing real-world impact. [6af97e0a5efaa463-vuln]
- In iOS security research, check whether security updates explicitly address reported vulnerabilities in release notes; silent patches may indicate incomplete fixes or vendor uncertainty about root cause. [6af97e0a5efaa463-vuln]

## Sources
- 6af97e0a5efaa463-vuln: https://securityaffairs.com/202788/hacking/ios-sandbox-escape-is-public-and-apple-hasnt-confirmed-a-fix.html (iOS worse_query sandbox escape: App Group container grants access to all apps' data folders on iOS 26.7.1, 27.0.1, 27.2)