---
agent: cloud
version: 1
updated: '2026-12-15'
last_confirmed: '2026-12-15'
sources: 2
claims: 29
single_source_claims: 22
uncited_claims: 2
confidence: medium
from_proposal: 20261129-132113.json
---

# Managed cloud web IDE takeover (Cloud Shell / Theia / VS Code webviews)

## When it applies
- Assessing or investigating browser-based cloud IDEs (Google Cloud Shell Editor on Eclipse Theia, and by analogy VS Code Server or Cloud9) where the IDE frame can run terminal commands, read workspace files, or ask the parent console for cloud API credentials. [7098dc3dbb02f957-cloud, 64b7c980a9621272-cloud]
- A user opened an "Open in Cloud Shell" or "Deploy to X" link from a third-party repo or page, or a Cloud Shell session started from an external referrer with unusual URL parameters. [64b7c980a9621272-cloud, 7098dc3dbb02f957-cloud]
- This is the browser-to-cloud bridge: XSS in the IDE becomes a stolen SSH key (VM root) or a GCP API token for the victim identity. Hand off to the browser specialist for the client-side part. [64b7c980a9621272-cloud, 7098dc3dbb02f957-cloud]

## Core pattern
The IDE runs on its own origin (a cloudshell.dev subdomain) inside the console. It is trusted to (a) run terminal commands, (b) read files through HTTP file APIs, and (c) ask the parent window for GCP API login over postMessage. Any script execution inside the IDE origin inherits all three. [7098dc3dbb02f957-cloud, 64b7c980a9621272-cloud]

## Assessment path (how the bugs were found; replicate for a new IDE service)
1. Map the frame architecture in DevTools: which origin hosts the IDE, and which postMessage channels exist between the IDE and the console (e.g. one requesting GCP API access). [7098dc3dbb02f957-cloud]
2. Check the upstream OSS project's issues tagged "security". A known XSS in Theia's markdown preview (with a PoC) still worked in production Cloud Shell. [64b7c980a9621272-cloud]
3. Read the webview message handler source. Theia's VS Code webview accepted postMessage from any origin and used the `allow-same-origin` sandbox flag, which breaks unique-origin isolation. [7098dc3dbb02f957-cloud]
4. Enumerate the message types the webview honours: `RUN_IN_TERMINAL` (command execution) and `LOG_IN` (asks the parent for GCP API login). A crafted message with `allowScripts:true` and HTML content gave XSS from any opener window. [7098dc3dbb02f957-cloud]
5. Reverse the console JS bundles for URL parameters that auto-open IDE features. `opencloudcodewelcome` embedded Theia and opened a webview automatically, giving an attacker a link-driven entry point. [7098dc3dbb02f957-cloud]
6. Capture the IDE's file-operation traffic. Theia used `/files/?uri=` (returns an id) and then `/files/download/?id=` (returns content). Both can be called from injected JS, and path traversal reached files outside the workspace. [64b7c980a9621272-cloud]
7. Look for high-value files: `id_cloudshell` (SSH private key) at the root, and `/etc/hostname` (VM identifier). [64b7c980a9621272-cloud]
8. Turn the internal hostname into its public name. Strip the `cs-6000-` prefix from `cs-6000-devshell-vm-…` and append `.cloudshell.dev`. SSH listened on port 6000, and root login with the stolen key worked. [64b7c980a9621272-cloud]
9. Test framing: `/_cloudshell/` paths had no frame-ancestors protection, and the session cookie was SameSite=None. That allowed cross-site iframes for side-channel leaks. [7098dc3dbb02f957-cloud]

## Investigation path (suspected victim)
1. Delivery: find how the session started. Check for repo import via an "Open in Cloud Shell" button, an external referrer, and auto-open parameters (`opencloudcodewelcome`). An opener reference from an attacker page is the postMessage injection path. [64b7c980a9621272-cloud, 7098dc3dbb02f957-cloud]
2. Imported content: grep the imported repo's markdown for `<style onload=`, other event handlers in style or link tags, and `fetch()`/XHR calls to `/files/` endpoints. [64b7c980a9621272-cloud]
3. File API access: quick sequences of `/files/?uri=` then `/files/download/?id=` against `id_cloudshell`, `.ssh/*`, `/etc/hostname` or traversal paths, then an outbound POST to an external host (the PoC used a tunnelling service). [64b7c980a9621272-cloud]
4. Host access: SSH to `*.cloudshell.dev:6000` from IPs that don't match the user's recent console sign-in IPs. [64b7c980a9621272-cloud]
5. Cloud API: if the postMessage path is suspected, look in GCP audit logs for API calls by the victim's identity right after the session (gcloud/API use that doesn't fit the user). The `LOG_IN` path yields the user's GCP API access (T1650). Which events it produces is not documented (open question). [7098dc3dbb02f957-cloud]
6. Scope: rotate the Cloud Shell SSH key and reset the instance, then review IAM changes and key creation by the victim identity.

## Detection ideas
- Markdown or README content with `<style onload=` plus fetch to `/files/` followed by an external POST. [64b7c980a9621272-cloud]
- `/files/download` access to `id_cloudshell`, `.ssh/` or `/etc/hostname` from a browser context. [64b7c980a9621272-cloud]
- Cloud Shell sessions opened from external links with auto-open parameters, followed by `RUN_IN_TERMINAL`/`LOG_IN` messages. This needs frontend telemetry. [7098dc3dbb02f957-cloud]
- Cross-origin iframe loads of cloudshell.dev `/_cloudshell/` paths from non-Google sites. [7098dc3dbb02f957-cloud]
- SSH source IP compared with console sign-in IP for the same user. [64b7c980a9621272-cloud]

## Pitfalls
- Most of this evidence is client-side (DevTools, browser network logs). Provider audit logs may not record file-API reads or postMessage commands at all. Don't treat a clean GCP audit log as clearance. [64b7c980a9621272-cloud, 7098dc3dbb02f957-cloud]
- These specific bugs (2020–2021) are fixed. The fixes included origin checks on messages from window.parent and children, COOP, and frame-ancestors CSP. The pattern (IDE origin trusted for terminal, file and token access) carries over to other IDEs. When you see COOP plus frame-ancestors added as a fix, the attack was probably opener-based, and frame-ancestors alone does not stop opener attacks. [7098dc3dbb02f957-cloud]
- Hosting on Google-owned domains (cloudshell.dev, gstatic) says nothing about benignness.

## Open questions
- Which GCP audit events, if any, show a token obtained through the IDE `LOG_IN` flow? [7098dc3dbb02f957-cloud]
- Are SSH logins to Cloud Shell VMs logged with source IP anywhere the customer can see? [64b7c980a9621272-cloud]
- Do AWS CloudShell, Cloud9 and Azure Cloud Shell share the webview postMessage weakness? [7098dc3dbb02f957-cloud]

## Sources
- 64b7c980a9621272-cloud: https://omespino.com/write-up-google-bug-bounty-xss-to-cloud-shell-instance-takeover-rce-as-root-5000-usd/
- 7098dc3dbb02f957-cloud: https://ndevtk.github.io/writeups/2021/12/30/cloud-shell-xss/
