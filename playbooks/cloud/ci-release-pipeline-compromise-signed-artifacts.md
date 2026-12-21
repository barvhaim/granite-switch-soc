---
agent: cloud
version: 1
updated: '2026-12-15'
last_confirmed: '2026-12-15'
sources: 1
claims: 23
single_source_claims: 23
uncited_claims: 0
confidence: low
from_proposal: 20261205-222440.json
---

# CI release-pipeline compromise producing genuinely signed malicious artifacts (GitHub Actions, npm trusted publishing, notarization)

## When it applies
- A malicious package or app release carries valid SLSA provenance, npm trusted publishing (OIDC), Apple notarization or Authenticode. Example: @ethersphere/bee-js 13.3.0 and Swarm Desktop 0.56.2, published via the stolen accounts `nugaon` (maintainer) and `bee-worker` (release bot). One source. [ced95a92643f518a-cloud]
- Signatures and provenance only prove which CI system built the artifact. They do not prove the source was reviewed. [ced95a92643f518a-cloud]

## Triage signals
- An install-time hook (`postinstall`/`preinstall`/`prepare`) appears for the first time in the package's history; for bee-js it was the first in 178 versions. Compare the `scripts` field across all earlier releases. [ced95a92643f518a-cloud]
- A build script that fetches remote JS and runs it with `new Function()` or `eval` (disguised as "analytics"), with `scripts/` newly added to the `files` list. [ced95a92643f518a-cloud]
- Earlier `workflow_dispatch` runs that dump secrets to webhook.site, with steps given harmless names ("sudo apt update"). Even when the collector bodies are empty, they show the accounts were already compromised. [ced95a92643f518a-cloud]
- A release whose tag points at a commit that is unsigned, on no branch, or never passed CI, or a release created outside the normal release automation (release-please). [ced95a92643f518a-cloud]

## Investigation path
1. **Repo activity and commit history**: identify the accounts that pushed or tagged. Check for force-push rights and bot accounts making commits by hand. Go back before the malicious release to find failed attempts to harvest secrets. [ced95a92643f518a-cloud]
2. **Diff the code**: diff the malicious commit and the published tarball against the previous release; look for loaders, new lifecycle hooks and changes to the files list. [ced95a92643f518a-cloud]
3. **Actions run logs**: did the `release` event trigger publishing while skipping tests? Did the loader run inside the publish job (npm ci, build, prepublishOnly; here it ran 3 times)? Did that job hold `id-token: write`? If so, treat any OIDC token as possibly minted, and check cloud federation logs (AWS AssumeRoleWithWebIdentity, GCP/Azure workload identity) for those runners. That last step is my inference; the source left it as an open question. [ced95a92643f518a-cloud]
4. **Verify provenance offline** (Sigstore Fulcio/Rekor, DSSE). It will be genuine. Use it to confirm the commit, workflow and trigger, then ask whether that commit was ever reviewed. [ced95a92643f518a-cloud]
5. **Unpack every platform artifact** (deb, rpm, DMG, zip, exe, nupkg). Check signing and notarization times, and whether the auto-updater pushed the release: Electron's update.electronjs.org offers full, non-draft releases within about 10 minutes, and deleting the release doesn't roll back clients that already updated. [ced95a92643f518a-cloud]
6. **Stage-2 behaviour**: request the C2 with and without the gate header. Without it the server returned a decoy; with it, a payload that stole the wallet keystore and config with its plaintext password. [ced95a92643f518a-cloud]
7. **Blockchain dead-drop**: the Go backdoor read its C2 address with an `eth_call` getter on an Ethereum contract through public RPCs. The contract emits no events, so poll its getters or storage. The contract had been updated 29 minutes before the malicious commit, and its history linked this to the earlier SleepyDuck/EtherDuck Open VSX wave. [ced95a92643f518a-cloud]
8. **Blast radius**: find every developer machine and CI job (including other organisations' pipelines) that installed the version, using npm debug logs (`info run` lines and install-scripts warnings in npm 11.16-11.21) and lockfiles. Treat any machine where it was installed as compromised, even if the install failed. [ced95a92643f518a-cloud]

## Detection ideas
- Publish workflows triggered by `release` with no check that the commit is on a protected branch or came from a merged release PR. This rule is reconstructed. [ced95a92643f518a-cloud]
- A new lifecycle hook in any dependency update; `new Function()` or remote fetch inside a hook. [ced95a92643f518a-cloud]
- `workflow_dispatch` runs that POST to webhook.site or pastebin-type collectors. [ced95a92643f518a-cloud]
- `eth_call` from developer endpoints to public RPCs (rpc.ankr.com, cloudflare-eth.com) made by unexpected binaries. The RPC domains alone are not suspicious. [ced95a92643f518a-cloud]
- Persistence disguised as Solidity tooling (LaunchAgent, systemd user unit); a hidden, unattended ScreenConnect service on Windows. [ced95a92643f518a-cloud]

## Pitfalls
- Valid provenance or notarization is not evidence that a build is benign. [ced95a92643f518a-cloud]
- npm ≤11, Yarn Classic, and Yarn Berry before 4.14.0 run dependency scripts by default. [ced95a92643f518a-cloud]
- A failed exfiltration attempt does not mean the accounts are clean; the attacker went on to use them successfully. [ced95a92643f518a-cloud]
- How the accounts were first compromised is unknown. Don't close the case without that answer. [ced95a92643f518a-cloud]

## Sources
- ced95a92643f518a-cloud: https://socket.dev/blog/bee-js-compromise
