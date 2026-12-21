---
agent: webapp
version: 1
updated: '2026-12-15'
last_confirmed: '2026-12-15'
sources: 2
claims: 14
single_source_claims: 14
uncited_claims: 0
confidence: medium
from_proposal: 20261129-130940.json
---

# Third-Party Embeds and Framing Weaknesses

Two sides of the same surface: (a) the target embeds allowlisted third-party content that can be made to load attacker script, and (b) the target is itself embeddable, and privileged child dialogs inherit weak frame protection.

## When this applies

- Link-unfurl / embed features with a provider allowlist [e6482c4ded6f5de9]
- Products designed to be embeddable (Docs/Sheets/Slides) that open pickers, consent or payment dialogs [555e530fa76254e2]

## Investigation path

1. List allowlisted embed providers and read each one's embed URL parameters. Look for ones that load external URLs or scripts (Wistia's `plugin` parameter loaded arbitrary HTTPS JS in Asana) [e6482c4ded6f5de9]
2. Check what the embedded script can reach: clicks inside the embed that open app windows, and window-creation paths that can be redirected. In Asana's desktop app this was the entry point of a critical chain (one source) [e6482c4ded6f5de9]
3. On embeddable products, frame the main page, then trigger every child flow (import document, insert image/video). Inspect each child response for `X-Frame-Options` and `CSP frame-ancestors` [555e530fa76254e2]
4. `X-Frame-Options: ALLOW-FROM` is ignored by modern Chrome, Firefox and Edge, so a dialog relying on it can be framed [555e530fa76254e2]
5. Prove impact by showing that the user's selection in the framed picker (e.g., a Drive file) reaches the attacker page. Check postMessage and URL parameters as the leak channel (suggested by the browser specialist) [555e530fa76254e2]

## Detection ideas

- Audit sensitive dialogs for missing frame-ancestors or ALLOW-FROM-only protection [555e530fa76254e2]
- Validate embed URLs against an allowlist of parameters as well as hosts [e6482c4ded6f5de9]

## Pitfalls

- Clickjacking without a sensitive action is usually informational. Tie it to file or data access [555e530fa76254e2]
- The Docs picker report was first marked duplicate, then fixed [555e530fa76254e2]
- Test only the target's own embed handling, never the third-party provider itself [e6482c4ded6f5de9]

## Real-world cases

- Asana: Wistia embed plugin parameter loaded attacker JS. It was the first step of a critical desktop RCE chain disclosed on Bugcrowd [e6482c4ded6f5de9]
- Google Docs: embeddable editors opened a Google Picker protected only by ALLOW-FROM, allowing Drive file hijacking [555e530fa76254e2]

## Sources

- [e6482c4ded6f5de9](https://bugcrowd.com/crowdstream#disclosures-2026-11-07-f870f9f3)
- [555e530fa76254e2](https://santuysec.id/2021/01/27/hijacking-google-drive-files-documents-photo-video-through-google-docs-sharing/)
