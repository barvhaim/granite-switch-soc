---
agent: cloud
version: 1
updated: '2026-12-15'
last_confirmed: '2026-12-15'
sources: 2
claims: 27
single_source_claims: 23
uncited_claims: 0
confidence: medium
from_proposal: 20261205-222058.json
---

# Cloud OAuth tokens exposed by web tools and console integrations (XSS, SSRF, storage misconfiguration)

## When it applies
- A web app or console feature holds a Google OAuth token for the user (cloud-platform scope) or a stored third-party token (GitHub, GitLab, Bitbucket) and uses it for the user. [b358cc54fe059f74, 9e23c4dd7daaff5e]
- A browser-side bug (XSS, CSRF) or a server-side bug (SSRF, path traversal) could put that token, or the backend's storage access, in an attacker's hands. This is how a browser compromise becomes cloud access. [b358cc54fe059f74, 9e23c4dd7daaff5e]
- Both sources are researcher write-ups on Google products. No in-the-wild abuse was reported. [b358cc54fe059f74, 9e23c4dd7daaff5e]

## Triage signals
- The consent screen showed only openid, profile and email, yet the app lists your project IDs. In one case it listed about 300 employer projects. That means a broad scope (`cloud-platform.read-only`, later full `cloud-platform`) was granted without incremental authorization. [b358cc54fe059f74]
- An access token stored in a cookie (`accessToken`) without HttpOnly, or in localStorage. Any XSS then becomes cloud API access. [b358cc54fe059f74]
- Firebase `firebaseConfig` in client JS, and storage paths like `sharedLinks/` and `deployableArchs/` fetched from `firebasestorage.googleapis.com`. [b358cc54fe059f74]
- A backend endpoint that takes a URL parameter for third-party API calls (Stackdriver Debug `/m/clouddiag/debug/v2/gitlab/resourcelist?url=`). [9e23c4dd7daaff5e]

## Investigation path
1. **Scope the token.** Send it to `https://www.googleapis.com/oauth2/v1/tokeninfo` to get the real scopes and compare them with what the consent screen showed. One cloud-platform read-only token reached 15 APIs, including Resource Manager, IAM, Compute and Storage. [b358cc54fe059f74]
2. **Check where the token is stored** in the DevTools Application tab: cookie flags, localStorage, sessionStorage. If JS can read it, check CSP and the available exfil paths. In the PoC, `fetch` POSTed `document.cookie` to an external collector. [b358cc54fe059f74]
3. **Check open-source dependencies for known XSS.** The diagram tool embedded Excalidraw, which had a stored XSS in links (CVE-2023-26140, fixed in 0.15.3). A `javascript://%0a...` payload in an element link, delivered through a read-only share link, ran in the victim's session. [b358cc54fe059f74]
4. **Test whether sanitization is client-side only.** After the first fix (`link.startsWith('https')` in the client), a direct POST to the Cloud Function `add_architecture` still accepted the payload. [b358cc54fe059f74]
5. **Test Firebase Storage rules as an anonymous user.** Use the extracted firebaseConfig in a stock Firebase SDK demo app, or call `.../v0/b/{bucket}/o?prefix=...`. Anonymous list exposed about 30k share objects containing PII and IP. Anonymous write let anyone overwrite trusted architecture templates, including Managed Instance Group startup-script parameters, which means RCE in the victim's GCP project when the template is deployed. [b358cc54fe059f74]
6. **Look for traversal where user input reaches GCS paths.** A `file_name` of `../adt-tf-artifacts/` in a Cloud Function crossed into another bucket, listed customer Terraform ZIPs, and bypassed the Signed URL boundary. Go `cloud.google.com/go/storage` before 1.31.0 didn't stop `Bucket(x).Object("../y/...")` from reaching another bucket, so check `go.mod`. [b358cc54fe059f74]
7. **Check source exposure.** An employee email found in the app led, through search engine results, to an internal Gerrit host that anonymous users could clone. That turned the rest of the work into white-box review. [b358cc54fe059f74]
8. **SSRF in an integration flow.** Swap the URL parameter for a collaborator URL. If the backend forwards `Authorization: Bearer <third-party token>`, the token leaks. A GET endpoint with no CSRF validation (custom headers and Referer weren't checked) means one victim click is enough. [9e23c4dd7daaff5e]
9. **Defender pivot after a suspected theft.** Look for GCP audit activity by the user principal from new IPs shortly after the token was issued: bursts of list/get calls across Resource Manager, IAM, Compute and Storage. Look for use of the third-party token in GitHub, GitLab or Bitbucket audit logs from non-provider IPs. [b358cc54fe059f74, 9e23c4dd7daaff5e]

## Detection ideas (reconstructed)
- Fire on a burst of more than 50 GCP list/get calls across more than 5 methods within 5 minutes by a user principal, shortly after a consent or token grant to a third-party app. Tune the thresholds to your baseline. [b358cc54fe059f74]
- Firebase Storage list from an unauthenticated principal returning more than 100 objects, and any anonymous write to template paths. This needs Firebase or GCS data-access logging turned on. [b358cc54fe059f74]
- Cloud Function requests whose path parameters contain `../` or name another bucket. [b358cc54fe059f74]
- One Signed URL fetched from more than 2 IPs, or used after it expired. This needs GCS access logs. [b358cc54fe059f74]
- Integration endpoint requests whose `url=` points anywhere other than the expected provider API hosts. Outbound Authorization headers to destinations not on an allowlist. Build the allowlist before alerting. [9e23c4dd7daaff5e]

## Pitfalls
- A correct OAuth redirect_uri and state check doesn't make the flow safe. The leak happened in later requests that used the stored token. [9e23c4dd7daaff5e]
- The diagram card's sample KQL joins Entra sign-in logs to GCP audit logs for a Google OAuth app. That join is not meaningful for Google identities, so rebuild it on Google Workspace token or OAuth audit logs instead. [b358cc54fe059f74]
- A Google-hosted domain (`withgoogle.com`, `cloudfunctions.net`, `appspot.com`) is not evidence that something is safe. In this case it was the attack surface. [b358cc54fe059f74]
- Data Access logging for GCS and Firebase is often off by default, so anonymous enumeration may be invisible after the fact. [b358cc54fe059f74]

## Open questions
- How many real tokens were taken during the 9+ months between the report and decommissioning? [b358cc54fe059f74]
- Do other GCP third-party integrations (Cloud Build, Source Repos) forward stored tokens in the same way? [9e23c4dd7daaff5e]

## Sources
- b358cc54fe059f74-cloud: https://jdomeracki.github.io/2024/11/09/sketchy_cheat_sheet/
- 9e23c4dd7daaff5e-cloud: https://ngailong.wordpress.com/2019/12/19/google-vrp-ssrf-in-google-cloud-platform-stackdriver/
