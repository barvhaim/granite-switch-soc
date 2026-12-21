---
agent: cloud
version: 1
updated: '2026-12-15'
last_confirmed: '2026-12-15'
sources: 3
claims: 30
single_source_claims: 23
uncited_claims: 7
confidence: medium
from_proposal: 20261205-170757.json
---

# Google / GCP OAuth: hidden grants, leaked access tokens, project enumeration

## When it applies
- Data access through a Google OAuth app that the user can't see or revoke (GhostToken). [816bda0329a57cf1]
- A user's generic `ya29.*` access token turns up where it shouldn't: database auth, TLS client certs, or traffic seen by a compromised server. [35474e2d04a508f9]
- Mass enumeration of service accounts or project numbers, or an API returning another project's data through manipulated request state. [0742acf55df5de0e]

## Hidden OAuth grant persistence (GhostToken)
- **Mechanism:** an attacker gets consent for an OAuth app, then deletes the app's *GCP project*. The project goes into a 30-day pending-deletion state. The app disappears from "Apps with access to your account", but its refresh tokens stay valid. When the attacker restores the project, the tokens work again; re-deleting hides it again. Deleting only the OAuth client, by contrast, invalidates the tokens. Google patched this in April 2023. [816bda0329a57cf1]
- **Investigation path:**
  1. Pull tokens per user with the Directory API `tokens.list`. Flag entries where `displayText` equals `clientId`: the client or its project was deleted. [816bda0329a57cf1]
  2. For each such client, find the owning project and its state. Look in Cloud Audit Logs (activity) for repeated `DeleteProject` / `UndeleteProject` on the same project within 30 days. Useful fields: `protoPayload.methodName`, `resource.labels.project_id`, `authenticationInfo.principalEmail`. [816bda0329a57cf1]
  3. Compare token use against project state. Token exchanges while the project is pending deletion, or right after it is restored, are the attack window. [816bda0329a57cf1]
  4. Check whether what users see in the UI matches what the tokens show; a mismatch means hidden access. Revoke through the API. [816bda0329a57cf1]
- **Pitfalls:**
  - A password change revokes only tokens with Gmail scopes. Drive, Calendar and GCP-scoped grants survive it. [816bda0329a57cf1]
  - Verified apps get longer-lived tokens (the source says up to 6 months), so verification is not a safety signal. [816bda0329a57cf1]
  - Dev projects cycle legitimately. Baseline before alerting. [816bda0329a57cf1]

## Generic access tokens leaked through service auth (Cloud SQL)
- **Postgres IAM database auth:** the password is the user's *unscoped* OAuth access token. A compromised or rogue DB server receives a token good for compute, storage and BigQuery (about 3,500 s lifetime). [35474e2d04a508f9]
- **Cloud SQL Auth Proxy `-enable_iam_login`:** the token sat in the client certificate SAN. Under TLS 1.2 the client cert travels in cleartext, so an active MitM could take it without the server key. Fixed by forcing TLS 1.3. [35474e2d04a508f9]
- **Other server-to-client attacks from a compromised DB:**
  - MySQL `LOAD DATA LOCAL` lets a rogue server read client files (SSH keys from Cloud Shell).
  - Terminal escape sequences in database names returned by the control plane were rendered by `gcloud`, giving command execution under screen/tmux. [35474e2d04a508f9]
- **Recon leaks:**
  - Port 3307 discloses project and instance names in the TLS `certificate_authorities` field without authentication.
  - The Cloud SQL VM service account could read GCR images of other database products, which is over-scoped. [35474e2d04a508f9]
- **Investigation path:**
  1. When a user's token is suspected stolen, find its first use outside its normal service: `cloudsql.instances.connect`, then calls to other APIs from new IPs within the hour. [35474e2d04a508f9]
  2. Look for `LOAD DATA LOCAL` in query logs near Cloud Shell sessions. [35474e2d04a508f9]
  3. Look for many port-3307 handshakes from one source to many instances (enumeration). [35474e2d04a508f9]
  4. Compare registry or artifact access by each service account with its product scope. [35474e2d04a508f9]

## Project and service-account enumeration via forged state tokens
- **Mechanism:** in 2020, IAM `projects.serviceAccounts.list` page tokens were unsigned protobuf. Force pagination (`pageSize=3`), base64-decode the token after the `cg:` prefix, read it with `protoc --decode_raw`, and field 1 is the project number. Re-encode it with a victim's number and the call lists that project's service accounts with no permission check. [0742acf55df5de0e]
- **Use for recon:** P4SA addresses (`service-<PROJECT_NUMBER>@<google-project>.iam.gserviceaccount.com`) reveal which projects turned on a given service. An OAuth authorize URL with a service account as `client_id` returns an error page that leaks the project number. [0742acf55df5de0e]
- **Generalise:** any deterministic, non-random API token is probably encoded state and worth tampering tests. The logs land in the *attacker's* project, not the victim's, so victims see nothing. [0742acf55df5de0e]
- **Detection:** one caller making many `ListServiceAccounts` calls with page tokens across many project resources in a short window. [0742acf55df5de0e]

## Sources
- 816bda0329a57cf1-cloud: https://astrix.security/ghosttoken-exploiting-gcp-application-infrastructure-to-create-invisible-unremovable-trojan-app-on-google-accounts/
- 35474e2d04a508f9-cloud: https://irsl.medium.com/the-speckle-umbrella-story-part-2-fcc0193614ea
- 0742acf55df5de0e-cloud: https://www.ezequiel.tech/2020/08/leaking-google-cloud-projects.html
