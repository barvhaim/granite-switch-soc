---
agent: cloud
version: 1
updated: '2026-12-15'
last_confirmed: '2026-12-15'
sources: 2
claims: 27
single_source_claims: 9
uncited_claims: 0
confidence: medium
from_proposal: 20261205-170757.json
---

# Vendor / third-party cross-account IAM role abuse (AWS AssumeRole supply chain)

## When it applies
- Customer AWS accounts contain IAM roles whose trust policy lets a SaaS vendor's AWS account assume them (data-lake, backup or analytics integrations). The vendor account, or an IAM user inside it, gets compromised, and the attacker calls `sts:AssumeRole` into every customer that still trusts it. [ee5e2ceda03abe1e, ee49f6e1570520e7]
- Example: in October 2026, IAM users in Qubole's AWS account were used to assume customer integration roles, harvest secrets and exfiltrate S3 data. Most of the victim roles were dormant but still trusted the vendor. [ee5e2ceda03abe1e, ee49f6e1570520e7]
- First alert often comes from a multi-tenant monitoring platform that sees the same vendor account behaving oddly across many customers. In the Qubole case Sentra saw it first and then worked with Wiz. [ee5e2ceda03abe1e, ee49f6e1570520e7]

## Triage signals
- `AssumeRole` where `userIdentity.accountId` is the vendor account but `sourceIPAddress` is outside the vendor's normal network. Qubole's legitimate traffic came only from AWS IP ranges; the attacker used VPN exit nodes (Mullvad) and hosting (OVH). [ee5e2ceda03abe1e, ee49f6e1570520e7]
- First `AssumeRole` in 30+ days on a role that trusts an external account (a dormant role waking up). [ee49f6e1570520e7]
- Role session names that don't match the vendor's normal naming. The attacker used one consistent, intent-revealing prefix across victims ("enum", "scope-full" style). [ee49f6e1570520e7]
- `GetCallerIdentity` with a TruffleHog user agent: someone is checking whether harvested keys work. [ee5e2ceda03abe1e, ee49f6e1570520e7]

## Investigation path
1. **Scope across tenants first.** If you have multi-customer telemetry (Sentra, Wiz, CIEM), group `AssumeRole` by source account ID and time to find the shared vendor. This is faster than waiting for single-account alerts. Bring the vendor and security vendors in early. [ee49f6e1570520e7]
2. **Pull the `AssumeRole` events** for the vendor account. Record `userIdentity.principalId` (AIDA… for IAM users), `sourceIPAddress`, `userAgent`, `requestParameters.roleSessionName`, `requestParameters.externalId`, and the result. [ee5e2ceda03abe1e, ee49f6e1570520e7]
3. **Split principals by legitimacy.** Pivot on the principal ID, not the user name. In this case one vendor IAM user appeared *only* in attacker activity, so it made a clean hunt key. A second user also carried legitimate platform traffic from AWS, so its attacker activity could only be separated by source IP. Do this for every vendor principal you see. [ee5e2ceda03abe1e, ee49f6e1570520e7]
4. **Check the External ID.** Confirm whether the malicious calls carried the *correct* External ID and succeeded. In Qubole, every attacker call had a valid External ID and was accepted. An External ID is not a secret: it shows in plaintext in CloudTrail `requestParameters.externalId`, in IaC repos and in vendor docs. A correct one tells you nothing about legitimacy. [ee5e2ceda03abe1e, ee49f6e1570520e7]
5. **Follow the assumed-role sessions.** Look at enumeration (`ListBuckets`, `ListObjects`, `ListRoles`, `ListKeys`, `GetDatabases`, `ListTables`, `DescribeClusters`), then credential harvesting (`GetFunctionConfiguration` for Lambda environment variables, `GetSecretValue`, `GetParameter`). [ee49f6e1570520e7, ee5e2ceda03abe1e]
6. **Credential validation and cross-cloud spread.** Look for `GetCallerIdentity` with a TruffleHog user agent (it needs no permissions). Then search Entra ID sign-in logs and Okta logs for the same user agent: in this case the harvested Entra service-principal secrets and Okta client credentials were tested too. [ee49f6e1570520e7, ee5e2ceda03abe1e]
7. **S3 exfiltration.** Management events only show `ListBuckets` / `ListObjects` / `HeadObject`. The `GetObject` calls need S3 data events or server access logs. Several victims had neither, so their object-level scope couldn't be determined. The attacker sometimes downloaded whole buckets in one session. [ee5e2ceda03abe1e, ee49f6e1570520e7]
8. **Role permissions.** Compare what the role can reach with what the integration needs. Qubole's setup guide told customers to grant read access to *all* S3 buckets, so every dormant role exposed the whole account. Assume roles built from vendor guides are over-scoped until you've checked. [ee5e2ceda03abe1e]
9. **Hunt backwards 7–14 days.** In this case a separate wave (October 8–11) used customer-owned access keys made for the integration, and bulk-tested them within about an hour, before the AssumeRole wave began on October 14. Whether the two waves are linked is not established. [ee5e2ceda03abe1e, ee49f6e1570520e7]
10. **Recon the attacker infrastructure** for the attack window, for example through Validin. One attacker IP was hosting a bootable Linux image built for remote compromise and evidence erasure. That suggests intent beyond AWS. [ee49f6e1570520e7]
11. **Contain.** Delete or disable dormant vendor roles. Add `aws:SourceIp` / `aws:SourceVpce` conditions to the trust policy (no victim had them, and a source-IP condition alone would have blocked every observed event). Rotate everything harvested from Lambda, Secrets Manager, SSM, Entra and Okta. [ee5e2ceda03abe1e, ee49f6e1570520e7]

## Detection ideas
- `AssumeRole` from a known vendor account ID where the source IP is not in that vendor's 30-day baseline. Treat VPN, residential and hosting ASNs as high severity. [ee5e2ceda03abe1e, ee49f6e1570520e7]
- First `AssumeRole` in 30+ days on a role with an external trust. [ee49f6e1570520e7]
- Within an externally assumed session: `GetFunctionConfiguration` + `GetSecretValue` + `GetParameter` close together, then `GetCallerIdentity` from new keys. [ee5e2ceda03abe1e, ee49f6e1570520e7]
- `userAgent` containing TruffleHog / trufflesecurity in CloudTrail, Entra sign-in or Okta logs. [ee49f6e1570520e7]
- Posture check at scale: list every role whose trust includes an external account, then flag those with no conditions beyond `sts:ExternalId` and no use in 90 days. [ee5e2ceda03abe1e, ee49f6e1570520e7]

## Pitfalls
- Don't clear a principal because it also shows legitimate traffic. Shared principals need IP-based splitting. [ee49f6e1570520e7]
- Mullvad exit nodes are shared by many legitimate users, so an IP match alone is weak. Combine it with the vendor account and the API sequence. [ee5e2ceda03abe1e]
- Without S3 data events you can only report what was *listed*, not what was read. Say so. [ee5e2ceda03abe1e, ee49f6e1570520e7]
- How the vendor credentials were first compromised has not been disclosed. Don't assume the vector. [ee5e2ceda03abe1e, ee49f6e1570520e7]

## Sources
- ee5e2ceda03abe1e-cloud: https://thehackernews.com/2026/11/hackers-exploit-quboles-trusted-aws.html
- ee49f6e1570520e7-cloud: https://www.wiz.io/blog/qubole-cross-account-access-abused-in-the-wild (primary)
