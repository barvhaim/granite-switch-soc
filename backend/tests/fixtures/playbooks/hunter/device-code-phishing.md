---
agent: hunter
version: 3
updated: '2026-12-15'
sources: 2
claims: 6
single_source_claims: 4
confidence: medium
from_proposal: 20261206-032159.json
---

# Device-code OAuth phishing

## When it applies
- A user enters a device code on the Microsoft login page after a lure email asks them to [aaaaaaaaaaaaaaaa]. Attackers then hold a refresh token for the user's account without ever seeing the password [aaaaaaaaaaaaaaaa, bbbbbbbbbbbbbbbb-hunter].

## Triage signals
- Sign-in logs show authentication protocol deviceCode for a user who never uses a TV or CLI device [aaaaaaaaaaaaaaaa].
- The device-code sign-in comes from an IP address different from the user's usual one within minutes [bbbbbbbbbbbbbbbb-hunter].

## Detection ideas
- **Entra KQL:** device code sign-ins for users outside the allowlist [aaaaaaaaaaaaaaaa].
```kql
SigninLogs
| where AuthenticationProtocol == "deviceCode"
```

## Sources
- aaaaaaaaaaaaaaaa-hunter: https://example.com/device-code-report
- [bbbbbbbbbbbbbbbb-hunter](https://example.org/blog/token-theft)
- cccccccccccccccc: case:Private/Thing
