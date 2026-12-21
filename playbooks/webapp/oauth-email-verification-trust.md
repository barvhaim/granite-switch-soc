---
agent: webapp
version: 1
updated: '2026-11-04'
last_confirmed: '2026-11-04'
sources: 1
claims: 55
single_source_claims: 9
uncited_claims: 46
confidence: low
from_proposal: 20261104-140138.json
---

# OAuth Email Verification Trust Mismatches

Applications integrating OAuth authentication often fail to verify that the OAuth provider has actually verified the user's email address, creating a trust mismatch. When providers allow OAuth usage with unverified emails (e.g., Discord with phone-only verification), and client applications blindly trust the email claim, attackers can achieve account takeover through multiple vectors.

## When this applies

- Applications offering OAuth login alongside traditional email/password authentication
- Platforms using Discord, Spotify, or other OAuth providers that don't require email verification
- Applications with automatic account linking based on email matching
- Systems granting privileges based on email domain without verification
- Multi-layer OAuth (application trusts intermediate provider that trusts vulnerable provider)

## Triage signals

- Registration flow has different verification requirements for email/password vs OAuth signup
- OAuth callback responses contain `verified`, `email_verified`, or `confirmed` fields in JSON
- Application links OAuth accounts to existing accounts automatically when emails match
- Login flow skips 2FA when authenticating via OAuth
- Privilege escalation based on email domain (admin@company.com, support@company.com)

## Investigation path

### Compare authentication paths

1. Register account via email/password and note verification steps required [d0569fec9200cc3e]
2. Register separate account via OAuth (Google, Discord, GitHub) and check if verification is bypassed
3. If email/password requires verification email but OAuth does not, this is a verification bypass

### Create OAuth account with minimal verification

1. On Discord: create account with phone verification only, do not verify email [d0569fec9200cc3e]
2. On Spotify: similar approach for providers with optional email verification
3. Attempt OAuth signup on target application with this unverified provider account
4. Check if application creates account and marks email as verified

### Test OAuth response handling

1. Intercept OAuth callback in Burp/proxy
2. Look for fields in provider response: `verified`, `email_verified`, `confirmed` [d0569fec9200cc3e]
3. Check if application's subsequent requests reflect this status or ignore it
4. Test if you can create fully-verified account despite provider returning `verified: false`

### Test blind account linking

1. Register account with victim's email via password (leave unverified) [d0569fec9200cc3e]
2. Authenticate with OAuth using same email from provider returning `verified: true`
3. If OAuth login auto-links to the password account and verifies it, that's pre-account takeover
4. Attacker now controls account via password; victim's OAuth login confirms the takeover

### Test reverse linking scenario (CVE-2026-53516 pattern)

1. Register with victim's email via password (attacker-controlled)
2. Victim later signs up via OAuth with same email
3. If application auto-links victim's OAuth to existing unverified account without checking local verification status, attacker gains access via their password [d0569fec9200cc3e]

### Test domain-based privilege escalation

1. Use OAuth with unverified email matching privileged domain (admin@target.com, support@company.com) [d0569fec9200cc3e]
2. Check if application grants elevated privileges without verifying domain ownership
3. Common in B2B SaaS with automatic team assignment based on email domain

### Test multi-layer OAuth trust chains

1. If target uses another service as OAuth provider (REDACTED_2.com in the research), check if that intermediate provider has Discord/Spotify integration [d0569fec9200cc3e]
2. Authenticate: Attacker → Discord (unverified) → Intermediate Provider → Target Application
3. Transitive trust means target inherits verification weaknesses of entire chain

## Vulnerable implementations documented

- **CVE-2026-41574 (Nhost)**: Used `EmailVerified: userProfile.Email != ""` instead of checking `verified` field [d0569fec9200cc3e]
- **CVE-2026-53516 (Better Auth)**: Checked provider's `email_verified` but failed to verify local account's `emailVerified` during auto-linking [d0569fec9200cc3e]

## Proof of impact

- **Verification bypass**: Show you can create verified account without receiving verification email
- **Account takeover**: Pre-register with victim email, demonstrate access after victim's OAuth signup
- **Privilege escalation**: Show unverified corporate domain email grants admin/team access
- **MFA bypass**: If OAuth login skips 2FA, demonstrate attacker access via linked OAuth account
- **Private data access**: After gaining access, show you can read victim's existing data, messages, documents

## Detection ideas

- Alert when OAuth authentication with `email_verified: false` creates or links to verified account
- Monitor for account linking without email verification confirmation (no magic link click, no code submission)
- Flag OAuth linking to accounts created within 7 days with no prior user activity
- Detect email verification status changes from unverified to verified solely due to OAuth linking event
- Log all OAuth responses including verification status fields for audit

## Pitfalls

- Some programs may consider this "intended behavior" if OAuth provider is trusted; emphasize the trust mismatch
- Testing with real victim emails is out of scope; use your own controlled test accounts
- Pre-account takeover requires you register before victim; timing windows may be narrow in production
- Multi-layer OAuth chains can be complex; document each step clearly with screenshots
- Applications may only link accounts with explicit user consent; test both auto-linking and prompted flows

## Related techniques

- OAuth token theft and replay
- CSRF on OAuth callback endpoints
- OAuth redirect_uri manipulation
- Account enumeration via OAuth error messages

## Sources

- d0569fec9200cc3e: https://hackernoon.com/stop-trusting-the-oauth-email-how-one-missing-check-enables-account-takeover-in-2026