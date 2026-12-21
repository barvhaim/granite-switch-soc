---
agent: webapp
version: 1
updated: '2026-12-15'
last_confirmed: '2026-12-15'
sources: 1
claims: 54
single_source_claims: 20
uncited_claims: 34
confidence: low
from_proposal: 20261128-083628.json
---

# Google Workspace Collaboration Privacy Leaks

Real-time collaboration features in Google Workspace (Docs, Sheets, Slides) expose persistent user identifiers through WebSocket or long-polling endpoints that handle connection events. When users join documents, all connected participants receive updates containing the new user's userId, which remains identical across authenticated and anonymous sessions, enabling targeted de-anonymization of "Anonymous Animals" and breaking privacy guarantees.

## When this applies

- Google Docs, Sheets, Slides, and other real-time collaboration products
- Features with anonymous viewing or "Anyone with the link" sharing
- WebSocket or long-polling endpoints broadcasting collaboration events
- Applications showing "Anonymous Animal" or similar anonymized user representations
- Multi-user editing or viewing sessions with real-time presence indicators

## Triage signals

- WebSocket or long-polling endpoints (e.g., /bind) in collaboration features
- Connection events containing user objects with persistent identifiers
- Anonymous viewing modes showing animal avatars or generic names
- User identifiers that persist across authenticated and unauthenticated sessions
- Real-time presence indicators showing who's viewing or editing
- Link-sharing features with "Anyone with the link can view" permissions

## Investigation path

1. **Monitor collaboration endpoint traffic** → Capture WebSocket or /bind endpoint responses during document collaboration *(via browser DevTools Network tab)* → Look for connection events when users join or leave [c8b5c15895d49bcd-webapp]
2. **Extract user objects from connection events** → Parse responses for user data structures *(via /bind endpoint JSON responses)* → Identify userId, name, profile picture fields in user objects [c8b5c15895d49bcd-webapp]
3. **Collect userId from authenticated session** → Invite victim to attacker-controlled document *(via Google Docs share feature)* → Capture victim's userId from connection event when they join as authenticated user [c8b5c15895d49bcd-webapp]
4. **Test anonymous session userId** → Create link-shared document and have same victim join anonymously *(via "Anyone with the link" share setting)* → Monitor /bind endpoint for connection event with Anonymous Animal user [c8b5c15895d49bcd-webapp]
5. **Correlate userIds across sessions** → Compare userId from authenticated session with userId from anonymous session *(via manual comparison or automated script)* → If userIds match, anonymity is broken [c8b5c15895d49bcd-webapp]
6. **Test cross-product userId scoping** → Repeat test across different Google Workspace products *(via Docs, Sheets, Slides /bind endpoints)* → Document whether userIds are product-specific or global [c8b5c15895d49bcd-webapp]
7. **Build userId-to-identity mapping** → Systematically collect userIds from invited users *(via attacker-controlled document invitations)* → Create database mapping userIds to real identities for targeted de-anonymization [c8b5c15895d49bcd-webapp]

## Common vulnerable patterns

- **Persistent identifiers in anonymous contexts**: User identifiers remain unchanged between authenticated and anonymous sessions
- **Broadcast connection events**: All document participants receive user objects when someone joins, even for anonymous users
- **Missing identifier scoping**: User identifiers not randomized or scoped per-document for anonymous sessions
- **Pre-collection attack model**: Attacker can build userId-to-identity mapping through legitimate authenticated interactions before attempting anonymous correlation

## Proof of impact

- **Targeted de-anonymization**: Show specific Anonymous Animal's real identity can be determined using pre-collected userId
- **Privacy guarantee violation**: Demonstrate that "anonymous" viewing is not actually anonymous
- **Cross-session correlation**: Prove same identifier persists across different document viewing sessions
- **Scalability assessment**: Document whether attack requires per-victim pre-collection or if mass de-anonymization is possible
- **Product scope**: Map which Google Workspace products share userId space for broader tracking potential

## Detection ideas

**For defenders:**

```heuristic
Monitor for patterns suggesting userId pre-collection: users who frequently invite others to documents then access the same users' link-shared documents anonymously within short timeframes.
```

```heuristic
Alert on unusual access patterns to /bind endpoints: automated scripts polling collaboration events across many documents to harvest userIds.
```

```heuristic
Detect userId enumeration: single source IP or account accessing many different documents and capturing connection events without meaningful editing activity.
```

**For testing:**

1. Set up two accounts: attacker and victim
2. Create attacker-controlled document and invite victim
3. Capture victim's userId from /bind when they join
4. Create new link-shared document
5. Have victim access as anonymous user
6. Monitor /bind for Anonymous Animal connection event
7. Compare userIds to confirm match

## Pitfalls

- Pre-collection requires legitimate authenticated interaction; pure anonymous tracking may not be possible without prior userId collection [c8b5c15895d49bcd-webapp]
- Product-specific userIds limit cross-product tracking but don't prevent within-product de-anonymization [c8b5c15895d49bcd-webapp]
- Programs may require demonstration of mass de-anonymization (not just targeted) for high severity
- Some collaboration features may intentionally expose userIds for legitimate purposes; verify privacy policy claims
- Testing requires real user accounts and may trigger rate limiting or fraud detection

## Related techniques

- Cross-site tracking via persistent identifiers
- Browser fingerprinting for user tracking
- Session correlation attacks
- Privacy violations in collaborative features

## Takeaways

- On real-time collaboration features, monitor WebSocket or long-polling endpoints (like /bind) for connection events that may leak user identifiers even when the UI shows anonymized names [c8b5c15895d49bcd-webapp]
- When testing anonymization features, compare the identifiers exposed in authenticated vs anonymous sessions of the same user—identical persistent IDs break the anonymity guarantee [c8b5c15895d49bcd-webapp]
- Build a test harness that pre-collects user identifiers from authenticated contexts (invitations, direct shares) then tests if those same IDs appear when the user accesses a public/anonymous resource [c8b5c15895d49bcd-webapp]
- Check if user identifiers are scoped per-product or global; per-product IDs limit tracking scope but don't prevent within-product correlation [c8b5c15895d49bcd-webapp]
- For privacy bugs, assess both direct impact (targeted de-anonymization with pre-collected data) and potential escalation paths (mass de-anonymization if ID-to-identity conversion exists) [c8b5c15895d49bcd-webapp]
- In targeted SaaS attacks, treat the initial authenticated interaction (invitation, explicit share) as a reconnaissance phase that builds a userId-to-identity mapping database—test whether public/anonymous endpoints later expose those same IDs [c8b5c15895d49bcd-webapp]
- Consider the gap between application-level identifiers exposed in API responses versus what appears in enterprise audit logs—userIds in collaboration events may not surface in admin logs, limiting detection by defenders [c8b5c15895d49bcd-webapp]

## Real-world cases

- Google Docs Anonymous Animal De-anonymization (Google VRP): /bind endpoint in Google Docs, Sheets, and Slides exposed userId in connection events for all users including Anonymous Animals. The userId remained identical whether user was authenticated or viewing anonymously, enabling targeted de-anonymization. Each Google Workspace product used different userIds for the same account, limiting cross-product tracking. [c8b5c15895d49bcd-webapp]

## Open questions

- Is there a way to convert a userId to name/email without pre-collection, which would enable mass de-anonymization? [c8b5c15895d49bcd-webapp]
- Do other real-time collaboration products (non-Google) have similar userId leakage in their WebSocket or polling endpoints? [c8b5c15895d49bcd-webapp]
- Can the same technique work across different Google product families beyond Docs/Sheets/Slides? [c8b5c15895d49bcd-webapp]

## Sources

- [c8b5c15895d49bcd-webapp](https://feed.bugs.xdavidhu.me/bugs/0003)
