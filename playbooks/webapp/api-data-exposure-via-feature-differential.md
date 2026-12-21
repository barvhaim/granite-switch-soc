---
agent: webapp
version: 1
updated: '2026-12-15'
last_confirmed: '2026-12-15'
sources: 1
claims: 47
single_source_claims: 23
uncited_claims: 24
confidence: low
from_proposal: 20261129-081407.json
---

# API Data Exposure via Feature Differential Testing

When platforms launch new features—especially beta releases, mobile-first features, or alternative interfaces—they often expose data through new API endpoints that lack the same privacy controls as the mature platform. By comparing what data is visible across different feature surfaces (main app vs beta, web vs mobile, different API versions), attackers can identify where new code paths leak information that should be hidden.

## When this applies

- Platforms with beta or preview features
- Services with separate mobile and web interfaces
- APIs with multiple versions (v1, v2, beta)
- Platforms where users can hide metrics or content
- New feature launches, especially in limited geographic rollouts
- Alternative viewing contexts (embeds, apps, third-party integrations)

## Triage signals

- Recent announcements of new features or beta programs
- Different UI capabilities between mobile app and web interface
- Multiple API versions or endpoints serving similar data
- Privacy settings documented in one interface but not enforced everywhere
- Geographic or account-type based feature rollouts
- "Try the new experience" banners or beta opt-ins

## Investigation path

1. **Identify new or beta feature launch** → Research platform announcements, app release notes, blog posts *(via Public documentation, app store descriptions)* → Note new features, beta programs, or limited rollouts [c91c3c526b1d26d8-webapp]
2. **Access new feature from different contexts** → Test feature from web, mobile app, different geographic regions if applicable *(via Browser, mobile app, VPN)* → Document which contexts expose the new feature [c91c3c526b1d26d8-webapp]
3. **Capture API traffic from new feature** → Monitor network requests while using new feature *(via Browser DevTools, HTTP proxy for mobile apps)* → Identify new API endpoints or response fields [c91c3c526b1d26d8-webapp]
4. **Compare data exposure across interfaces** → Access same content through main interface and new feature *(via Parallel testing)* → Document fields present in new feature responses but absent in main interface [c91c3c526b1d26d8-webapp]
5. **Test privacy controls across surfaces** → Apply privacy settings in main interface (hide likes, disable comments, etc.) *(via Platform settings)* → Check if new feature respects these settings or exposes hidden data [c91c3c526b1d26d8-webapp]
6. **Calculate or derive hidden metrics** → If new feature exposes aggregate metrics, test mathematical derivation *(via Algebraic calculation)* → Example: combine averageRating with visible likes to calculate hidden dislikes [c91c3c526b1d26d8-webapp]

## Common vulnerable patterns

- **New API endpoints lacking privacy checks**: Beta features expose data fields that main API properly hides [c91c3c526b1d26d8-webapp]
- **Aggregate metric leakage**: New features return calculated fields (averageRating, percentages) that can be mathematically reversed [c91c3c526b1d26d8-webapp]
- **Privacy setting bypass**: User-configured hiding of metrics not enforced in new feature [c91c3c526b1d26d8-webapp]
- **Alternative context exposure**: Same content accessible through different viewers (embeds, apps, shares) with different access controls

## Proof of impact

- **Privacy violation**: Show access to data user explicitly chose to hide [c91c3c526b1d26d8-webapp]
- **Data comparison**: Document exact same content showing different data exposure across interfaces
- **Mathematical derivation**: Provide formula and calculator demonstrating how hidden values can be calculated [c91c3c526b1d26d8-webapp]
- **Scale of exposure**: Document whether vulnerability affects all content or specific types

## Detection ideas

```heuristic
When launching new features, audit API responses to ensure they respect existing privacy settings. Create test matrix comparing data fields exposed by legacy vs new endpoints for the same content.
```

```query
Monitor for API requests to beta or new feature endpoints where response contains fields marked as private/hidden in user settings. Alert when aggregate calculation fields appear in responses that could enable mathematical derivation of hidden metrics.
```

## Pitfalls

- Not all differential exposure is a vulnerability—some features intentionally show different data
- Beta feature access may be limited; may need specific account types or geographic regions
- Mathematical derivation may require multiple known values; document required inputs
- Some platforms consider beta features out of scope; verify program rules
- Fix verification may be difficult if beta is quickly deprecated

## Related techniques

- API version comparison for IDOR
- Mobile vs web authorization differences
- OAuth scope bypass via alternative endpoints
- GraphQL introspection for schema differential

## Takeaways

- When a platform launches a beta feature (especially mobile-first like Shorts), immediately test whether it exposes data that the main interface hides—new code paths often lack the same privacy controls as mature features [c91c3c526b1d26d8-webapp]
- Look for aggregate or calculated fields in API responses (averageRating, score, percentage) that can be algebraically reversed when combined with any visible metric to derive hidden values [c91c3c526b1d26d8-webapp]
- Test privacy controls across different API versions and feature surfaces—what's hidden in the web UI may be visible in mobile apps, beta features, or legacy API endpoints [c91c3c526b1d26d8-webapp]
- When a platform makes a controversial decision to hide metrics (like YouTube hiding dislikes), that's a signal to look for side channels where the data might still leak through calculations [c91c3c526b1d26d8-webapp]
- Build a simple calculator (like the PHP script shown) to demonstrate mathematical derivation vulnerabilities—programs accept these more readily than just explaining the math [c91c3c526b1d26d8-webapp]
- On video platforms, test whether creator privacy settings (hidden likes/dislikes/views) are enforced consistently across all viewing contexts including embeds, mobile apps, and beta features [c91c3c526b1d26d8-webapp]
- Document the exact formula and test cases showing different like/dislike ratios—this proof-of-concept rigor likely helped move the report from P4 to P2 priority [c91c3c526b1d26d8-webapp]

## Real-world cases

- YouTube Shorts Beta averageRating Leak (Google VRP): When YouTube launched Shorts Beta in limited markets, the new API endpoint exposed an averageRating field not present in main YouTube API. This field, combined with the visible likes count, allowed mathematical derivation of hidden dislike counts using the formula: dislikes = (likes × (5 - averageRating)) / (averageRating - 1). The vulnerability also bypassed creator settings to hide engagement metrics, exposing likes and averageRating even when video owner had hidden these values. Tested from Indonesia using YouTube app version 16.15.35. [c91c3c526b1d26d8-webapp]

## Open questions

- What specific API endpoint in YouTube Shorts Beta returned the averageRating field? [c91c3c526b1d26d8-webapp]
- Did the fix remove the averageRating field entirely or add proper authorization checks? [c91c3c526b1d26d8-webapp]
- Were other aggregate metrics (view duration, shares, etc.) also exposed through Shorts Beta that could be similarly derived? [c91c3c526b1d26d8-webapp]
- Was this vulnerability present in other regions' Shorts Beta rollouts or specific to the U.S./Indonesia markets tested? [c91c3c526b1d26d8-webapp]

## Sources

- [c91c3c526b1d26d8-webapp](https://web.archive.org/web/20230306174012/https://bloggerrando.blogspot.com/2023/02/06-2.html)
