---
agent: webapp
version: 1
updated: '2026-12-15'
last_confirmed: '2026-12-15'
sources: 1
claims: 63
single_source_claims: 30
uncited_claims: 33
confidence: low
from_proposal: 20261127-083146.json
---

# Unauthenticated Location Tracking via Stable User Identifiers

Mapping and navigation applications that display real-time user locations on public maps may expose stable user identifiers in API responses, enabling long-term tracking of individual users. When combined with features that correlate usernames to IDs (acknowledgments, comments, social interactions), attackers can identify and track specific individuals across locations and time periods through publicly accessible APIs.

## When this applies

- Navigation and mapping applications with real-time user location sharing
- Ride-sharing and delivery tracking platforms
- Fitness and activity tracking apps with public leaderboards or maps
- Social location-sharing features ("find my friends", location check-ins)
- Crowdsourced traffic and navigation data platforms
- Any service displaying user positions on maps with API-driven updates

## Triage signals

- Live map or real-time location features accessible via browser/web interface
- API endpoints accepting latitude/longitude parameters and returning nearby users
- User identifiers in API responses that appear to be numeric IDs or UUIDs rather than session-specific tokens
- Features allowing user interactions (acknowledgments, comments, reactions) on map content
- Mobile apps with companion web interfaces showing same location data
- API responses containing both user coordinates and identification numbers

## Investigation path

1. **Access location service via web interface** → Open browser-based map or tracking interface *(via web application URL, not just mobile app)* → Examine network traffic to identify API endpoints returning location data [6f04f582cc613952-webapp]
2. **Capture API responses with user location data** → Monitor API calls as map updates or when viewing different areas *(via browser DevTools network tab or HTTP proxy)* → Extract user identifiers from JSON/XML responses alongside coordinate data [6f04f582cc613952-webapp]
3. **Test ID stability across sessions** → Record user IDs from API responses, clear cookies/logout, revisit same location *(via repeated API calls over time)* → Check if same users have consistent IDs across sessions, locations, and time periods [6f04f582cc613952-webapp]
4. **Build monitoring tool for continuous tracking** → Create browser extension or script to automatically capture and log API responses *(via chrome.devtools API or automated polling script)* → Track individual user IDs as they move between locations to demonstrate tracking capability [6f04f582cc613952-webapp]
5. **Identify own user ID through correlation** → Drive or move to low-density area while monitoring map API *(via real-time comparison of actual position to displayed icons)* → Correlate your known position with displayed user IDs to identify which ID represents your account, proving feasibility of identifying specific targets [6f04f582cc613952-webapp]
6. **Enumerate username-to-ID mapping features** → Search for social or interaction features in the application *(via feature exploration, API endpoint enumeration)* → Look for acknowledgments, comments, reports, reactions, or any user-generated content that might expose both username and ID
7. **Test username disclosure in social features** → Interact with map content (acknowledge obstacles, thank users, report issues) and capture API responses *(via HTTP proxy)* → Check if API returns both user ID and username for interacting users, even if not displayed in UI [6f04f582cc613952-webapp]
8. **Build username-to-ID dictionary** → Poll high-traffic locations with active user interactions *(via automated API requests to popular areas)* → Collect username/ID pairs from acknowledgment and report responses to build mapping database [6f04f582cc613952-webapp]
9. **Demonstrate long-term tracking with identification** → Combine stable ID tracking with username mapping *(via correlation of collected data)* → Show ability to track named individuals across multiple locations and time periods, referencing privacy research like "Unique in the Crowd" (four spatio-temporal points uniquely identify 95% of individuals) [6f04f582cc613952-webapp]

## Common vulnerable patterns

- **Non-rotating user identifiers**: User IDs remain constant across all sessions, locations, and time periods [6f04f582cc613952-webapp]
- **Over-privileged API responses**: API returns full user objects including IDs even when UI only displays anonymous icons
- **Social feature username leakage**: Interaction acknowledgments return username alongside user ID in API response but UI doesn't display it [6f04f582cc613952-webapp]
- **Weak or missing authentication**: Location API accessible with minimal or no authentication beyond normal user access
- **High-frequency updates**: Real-time location updates enable precise tracking with sub-minute temporal resolution

## Proof of impact

- **Stable identifier tracking**: Document that user IDs don't rotate across sessions, proving long-term tracking is possible [6f04f582cc613952-webapp]
- **Self-identification**: Show you can identify your own user ID by correlating position in low-density areas [6f04f582cc613952-webapp]
- **Username-to-ID mapping**: Demonstrate building a dictionary correlating usernames to IDs via social features [6f04f582cc613952-webapp]
- **Cross-location tracking**: Provide logs showing same user ID moving between cities or districts over time [6f04f582cc613952-webapp]
- **Real-name exposure**: Show that many users use legitimate names as usernames, enabling real-world identification [6f04f582cc613952-webapp]
- **Privacy research citation**: Reference "Unique in the Crowd" or similar research showing four spatio-temporal points uniquely identify 95% of individuals [6f04f582cc613952-webapp]

## Detection ideas

- Monitor for automated polling patterns: single clients making repeated location API calls across multiple geographic areas
- Alert on API requests extracting location data for the same user IDs across extended time periods (days/weeks)
- Detect browser extensions or automated tools systematically capturing location API responses
- Flag accounts accessing location APIs from multiple IPs/regions simultaneously (distributed scraping)
- Monitor for unusual access patterns to social features in high-traffic areas (dictionary building)
- Track ratio of API calls to user interactions; pure monitoring generates high API call volume with no user actions

## Pitfalls

- Location tracking may be an intended feature rather than a bug; verify terms of service and privacy policy
- Some applications allow users to opt into location sharing; confirm whether tracking applies to users who haven't consented
- Rate limiting may prevent large-scale automated tracking; document what scale of monitoring is feasible
- Programs may consider this a privacy issue rather than a security vulnerability; frame impact around stalking and abuse scenarios
- Authentication may be required but weak (API keys in URLs, predictable tokens); test both authenticated and unauthenticated access
- Testing may require using real user accounts and location data; stay within program scope and avoid mass data collection

## Related techniques

- IDOR/BOLA via direct user ID enumeration
- API information disclosure through over-privileged responses
- Social feature abuse for user enumeration
- Identifier correlation across multiple endpoints
- Real-time tracking and surveillance techniques

## Real-world cases

- Waze Location Tracking (Google VRP): waze.com/livemap API returned driver locations with stable user IDs, enabling tracking across locations. By monitoring API responses in low-density areas, researcher could identify own ID through spatial-temporal correlation. Obstacle acknowledgment API returned both username and ID, allowing building of username-to-ID dictionary from high-traffic locations. Many users had real names as usernames. Chrome extension built to automatically capture and correlate location data over time. [6f04f582cc613952-webapp]

## Takeaways

- When testing mapping or location services, check if user identifiers remain stable across sessions and locations—non-rotating IDs enable long-term tracking even without direct username access [6f04f582cc613952-webapp]
- On any social/collaborative feature (obstacle reports, comments, reactions), verify that API responses don't leak more user data than the UI displays; backend often returns full objects while frontend filters [6f04f582cc613952-webapp]
- Build a browser extension with chrome.devtools to automatically capture and correlate API responses over time when testing features that update continuously like live maps [6f04f582cc613952-webapp]
- In low-density areas or with known victim schedules, correlate your own test account's location with displayed identifiers to prove you can discover specific user IDs through spatial-temporal correlation [6f04f582cc613952-webapp]
- High-traffic locations with persistent content (long-running notifications, popular posts) are ideal for building username-to-ID dictionaries through repeated polling without triggering rate limits [6f04f582cc613952-webapp]
- Reference privacy research like 'Unique in the Crowd' when demonstrating impact—four spatio-temporal points uniquely identify 95% of individuals, turning coordinate leaks into tracking vulnerabilities [6f04f582cc613952-webapp]
- When a feature acknowledges or confirms user-generated content, test if the acknowledgment endpoint returns the acknowledging user's full profile data even for actions meant to be anonymous [6f04f582cc613952-webapp]
- Access location-based mobile apps via browser/web interface rather than just mobile app to discover web-accessible APIs that may have different security controls [6f04f582cc613952-webapp]

## Open questions

- Was there any rate limiting on the Waze API that would prevent large-scale automated tracking, or could an attacker monitor entire city populations? [6f04f582cc613952-webapp]
- Did the API require any authentication token, or could it be accessed completely anonymously without even a Waze account? [6f04f582cc613952-webapp]
- What was Google's remediation—did they rotate IDs periodically, remove driver icons entirely, or just filter the obstacle acknowledgment responses? [6f04f582cc613952-webapp]
- Could the obstacle acknowledgment feature be abused by creating fake obstacles in target locations to force specific users to interact and reveal their ID-username mapping? [6f04f582cc613952-webapp]
- Were there other social features (comments, thanks, etc.) that similarly leaked username-ID pairs in API responses? [6f04f582cc613952-webapp]

## Sources

- [6f04f582cc613952-webapp](https://www.malgregator.com/post/waze-how-i-tracked-your-mother/)