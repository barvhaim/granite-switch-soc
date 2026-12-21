---
agent: webapp
version: 1
updated: '2026-12-15'
last_confirmed: '2026-12-15'
sources: 1
claims: 40
single_source_claims: 13
uncited_claims: 27
confidence: low
from_proposal: 20261130-022622.json
---

# XSS via Cross-Application Trust Boundaries

When applications integrate with external services (cloud storage, OAuth providers, APIs), they often apply proper sanitization to direct user input but fail to encode data imported from trusted partners. This creates XSS via the trust boundary where external data flows into the application.

## When this applies

- Applications integrating with cloud storage (Google Drive, Dropbox, OneDrive)
- OAuth/SSO flows that import profile data (name, email, avatar URL)
- API integrations that consume data from partner services
- File upload features that accept files from external sources
- Any feature where data crosses from one application context to another

## Triage signals

- Features that import or reference external content ("Add file from Drive", "Import from API")
- Different input paths to the same display context (direct input field vs external import)
- Error messages indicating "imported from [service]" or similar
- File metadata (names, descriptions) sourced from external storage
- Profile fields populated via OAuth/SAML that differ from manual registration

## Investigation path

### Test direct input encoding baseline

1. **Identify target display context** → Find where user content is rendered (title, description, name field) *(via application features that accept text input)* → Test with basic XSS payload `<script>alert(1)</script>` [b5ddc19fc45f8372-webapp]
2. **Verify direct input sanitization** → Submit payload through normal input field *(via web form or API endpoint)* → If `<` becomes `&lt;`, direct input path is properly encoded [b5ddc19fc45f8372-webapp]
3. **Document encoding context** → Check if encoding applies in HTML context, JavaScript variable context, or both *(via browser DevTools inspection of rendered output)* → Note which contexts have proper encoding

### Test cross-application import path

1. **Identify external data sources** → Enumerate features that import data from other services *(via UI exploration and network traffic analysis)* → Look for "Add from Drive", "Import", "Connect", OAuth profile sync [b5ddc19fc45f8372-webapp]
2. **Create malicious content in external service** → In the external service (Google Drive, etc.), create content with XSS payload in metadata *(via external service's creation interface)* → Test filenames, descriptions, titles with `</script><script>alert(document.domain)</script>` [b5ddc19fc45f8372-webapp]
3. **Import malicious content** → Use the application's import feature to bring external content into the target app *(via "Add from Drive" or similar integration button)* → Observe whether the external data appears in the same context as the direct input
4. **Check for XSS execution** → View the imported content *(via application's display interface)* → If script executes, the cross-application data bypassed sanitization that direct input received [b5ddc19fc45f8372-webapp]

### Test context-specific encoding gaps

1. **Identify JavaScript variable contexts** → Search for where imported data appears in `<script>` blocks or inline event handlers *(via browser DevTools source inspection)* → Look for object literals, variable assignments using imported data
2. **Test quote and special character escaping** → Create external content with quotes, `</script>` sequences, and backslashes *(via external service)* → Import and check if these break out of JavaScript string context [b5ddc19fc45f8372-webapp]
3. **Test multiple contexts simultaneously** → Check if the same imported field appears in both HTML and JavaScript contexts *(via page source inspection)* → Encoding that works for HTML may fail for JavaScript variables [b5ddc19fc45f8372-webapp]

## Common vulnerable patterns

- **Google Drive filename → Application title/name**: Filename from cloud storage used without encoding in JavaScript variables [b5ddc19fc45f8372-webapp]
- **OAuth profile data → User display**: Name, email, avatar URL from OAuth provider rendered without sanitization
- **API response data → UI display**: Data fetched from partner APIs assumed to be safe
- **Email metadata → Webmail interface**: Email headers from external sources displayed without encoding

## Proof of impact

- **Demonstrate encoding difference**: Show same payload encoded when entered directly but executed when imported
- **Session hijacking**: Extract cookies via `document.cookie` from XSS context
- **Account actions**: Perform actions in victim's session when they view imported content
- **Persistence**: Show stored XSS persists and affects all users viewing the imported content

## Detection ideas

```heuristic
Monitor for inconsistent input validation: Alert when direct user input receives HTML encoding (< becomes &lt;) but data from external integrations (Drive, OAuth, APIs) containing the same characters does not receive encoding before rendering.
```

```heuristic
Scan application responses for JavaScript variable assignments using data from external sources without proper escaping. Flag patterns like: var title = \"${externalData}\"; where externalData contains quotes or script-closing sequences.
```

## Pitfalls

- Not all external data is controllable by attackers; verify you can create/modify the external content
- Some integrations may have server-side validation that filters dangerous content; test with various payloads
- Context matters: same encoding may work for HTML but fail for JavaScript variables
- Testing may require accounts on multiple platforms; use test accounts to avoid disrupting real data

## Related techniques

- Stored XSS (general case)
- DOM-based XSS (client-side processing)
- mXSS (mutation-based XSS)

## Real-world cases

- Google for Work Connect: Google Drive filenames properly encoded when entered directly as post titles, but when imported via "Add file from Google Drive" feature, the filename was reflected in JavaScript variable context without escaping quotes or `</` sequences, enabling stored XSS. Direct input path: `<` became `&lt;` in HTML. Import path: same content executed as JavaScript. [b5ddc19fc45f8372-webapp]

## Takeaways

- When direct input is properly encoded but a feature accepts data from another source (file names from cloud storage, data from APIs, OAuth profile fields), test that integration point separately—developers often trust cross-application data incorrectly [b5ddc19fc45f8372-webapp]
- On file upload or import features from third-party services (Google Drive, Dropbox, OneDrive), create files with XSS payloads in the filename and metadata fields, then import them to see if the app encodes them differently than direct input [b5ddc19fc45f8372-webapp]
- When you find proper encoding in one context (HTML), check where the same data appears in other contexts (JavaScript variables, JSON, attributes)—the encoding may not transfer [b5ddc19fc45f8372-webapp]
- On community/forum features, test both the primary creation flow and alternative flows (import from Drive, email-to-post, API creation) as secondary flows often have weaker validation [b5ddc19fc45f8372-webapp]

## Sources

- [b5ddc19fc45f8372-webapp](http://respectxss.blogspot.com/2016/02/stored-reflected-and-dom-xss-in-google.html)