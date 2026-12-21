---
agent: webapp
version: 1
updated: '2026-12-15'
last_confirmed: '2026-12-15'
sources: 1
claims: 98
single_source_claims: 52
uncited_claims: 46
confidence: low
from_proposal: 20261212-081834.json
---

# DOM XSS Detection via Source-to-Sink Tracking and Defense Analysis

DOM-based XSS occurs when user-controlled data from sources (URL parameters, postMessage, localStorage, JSON responses) flows into dangerous sinks (innerHTML, eval, document.write) without proper sanitization. Modern detection requires tracking canaries from sources through JavaScript execution to sinks, confirming exploitability with payload execution, analyzing CSP and Trusted Types defenses, and testing second-order patterns where data flows through JSON APIs, request URLs, or HTML attributes before reaching sinks. Also includes prototype pollution and DOM clobbering exploitation patterns.

## When this applies

- Single-page applications (React, Vue, Angular, vanilla JS)
- Applications with URL parameter handling in client-side JavaScript
- Pages that consume JSON or XML from APIs and render data
- Applications using postMessage, BroadcastChannel, or MessagePort for cross-frame communication
- Pages with HTML sanitizers (DOMPurify, CSP, Trusted Types) that may have bypass opportunities
- Features with dynamic HTML rendering based on user input
- Applications reading data-* attributes or other HTML attributes in JavaScript
- Pages with prototype pollution sources (query string, hash parameters)
- Applications with undefined global variable references

## Triage signals

- URL parameters reflected in page content or DOM mutations
- JavaScript functions that read location.search, location.hash, document.referrer
- API calls (fetch, XMLHttpRequest) where responses are written to DOM
- postMessage event listeners or BroadcastChannel/MessagePort usage
- HTML sanitization libraries loaded (DOMPurify, CSP with script-src restrictions, Trusted Types policies)
- data-* attributes in HTML that are read by JavaScript
- JavaScript accessing properties on Object.prototype
- Undefined global variables accessed in JavaScript (window.someGlobal where someGlobal is never defined)

## Investigation path

### Automatic source-to-sink tracking

1. **Install DOM Invader extension** → Load target page with extension active *(via Browser extension instrumentation)* → Extension automatically injects canaries into all standard sources (URL params, hash, postMessage, etc.) [feea5ae229664415-webapp]
2. **Check DOM Invader findings** → Review 'DOM' tab for canary detections *(via Extension UI)* → Each finding shows source, sink, stack trace, and exploitability assessment [feea5ae229664415-webapp]
3. **Confirm exploitability** → Click 'Confirm' button on finding *(via Background tab execution with numbered alert payload)* → Extension loads exploit in hidden tab with numbered alert, proving payload executes [feea5ae229664415-webapp]
4. **Analyze defenses** → Check 'Defences' verdict on finding *(via Parsed CSP headers and Trusted Types policies)* → Verdict shows 'Not blocked', 'Restricted' (needs script gadgets), or 'Blocked' [feea5ae229664415-webapp]

### URL parameter scanning

1. **Enable 'Scan URL parameters' feature** → Activate in DOM Invader settings *(via Extension configuration)* → Extension loads page in hidden frames with each parameter individually set to canary [feea5ae229664415-webapp]
2. **Review parameter scan results** → Check findings for parameters that reach sinks *(via Extension UI)* → Discovers parameters reaching sinks even without manual canary injection [feea5ae229664415-webapp]
3. **Enable character encoding analysis** → Toggle 'Follow the canary with quote-angle-backslash' *(via Extension configuration)* → Shows which special characters are encoded, removed, or passed through in sink [feea5ae229664415-webapp]
4. **Test string escape bypasses** → If backslash passes through while quotes are escaped, test string termination *(via Manual payload crafting)* → Backslash may allow escaping string literals in JavaScript contexts [feea5ae229664415-webapp]

### Second-order DOM XSS via JSON/XML

1. **Enable 'Record JSON and XML'** → Activate in Data tab *(via Extension configuration)* → Extension instruments JSON.parse(), Response.json(), DOMParser, and responseXML calls [feea5ae229664415-webapp]
2. **Trigger API requests** → Perform normal application actions that load data *(via Application interaction)* → Extension records all JSON/XML responses with their properties [feea5ae229664415-webapp]
3. **Scan JSON properties** → Click 'Scan' in Data tab *(via Hidden frame scans with injected JSON)* → Extension tests each property by loading page in hidden frames with canary values in API responses [feea5ae229664415-webapp]
4. **Test request sink control** → For findings where parameter controls fetch/XHR base URL *(via Parameter manipulation to point at attacker server)* → Serve malicious JSON responses from attacker server that bypass WAF inspection [feea5ae229664415-webapp]

### HTML attribute gadgets

1. **Enable 'HTML attributes' scan** → Activate in DOM Invader settings *(via Extension configuration)* → Extension loads page in hidden frames with canary in data-* and other attributes [feea5ae229664415-webapp]
2. **Monitor attribute reads** → Extension tracks when JavaScript reads attributes *(via Attribute access instrumentation)* → Identifies attributes that survive HTML sanitization but are later read and passed to sinks [feea5ae229664415-webapp]
3. **Test behind sanitizers** → On pages with DOMPurify or CSP blocking inline scripts *(via Sanitizer detection)* → HTML attribute gadgets may bypass sanitization since data-* attributes are allowed [feea5ae229664415-webapp]
4. **Craft attribute payloads** → Use findings to inject payloads in data-* attributes *(via Payload crafting for specific sinks)* → JavaScript reads attribute and passes value to dangerous sink like script.src or jQuery.html() [feea5ae229664415-webapp]

### DOM clobbering

1. **Enable 'DOM clobbering' scan** → Activate in DOM Invader settings *(via Extension configuration)* → Extension records all undefined global variable reads during page load [feea5ae229664415-webapp]
2. **Review clobberable globals** → Check findings for undefined globals that reach sinks *(via Extension UI)* → Extension identifies which globals are accessed and what sinks they reach [feea5ae229664415-webapp]
3. **Generate clobbering markup** → Click to view generated HTML *(via Extension-generated payload)* → Shows HTML markup needed to clobber each global with payloads [feea5ae229664415-webapp]
4. **Inject clobbering HTML** → Insert generated HTML via injection point *(via HTML injection vector)* → HTML elements with specific IDs clobber undefined globals, causing values to reach sinks [feea5ae229664415-webapp]

### Prototype pollution

1. **Enable 'Prototype pollution' feature** → Activate in DOM Invader settings *(via Extension configuration)* → Extension monitors Object.prototype property reads during page execution [feea5ae229664415-webapp]
2. **Identify read properties** → Extension records which properties application reads from Object.prototype *(via Property access instrumentation)* → Only properties actually read by application are tested [feea5ae229664415-webapp]
3. **Run 'Scan for gadgets'** → Click scan button *(via Hidden frame testing with pollution)* → Extension tests eight built-in pollution techniques across query string and hash parameters [feea5ae229664415-webapp]
4. **Test pollution to sink** → For findings where polluted property reaches sink *(via Payload crafting with pollution vectors)* → Use techniques like __proto__ injection, constructor.prototype, or Array.prototype manipulation [feea5ae229664415-webapp]

## Common vulnerable patterns

- **Direct parameter to innerHTML**: URL parameter value written directly to innerHTML sink without sanitization [feea5ae229664415-webapp]
- **Second-order via JSON**: Malicious values in JSON API responses passed to dangerous sinks like insertAdjacentHTML or setTimeout [feea5ae229664415-webapp]
- **Request sink manipulation**: URL parameters control fetch/XMLHttpRequest base URLs, allowing attacker to serve malicious responses [feea5ae229664415-webapp]
- **HTML attribute gadgets**: data-* attributes bypass DOMPurify but are read by JavaScript and passed to sinks [feea5ae229664415-webapp]
- **DOM clobbering**: Undefined globals read by page can be clobbered with HTML elements, causing values to reach sinks [feea5ae229664415-webapp]
- **Prototype pollution**: Query string or hash parameters pollute Object.prototype; polluted properties reach dangerous sinks [feea5ae229664415-webapp]
- **postMessage without origin validation**: Message listeners accept messages from any origin and write data to sinks [feea5ae229664415-webapp]

## Proof of impact

- **Automated exploit confirmation**: Use DOM Invader 'Confirm' feature to prove payload executes with numbered alert [feea5ae229664415-webapp]
- **Defense analysis**: Document whether CSP, Trusted Types, or other defenses block exploitation [feea5ae229664415-webapp]
- **Session hijacking**: Show cookie theft via `document.cookie` exfiltration
- **Authenticated API access**: Demonstrate reading sensitive data or performing actions via victim's session
- **Persistence**: For second-order attacks, show how malicious data stored in backend reaches sink on later page loads
- **Bypass sanitization**: For HTML attribute gadgets, show payload survives DOMPurify but still achieves execution
- **Privilege escalation**: For DOM clobbering, show how undefined global access allows code execution where none existed

## Detection ideas

**For defenders:**

```heuristic
Monitor for URL parameters or postMessage data reaching innerHTML, outerHTML, insertAdjacentHTML, eval, setTimeout-as-string, document.write, or script.src assignments without sanitization.
```

```heuristic
Detect JSON.parse or Response.json() calls followed immediately by DOM mutations—second-order DOM XSS pattern.
```

```heuristic
Alert when fetch/XMLHttpRequest base URLs are constructed from URL parameters or other user-controlled sources.
```

```heuristic
Flag JavaScript reading data-* or other HTML attributes and passing values to dangerous sinks.
```

```heuristic
Monitor for Object.prototype property pollution via query string or hash parameters, especially properties later read by application code.
```

```heuristic
Detect HTML injection containing elements with IDs matching undefined global variables accessed elsewhere in code (DOM clobbering pattern).
```

**For testing:**

1. Install DOM Invader extension and load target page
2. Review automatic findings in DOM tab
3. Confirm exploitability with 'Confirm' button
4. Enable 'Scan URL parameters' to find parameters reaching sinks
5. Enable 'Record JSON and XML' and scan API response properties
6. Test request sinks by pointing parameters at attacker server
7. Enable 'HTML attributes' scan to find attribute gadgets
8. Enable 'DOM clobbering' to find clobberable globals
9. Enable 'Prototype pollution' and scan for gadgets
10. Use 'Find in memory' to track values stored for later use

## Pitfalls

- Self-XSS (payload only executes for injector) is usually out of scope; prove it affects other users
- CSP 'Restricted' verdict means inline scripts blocked; requires finding script gadgets in allowed sources
- Some findings may be false positives; use 'Confirm' to validate before reporting
- Hidden frame scans may trigger rate limiting; adjust 'requests per second' setting
- Request sink exploitation requires attacker-controlled server; set up for testing
- Prototype pollution depends on browser support and application reading polluted properties
- DOM clobbering requires HTML injection point; not exploitable without it
- Some SPAs may not load properly in hidden frames; test manually if scans fail

## Related techniques

- Reflected XSS (server-side reflection vs DOM-based)
- Stored XSS (persistent vs DOM-based second-order)
- CSP bypass via script gadgets
- Trusted Types bypass
- postMessage exploitation
- JSONP callback hijacking

## Real-world cases

- DOM Invader v3 Release (PortSwigger Research): Tool rewritten in TypeScript with automated exploit confirmation, CSP/Trusted Types analysis, URL parameter scanning, JSON/XML instrumentation, HTML attribute gadget detection, DOM clobbering, prototype pollution scanning, and AI agent integration via API. Released December 2026 with Burp Suite 2026.12.2. [feea5ae229664415-webapp]

## Takeaways

- On pages that load JSON/XML data, enable 'Record JSON and XML' and scan each property—second-order DOM XSS from API responses bypasses WAF inspection of the initial request [feea5ae229664415-webapp]
- When you find a parameter reaching fetch/XMLHttpRequest base URLs, that's a request sink: point it at your server to control trusted responses and look for where that data gets written to the DOM [feea5ae229664415-webapp]
- On HTML injection behind DOMPurify or CSP that blocks inline scripts, scan for HTML attribute gadgets—data-* attributes survive sanitization but may be read by JavaScript and passed to dangerous sinks [feea5ae229664415-webapp]
- Run URL parameter scans even without manually adding canaries—the tool detects existing parameters reaching sinks on normal loads and can test them all at once in hidden frames [feea5ae229664415-webapp]
- Enable the 'Follow canary with quote-angle-backslash' option on parameter scans to see which characters are encoded/removed—a backslash passing through while quotes are escaped indicates a string escape bypass opportunity [feea5ae229664415-webapp]
- Check the 'Defences' verdict before spending time on a finding—it parses CSP and Trusted Types to tell you if exploitation is 'Not blocked', 'Restricted' (needs script gadgets), or 'Blocked' [feea5ae229664415-webapp]
- Use 'Confirm' on findings to validate exploitability automatically—it loads the exploit in a background tab with a numbered alert that proves the payload executed, separating real bugs from false positives [feea5ae229664415-webapp]
- On pages with undefined globals, enable DOM clobbering scans—the tool identifies which globals the page reads and generates HTML markup to clobber them with payloads for each sink they reach [feea5ae229664415-webapp]
- For prototype pollution, let the tool identify which Object.prototype properties the page actually reads, then scan for gadgets—it tests eight pollution techniques across query string and hash automatically [feea5ae229664415-webapp]
- Monitor request sinks (fetch, WebSocket, EventSource, navigator.sendBeacon, new URL base parameter) as closely as innerHTML—controlling where a page sends requests lets you inject malicious responses the application trusts [feea5ae229664415-webapp]
- Use 'Find in memory' to track where source values went even if they never reached a sink—values stored in closures or application state may reach sinks on later interactions [feea5ae229664415-webapp]

## Open questions

- What specific rate limits or detection mechanisms exist on target sites that require lowering the 'requests per second' setting below 5? [feea5ae229664415-webapp]
- How effective is the tool at finding DOM XSS in React/Vue/Angular applications with virtual DOM implementations? [feea5ae229664415-webapp]
- What percentage of confirmed findings are actually exploitable in real-world conditions versus test environments? [feea5ae229664415-webapp]
- Can the hidden frame technique be detected by sophisticated security monitoring or analytics scripts? [feea5ae229664415-webapp]
- What are the false positive rates for each scan type, particularly HTML attribute gadgets and DOM clobbering? [feea5ae229664415-webapp]
- How does the tool handle SPA routing and dynamic content loading that occurs after initial page load? [feea5ae229664415-webapp]
- What specific techniques does Burp AT use to interpret DOM Invader API responses and decide next actions? [feea5ae229664415-webapp]

## Sources

- [feea5ae229664415-webapp](https://portswigger.net/research/dom-invader-v3)
