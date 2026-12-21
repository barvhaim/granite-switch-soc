---
agent: browser
version: 1
updated: '2026-12-15'
last_confirmed: '2026-12-15'
sources: 1
claims: 86
single_source_claims: 36
uncited_claims: 50
confidence: low
from_proposal: 20261213-081343.json
---

# DOM XSS and client-side sink investigation

## When this applies

- You need to investigate suspected DOM-based XSS on a web application where user-controlled data (URL parameters, hash fragments, postMessage, WebSocket) reaches dangerous JavaScript sinks.
- You're hunting for client-side vulnerabilities that bypass server-side WAFs and input validation.
- You need to trace data flow from JSON/XML API responses through JavaScript processing to dangerous sinks.
- You're investigating prototype pollution, DOM clobbering, or HTML attribute gadgets as CSP/sanitizer bypass techniques.

## Triage signals

**High priority:**

- URL parameter or hash fragment value appears reflected in page DOM without sanitization.
- Parameter controls the destination of a fetch(), XMLHttpRequest, or other request sink (base URL, API endpoint path). [feea5ae229664415-browser]
- JSON or XML from external sources is parsed and properties reach innerHTML, eval, or script.src without re-sanitization. [feea5ae229664415-browser]
- Page reads undefined global variables before defining them (DOM clobbering opportunity). [feea5ae229664415-browser]
- Application code reads data-* or other HTML attributes and passes values to dangerous operations (HTML attribute gadgets). [feea5ae229664415-browser]

**Medium priority:**

- CSP allows 'unsafe-inline' or has script-src wildcards.
- Site uses client-side templating (Angular, Vue, React) with user-controlled input in template expressions.
- Object.prototype properties are read without hasOwnProperty checks (prototype pollution surface). [feea5ae229664415-browser]

**Lower priority (but document):**

- Strict CSP blocks inline scripts and no script gadgets are visible.
- DOMPurify or similar sanitizer is used and no attribute gadgets are found.

## Investigation path (ordered)

### 1. Instrument browser APIs and trace data flow

**Tool:** DOM Invader v3 (ships with Burp Suite 2026.12.2+), running in Burp browser. [feea5ae229664415-browser]

1. **Enable DOM Invader in Burp browser** and navigate to the target page.
2. **Inject canary strings into all URL parameters and hash fragments.** DOM Invader automatically instruments dangerous sinks (innerHTML, outerHTML, document.write, eval, setTimeout(string), Function(string), script.src, iframe.src, object.data, embed.src, insertAdjacentHTML, setHTMLUnsafe, shadow root innerHTML). [feea5ae229664415-browser]
3. **Check the DOM Invader panel for alerts.** It will show which parameter reached which sink, with stack trace and context.
4. **For each alert, analyze the sink type:**
   - **Direct script execution sinks** (eval, setTimeout(string), Function(string), script.src): high-impact, test immediately.
   - **HTML injection sinks** (innerHTML, outerHTML, insertAdjacentHTML): check if CSP or sanitizer blocks script execution. If blocked, pivot to HTML attribute gadgets or DOM clobbering (see section 3). [feea5ae229664415-browser]
   - **Request sinks** (fetch, XHR, WebSocket base URLs): **this is critical**—if a parameter controls where the page loads resources from, you can serve malicious JSON/JS from an attacker-controlled server that bypasses the WAF (the WAF only inspects the initial page request, not subsequent API calls). [feea5ae229664415-browser]

### 2. Test request sinks (parameter controls resource loading)

**When:** DOM Invader flags a parameter reaching fetch(), XMLHttpRequest.open(), new URL(path, base) where base is attacker-controlled, or similar. [feea5ae229664415-browser]

1. **Identify the parameter** that controls the resource URL (host, origin, or path component).
2. **Point the parameter at an attacker-controlled server** (use Burp Collaborator or a test VPS).
3. **Craft a malicious JSON or JS payload** that the application will trust and process. In the car manufacturer case, the site fetched JSON from the attacker server and executed it as JavaScript, bypassing the WAF entirely because the request went outside the WAF's scope. [feea5ae229664415-browser]
4. **Confirm exploitation:** does the page parse and act on your malicious JSON/JS? Check for script execution, data exfiltration, or API calls on behalf of the victim.
5. **Document the bypass:** this is a WAF/perimeter-defense bypass, not just XSS. Escalate accordingly.

**Pivot:** Search for other pages on the same site (or other sites by the same developer) that accept URL parameters in API base URLs or JSON source paths. This pattern is reusable.

### 3. Trace JSON and XML data flow to sinks

**When:** The application loads external JSON or XML (from APIs, CDN config files, or user-controlled sources) and you suspect properties reach dangerous sinks.

1. **Enable "Record JSON and XML" in DOM Invader's Data tab.** [feea5ae229664415-browser]
2. **Navigate through the application** to trigger JSON.parse(), Response.json(), DOMParser, or responseXML calls.
3. **DOM Invader extracts all property paths** from the parsed data and displays them in the Data tab.
4. **Click "Scan" to test each property path individually in hidden frames.** The tool checks if any property value reaches a dangerous sink. [feea5ae229664415-browser]
5. **For each flagged flow (JSON property → sink), test if you can control the JSON source:**
   - If the JSON URL is user-controlled (see section 2), inject a malicious property value.
   - If the JSON comes from a trusted API, check if the API has injection vulnerabilities or if you can compromise the API's response (MITM, DNS rebinding, API parameter injection).
6. **Document the data-flow chain:** JSON source → parse → property path → sink. This is your exploitation path.

**Key insight:** Modern SPAs trust API responses implicitly. Properties from JSON often reach innerHTML without re-sanitization. [feea5ae229664415-browser]

### 4. CSP and sanitizer bypass: HTML attribute gadgets and DOM clobbering

**When:** You have an HTML injection sink (innerHTML, insertAdjacentHTML) but CSP blocks inline scripts/event handlers, or a sanitizer (DOMPurify) strips `<script>` and `on*` attributes.

#### HTML attribute gadgets

**Pattern:** The page's own JavaScript reads attacker-controllable HTML attributes (data-*, id, class, aria-*, or custom attributes) and passes their values to dangerous operations. Sanitizers preserve these attributes. [feea5ae229664415-browser]

1. **Search the page's JavaScript for attribute reads:**
   - `element.getAttribute('data-*')`
   - `element.dataset.*`
   - `element.id`, `element.className`
   - jQuery `$(el).data(...)` or `$(el).attr(...)`
2. **Trace where the attribute value goes.** Does it reach:
   - innerHTML, outerHTML, insertAdjacentHTML?
   - eval, setTimeout, Function?
   - script.src, fetch, location?
3. **Inject HTML with a malicious attribute value:**
   ```html
   <div data-config="{&quot;callback&quot;:&quot;alert(1)&quot;}"></div>
   ```
   If the page's code reads `data-config`, parses it as JSON, and calls `window[config.callback]()`, you get script execution despite CSP.
4. **DOM Invader helps:** it identifies which attributes the page reads and flags them as "Restricted" (exploitable via gadgets) rather than "Blocked". [feea5ae229664415-browser]

#### DOM clobbering

**Pattern:** The page reads an undefined global variable (or a property of `window` or `document`) before defining it. You inject HTML with an `id` or `name` attribute matching that global, and the browser clobbers the global with a reference to your HTML element. [feea5ae229664415-browser]

1. **DOM Invader identifies undefined globals** the page reads.
2. **Inject HTML with matching id/name:**
   ```html
   <a id="globalVar" href="javascript:alert(1)"></a>
   ```
   or
   ```html
   <form name="configObj"><input name="apiUrl" value="https://attacker.com"></form>
   ```
3. **Test in a hidden frame first** (DOM Invader does this automatically) to avoid breaking the page. [feea5ae229664415-browser]
4. **Chain to a sink:** if the page does `window.globalVar.href` and assigns it to `location` or `script.src`, you get code execution.

**Pitfall:** Don't blindly clobber everything or you'll break the page before reaching the sink. Identify the specific global the page reads in the code path to your target sink. [feea5ae229664415-browser]

### 5. Prototype pollution

**Pattern:** The application merges user-controlled objects into existing objects without checking for `__proto__`, `constructor.prototype`, or `prototype` keys. Polluting Object.prototype can influence behavior across the application. [feea5ae229664415-browser]

1. **DOM Invader tests eight built-in prototype pollution techniques** via query strings, hash fragments, and JSON parameters. [feea5ae229664415-browser]
2. **Manual test pattern (from hunter specialist):**
   ```
   ?x[__proto__][pollutedProperty]=attackerValue
   ```
   Then check if `({}).pollutedProperty === 'attackerValue'`.
3. **Identify properties the page reads from Object.prototype** (DOM Invader flags these).
4. **Pollute a property that reaches a sink:** e.g., if the page does `options.callback = options.callback || defaultCallback` and `options` inherits from Object.prototype, pollute `Object.prototype.callback = 'alert(1)'` and trigger the code path.
5. **Sources beyond `__proto__`:** check hash fragments, JSON config parameters, and custom object merge functions (jQuery.extend, lodash.merge without depth limits). [feea5ae229664415-browser]

### 6. Confirm and characterize the vulnerability

1. **Character encoding test:** Append `'"<>\:` after your canary in the parameter and check which characters survive to the sink. **The magic pattern:** backslash surviving with quotes escaped means you can break out of JS strings. [feea5ae229664415-browser]
2. **CSP defense verdict** (from DOM Invader):
   - **"Not blocked"**: Exploit immediately, no bypass needed.
   - **"Restricted"**: Requires script gadget, DOM clobbering, or prototype pollution bypass. [feea5ae229664415-browser]
   - **"Blocked"**: Theoretical unless you find a CSP bypass (check for JSONP endpoints, Angular CSP bypass gadgets, or script-src wildcards).
3. **Impact assessment:**
   - Request sink (parameter controls API URLs): **WAF bypass, high impact**. [feea5ae229664415-browser]
   - Script execution sink: session hijacking, data exfiltration, on-behalf-of actions.
   - HTML injection with gadgets: depends on what the gadget can do.

## Detection ideas

**heuristic (from card)** Core DOM XSS detection:
```heuristic
Monitor for URL parameters or hash fragments reaching dangerous DOM sinks: innerHTML, outerHTML, document.write, eval, setTimeout(string), Function(string), script.src, iframe.src, object.data, embed.src, insertAdjacentHTML, setHTMLUnsafe, shadow root innerHTML. Flag when user-controlled data from location.search, location.hash, or URLSearchParams flows to these sinks without sanitization.
```
[feea5ae229664415-browser]

**heuristic (from card)** Request sink detection (the WAF-bypass pattern):
```heuristic
Detect request sinks where URL parameters control resource loading destinations: monitor fetch(), XMLHttpRequest, WebSocket, EventSource, navigator.sendBeacon base URLs, and new URL(path, base) where base parameter comes from attacker-controlled input. Flag parameters that control the host/origin portion of resource URLs.
```
[feea5ae229664415-browser]

**heuristic (from card)** JSON/XML data flow:
```heuristic
Track JSON.parse(), Response.json(), DOMParser, and responseXML calls. Extract all property paths from parsed data. Monitor if any property value reaches dangerous sink. Flag data flow: external JSON/XML → property → dangerous sink.
```
[feea5ae229664415-browser]

**heuristic (from card)** CSP bypass via script gadgets:
```heuristic
Identify Content Security Policy bypasses: 1) Check if HTML injection sink exists with CSP blocking inline scripts/handlers. 2) Scan page for script gadgets - existing code that reads attacker-controllable attributes (data-*, id, class) and passes them to dangerous operations. 3) Flag as 'Restricted' rather than 'Blocked' - exploitation possible via script gadgets or DOM clobbering.
```
[feea5ae229664415-browser]

**Deployment:**
- Integrate DOM Invader scanning into your CI/CD: run it in headless Burp browser against staging builds.
- CSP reporting: deploy `report-uri` or `report-to` and alert on violations, especially from unknown sources.
- Runtime monitoring (browser extension or inline JS): instrument dangerous sinks and log data-flow from `location.*` to sink, then alert server-side.

## Pitfalls

- **HTML injection behind CSP is not dead.** Don't stop at "CSP blocks inline scripts"—scan for HTML attribute gadgets and DOM clobbering opportunities. [feea5ae229664415-browser]
- **Request sinks bypass perimeter defenses.** A parameter controlling fetch/XHR base URLs is higher impact than a simple reflected XSS because it moves the injection point outside the WAF's scope. [feea5ae229664415-browser]
- **Modern SPAs trust API responses.** JSON properties often flow to innerHTML without re-sanitization. Always trace data flow from external JSON/XML sources. [feea5ae229664415-browser]
- **Prototype pollution sources are diverse.** Don't only test `?__proto__[prop]=val` in query strings; check hash fragments, JSON config parameters, and custom merge functions. [feea5ae229664415-browser]
- **Character encoding matters for exploitation.** Test which special characters survive to the sink with the `'"<>\:` pattern. If backslash survives with quotes escaped, you can break out of JS string contexts. [feea5ae229664415-browser]
- **CSP verdict drives your next step.** "Restricted" findings need gadget pivots; "Blocked" findings are theoretical without a bypass; prioritize "Not blocked" for immediate exploitation. [feea5ae229664415-browser]

## Pivots summary

| From | To | Data source | Notes |
|------|----|-------------|-------|
| URL parameter | Dangerous sink (innerHTML, eval, etc.) | DOM Invader instrumentation | Trace canary flow through browser APIs [feea5ae229664415-browser] |
| Parameter controlling fetch/XHR base URL | Attacker-controlled server serving malicious JSON/JS | Burp Collaborator, test VPS | WAF bypass: request goes outside perimeter [feea5ae229664415-browser] |
| JSON property path | Dangerous sink | DOM Invader Data tab (Record JSON/XML) | Modern SPAs trust API responses [feea5ae229664415-browser] |
| Undefined global variable | DOM clobbering via id/name attribute | DOM Invader global detection, manual code review | Test in hidden frame first [feea5ae229664415-browser] |
| data-* or custom HTML attribute | Script gadget sink | Manual JS code review, DOM Invader "Restricted" flag | Sanitizers preserve these attributes [feea5ae229664415-browser] |
| `__proto__`, `constructor.prototype` in parameter | Polluted Object.prototype property → sink | DOM Invader prototype pollution tests, manual | Eight built-in techniques [feea5ae229664415-browser] |
| CSP bypass gadget (JSONP, Angular) | Script execution despite strict CSP | Manual review, public CSP bypass lists | Last resort for "Blocked" findings |

## Workflow summary (the path you missed)

**The prediction miss was:** You did not instrument browser APIs and trace data flow from parameters to sinks in a structured way. Specifically, you missed:

1. **Instrument browser APIs and trace data flow with DOM Invader v3 in Burp browser.** This is step 1. [feea5ae229664415-browser]
2. **Analyze parameter behavior to identify request sinks** (fetch/XHR monitoring). When a parameter reaches a request sink, it's not just XSS—it's a WAF bypass. [feea5ae229664415-browser]
3. **Test pointing the parameter at an attacker-controlled server.** This discovers that the URL parameter controls where the site loads JSON files from. [feea5ae229664415-browser]
4. **Exploitation:** The site trusts and processes the malicious JSON, executing JavaScript from the attacker server and bypassing the WAF (since the request went outside the WAF's scope). [feea5ae229664415-browser]

Next time you investigate DOM XSS, start with instrumentation (DOM Invader or manual API hooking), trace every parameter and hash fragment to every sink, and prioritize request sinks (fetch/XHR base URLs) as WAF bypasses, not just reflected XSS.

## Tools

- **DOM Invader v3** (Burp Suite 2026.12.2+): browser extension for automated DOM XSS, prototype pollution, DOM clobbering, and HTML attribute gadget detection. Ships with Burp browser. [feea5ae229664415-browser]
- **Burp Collaborator**: for testing request sinks (parameter controls API URLs).
- **Manual JavaScript instrumentation**: if DOM Invader is not available, hook `innerHTML`, `eval`, `fetch`, `XMLHttpRequest`, etc., and log data flow.
- **Chrome DevTools Protocol**: DOM Invader uses this for AI agent API integration. [feea5ae229664415-browser]

## Open questions

- What specific car manufacturer domains contained the DOM XSS vulnerabilities? (not disclosed) [feea5ae229664415-browser]
- What consumer electronics manufacturer did Pete Hendy find vulnerabilities in? (not disclosed) [feea5ae229664415-browser]
- What were the specific vulnerable URL parameter names in the car manufacturer case? [feea5ae229664415-browser]
- How common is the pattern of URL parameters controlling JSON/API source locations across web applications? [feea5ae229664415-browser]
- Can the AI agent API be abused if an attacker gains access to the Chrome DevTools Protocol connection? [feea5ae229664415-browser]
- Are there obfuscation techniques that bypass DOM Invader's canary tracking through the instrumented APIs? [feea5ae229664415-browser]

## Sources

- feea5ae229664415-browser: https://portswigger.net/research/dom-invader-v3
