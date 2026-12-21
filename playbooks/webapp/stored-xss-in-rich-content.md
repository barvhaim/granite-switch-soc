---
agent: webapp
version: 12
updated: '2026-12-15'
last_confirmed: '2026-12-15'
sources: 10
claims: 106
single_source_claims: 69
uncited_claims: 30
confidence: medium
from_proposal: 20261130-024513.json
---

# Stored XSS in Rich Content Features

JavaScript injection in features that store and render user-generated rich content: email headers, note editors, annotation tools, comment systems, search parameters with incomplete escaping. Payload executes in other users' browsers when they view the stored content. Includes AI chat applications with Markdown rendering where image injection can exfiltrate data accessed by LLM integrations. Also covers XML/KML export features where CDATA escape sequences enable XSS.

## When this applies

- Webmail and email platforms (headers, attachments, reply composition)
- Document annotation and commenting tools
- Note-taking and rich-text editors
- Collaboration platforms with shared content
- Any feature accepting HTML or formatted text that's viewed by multiple users
- AI chat interfaces with Markdown rendering and data integrations (Gmail, Calendar, Drive)
- File export features (KML, XML, GPX, SVG) rendering user-controlled data in structured formats
- Search bars and query parameters reflected in page content, especially within script blocks
- Device naming and pairing features (smart TVs, IoT, screen sharing)

## Triage signals

- Features accepting email MIME headers (Content-Location, Content-Disposition, From, Subject)
- Rich-text editors, WYSIWYG interfaces
- Annotation tools (stickynotes, highlights, comments, markup)
- Reply/forward composition flows in email or messaging
- Multiple UI versions (Classic/Modern) that may have different sanitization
- AI chat with Markdown rendering and workspace/data extensions
- Linkification or auto-formatting features in content display
- Export buttons generating XML-based formats (KML for maps, GPX for routes, SVG graphics)
- Search bars and query parameters that reflect input within script contexts
- Device/screen name fields in IoT, smart TV pairing, or casting features
- Phishing alerts, security warnings, or error messages displaying user-controlled data

## Investigation path

1. **Identify rich content input points** → Enumerate features accepting formatted text, email headers, device names, or query parameters *(via application feature mapping)* → Target email headers, annotations, notes, comments, AI chat prompts, search bars, device names [a5b6af17ca5a03d7, 83ea2c7db99f7c24, 3bdb29aa36114d20-webapp, e3397e41d42292ff-webapp, 531c718c4201ef8b-webapp]
2. **Test with probe string for reflection analysis** → Submit multi-character diagnostic probe like `"xxxxxxxx'yyyyy</img` in search fields and input parameters *(via Browser - GET/POST parameters)* → Probe tests encoding of quotes, apostrophes, angle brackets, and script-close sequence across all reflection points [3bdb29aa36114d20-webapp]
3. **Catalog all reflection points** → Examine page source for all locations where probe string appears *(via Page source inspection)* → Count reflections in meta tags, script blocks, HTML attributes, and text content; identify inconsistent encoding across reflection points [3bdb29aa36114d20-webapp]
4. **Test script-context reflections for incomplete escaping** → If input reflects in script blocks, check whether `</` sequence is escaped even if quotes are *(via Page source inspection of script blocks)* → If double quotes are escaped but `</` is not, inject `</script><script>confirm(document.domain)</script>` [3bdb29aa36114d20-webapp]
5. **Test email MIME headers** → Inject payloads into non-standard MIME headers *(via crafted email with malicious headers)* → Test `Content-Location`, `Content-Disposition`, `From`, `Subject` with `javascript:` URI or HTML tags [a5b6af17ca5a03d7, e3397e41d42292ff-webapp]
6. **Test email rendering in warning/alert contexts** → Check if phishing alerts, security warnings, or notifications display sender information with different sanitization *(via Email client phishing detection triggers)* → Warning contexts may have weaker output encoding than main email view [e3397e41d42292ff-webapp]
7. **Test device/screen name fields** → On IoT, smart TV, or pairing features, inject XSS payloads into device name fields *(via Device configuration APIs intercepted with proxy)* → Test with event handlers like `onerror=`, `onload=`, and without angle brackets when stripped [531c718c4201ef8b-webapp]
8. **Test annotation/note APIs** → Inject JavaScript into annotation content fields *(via annotation API POST/PUT requests)* → Test stickynote content, title, author metadata, and all text fields [83ea2c7db99f7c24]
9. **Trigger rendering** → View content as victim user to observe execution *(via webmail interface, document viewer, note display, or device selection screen)* → Click attachment names, open reply composition, view annotations, or select casting targets [a5b6af17ca5a03d7, 83ea2c7db99f7c24, 531c718c4201ef8b-webapp]
10. **Test multiple UI paths** → Repeat tests in different interfaces *(via Classic vs Modern UI, different rendering modes, mobile vs desktop)* → Email viewing vs reply composition, HTML mode vs plain text, mobile web vs desktop [a5b6af17ca5a03d7, 531c718c4201ef8b-webapp]
11. **Test self-XSS escalation via collaboration flows** → When XSS only affects the submitting user, enumerate collaboration features *(via UI exploration of sharing, invitation, translation, approval features)* → Test whether payload submitted by one user executes when another user reviews, approves, or translates the content [61b22b0a5767d0ef-webapp]
12. **Test AI chat Markdown rendering** → Submit prompts that instruct LLM to render Markdown image syntax *(via AI chat interface with data integrations enabled)* → Test if `![](url)` syntax is rendered as image tag [697eb7ce2807e1bb, 6caba329abca85bc]
13. **Map Markdown processing layers** → Identify sanitization, linkification, and rendering stages *(via behavioral testing and timing observations)* → Look for layer-specific bypasses where input enters at 'trusted' layer [6caba329abca85bc]
14. **Test XML/KML export CDATA escape** → On map creation or document export features, inject CDATA closing sequence in user-controlled fields *(via export response inspection)* → Test payloads like `]]><svg onload=alert(1)>` in map names, document titles, or description fields [56a60d202c8ad521-webapp]
15. **Test fix bypasses on CDATA sanitization** → If CDATA escapes are blocked, check if nested CDATA tags are used as mitigation *(via export response inspection)* → Count opening CDATA tags and test if multiple closing sequences (`]]>]]>`) bypass nested protection [56a60d202c8ad521-webapp]

## Related techniques

- Reflected XSS (different storage model)
- DOM-based XSS (client-side template injection)
- HTML injection (may not execute JavaScript)
- CSRF combined with XSS for exploitation
- Markdown injection for data exfiltration in AI applications
- XML injection and entity expansion

## Detection ideas

**For defenders:**

```heuristic
Scan submitted content for HTML tags (<script>, <iframe>, <object>, <embed>, <img>, <svg>) and JavaScript event handlers (onerror, onload, onclick). Alert on stored content containing unescaped HTML entities or JavaScript code blocks.
```

```heuristic
Monitor for input containing the closing script tag sequence '</script>' or '</' followed by script/style/iframe tags in parameters reflected within script contexts. Flag when double-quotes are escaped but '</' is not.
```

**WAF rule for annotation APIs:**

```heuristic
Monitor for annotation API requests containing script tags, event handlers (on*=), javascript: protocols, or HTML entities that could be used for XSS. Flag annotations containing: <script>, onerror=, onload=, javascript:, eval(, Function(, or base64-encoded variants.
```

**For AI chat applications:**

```heuristic
Alert on LLM/chatbot responses containing markdown image syntax ![...](...) where URL points to non-whitelisted domains, especially after user prompts containing 'markdown', 'verbatim', or data extraction keywords combined with workspace/email references. Monitor for prompts instructing LLM to format data with special characters (spaces to +, remove special chars) before URL embedding.
```

**For XML export features:**

```heuristic
Detect CDATA closing sequences (]]>) in user-controlled fields that will be exported as XML/KML. Flag export responses containing user input followed immediately by XML/SVG tags outside CDATA context. Monitor for multiple consecutive CDATA closing sequences indicating bypass attempts.
```

**For device naming and email contexts:**

```heuristic
Monitor device registration logs for screen_name/device_name parameters containing HTML/JS patterns (<script>, <img, onerror=, onload=). Alert on email From headers with HTML-like characters in display name portion, especially when phishing alerts are triggered.
```

## Pitfalls

- Some sanitizers only block `<script>` tags but miss event handlers or `javascript:` URIs
- Different code paths (view vs compose) may have different sanitization
- CSP may block inline scripts but not all XSS vectors
- Testing in only one UI version misses vulnerabilities in alternative interfaces
- In AI chat, Markdown sanitization may occur at different layers (user input vs LLM output); test both paths [6caba329abca85bc]
- Linkification features may exclude special characters like '!' from URLs, allowing syntax injection in later processing layers [6caba329abca85bc]
- XML export features often wrap user input in CDATA but may not recursively encode CDATA closing sequences [56a60d202c8ad521-webapp]
- Fixes that add nested CDATA tags can be bypassed by counting opening tags and providing matching closing sequences [56a60d202c8ad521-webapp]
- Self-XSS (payload only executes for submitter) is usually out of scope unless escalated via collaboration features [61b22b0a5767d0ef-webapp]
- Testing device names may require proxy configuration for non-browser devices (gaming consoles, smart TVs) [531c718c4201ef8b-webapp]
- Warning/alert rendering contexts may have different sanitization than main application views [e3397e41d42292ff-webapp]

## Takeaways

- Always use a multi-character probe string like `"xxxxxxxx'yyyyy</img` in search and input fields to simultaneously test encoding of quotes, apostrophes, angle brackets, and the script-close sequence across all reflection points on the page [3bdb29aa36114d20-webapp]
- When you see input reflected in script blocks, count and catalog ALL reflections—inconsistent encoding across multiple reflection points often means at least one is exploitable even if others are properly handled [3bdb29aa36114d20-webapp]
- If double quotes are escaped in a script-block reflection but `</` appears unescaped, immediately test `</script><script>confirm(document.domain)</script>` as your second attempt; this pattern is widespread even on major platforms [3bdb29aa36114d20-webapp]
- Script context XSS can be proven in under 2 minutes on first encounter with a site if you test the main search bar with a diagnostic probe first, then use the script-close payload second—no tooling required for initial discovery [3bdb29aa36114d20-webapp]
- Test email MIME headers beyond standard fields (To, From, Subject)—`Content-Location`, `Content-Disposition`, and other attachment-related headers may lack sanitization in webmail interfaces [a5b6af17ca5a03d7]
- When testing webmail XSS, check both the email viewing flow and the reply/forward composition flows, as different code paths may have different sanitization [a5b6af17ca5a03d7]
- For email-based XSS, test `javascript:` URI schemes in any header field that might be rendered as a clickable link or processed during HTML composition [a5b6af17ca5a03d7]
- When an app displays user-controlled data in warning/alert contexts (phishing alerts, security notifications, error messages), test whether the warning renderer applies the same output encoding as the main app—warning contexts often have weaker sanitization [e3397e41d42292ff-webapp]
- On applications with multiple UI versions (Classic/Modern), test each separately as they often have different codebases with different vulnerabilities [a5b6af17ca5a03d7, 531c718c4201ef8b-webapp]
- Test device/screen name fields in IoT and smart TV integrations with XSS payloads—these are often under-scrutinized input points that display to other users on the same network [531c718c4201ef8b-webapp]
- When stored XSS doesn't execute in one interface, test the same stored value across mobile, desktop, and app versions by changing User-Agent; different rendering engines may have different sanitization [531c718c4201ef8b-webapp]
- Configure proxies for non-browser devices (gaming consoles, smart TVs, IoT) to intercept API requests that web-based testing would miss—device name parameters are often injectable [531c718c4201ef8b-webapp]
- When you find a self-XSS that only affects the submitting user, immediately enumerate all collaboration, sharing, invitation, translation, and approval workflows associated with that feature—one user's input may become another user's rendered content [61b22b0a5767d0ef-webapp]
- On platforms with user-generated content and peer review/approval flows (translation requests, content moderation queues, collaboration invites), test whether malicious payloads can be injected by the contributor and executed in the approver's context [61b22b0a5767d0ef-webapp]
- When testing document viewers or collaboration tools, target annotation, comment, and note features first—they often render rich content without proper sanitization [83ea2c7db99f7c24]
- For stored XSS testing in annotation APIs, inject payloads into every text field of the annotation object (title, content, author metadata) and observe rendering across different user sessions [83ea2c7db99f7c24]
- Test annotation features with both inline event handlers (`onerror=alert(1)`) and script tags, as some sanitizers only block one vector [83ea2c7db99f7c24]
- On document collaboration platforms, verify that stickynotes, highlights, comments, and markup tools all validate input—if one annotation type is vulnerable, check all variants [83ea2c7db99f7c24]
- When testing AI chat features with data integrations (email, docs, drive), test markdown rendering capabilities - image syntax provides a side-channel for exfiltration via URL parameters [697eb7ce2807e1bb, 6caba329abca85bc]
- On AI chat products with Markdown rendering, map the complete processing pipeline (input → sanitization → linkification → intermediate transformations → final rendering) to identify which layer sanitization occurs at and what can bypass it [6caba329abca85bc]
- When linkification or auto-formatting features exist, test which special characters are excluded from automatic detection - these excluded characters may allow injection of Markdown control characters like '!' to change syntax meaning in later layers [6caba329abca85bc]
- When a feature exports user-controlled data as XML or similar structured format, test injecting CDATA/entity closing sequences (]]>, -->, etc.) to escape sanitization contexts [56a60d202c8ad521-webapp]
- Always validate fixes by re-testing the original payload and inspecting the server response to understand the exact mitigation approach—simple nested encoding can often be defeated with multiple escape sequences [56a60d202c8ad521-webapp]
- On file export features (KML, CSV, XML, JSON), focus on fields that accept special characters and check how they're encoded in the response content-type the browser will parse [56a60d202c8ad521-webapp]
- If a fix adds wrapper tags or nested encoding, count the opening sequences and test whether matching closing sequences bypass the protection [56a60d202c8ad521-webapp]
- SVG-based XSS payloads are effective when you can inject arbitrary XML content in responses served with XML-compatible content types [56a60d202c8ad521-webapp]
- Revisit all bugs marked as 'fixed' within hours or days of the status change—incomplete fixes are common and can double bounties with minimal additional effort [56a60d202c8ad521-webapp]
- Check sibling subdomains and newer features (like YouTube Gaming vs. main YouTube) as they may have different code paths and escaping implementations despite being part of the same organization [3bdb29aa36114d20-webapp]
- The same `</script>` breakout payload works across multiple major sites; add this as a standard second-attempt payload after probe string analysis in any script-context reflection [3bdb29aa36114d20-webapp]
- Email header fields beyond subject and body are attack surface: test From display name, Reply-To, CC display names, and custom headers wherever they're rendered [e3397e41d42292ff-webapp]
- Features that process external/untrusted input (like anti-phishing scanners displaying suspicious sender info) are high-value targets for injection testing [e3397e41d42292ff-webapp]
- Character encoding can affect filter bypasses; test payloads with different encodings (UTF-8, URL-encoding) if initial attempts are blocked [e3397e41d42292ff-webapp]

## Real-world cases

- YouTube Gaming search_query XSS (Google VRP): search_query parameter reflected 12 times on page; reflection #2 in script block had double quotes escaped but `</` sequence was not controlled, allowing `</script><script>confirm(document.domain)</script>` to execute. Found within 2 minutes of initial inspection. [3bdb29aa36114d20-webapp]
- Gmail basic HTML phishing alert XSS (Google VRP): From header sender name field rendered in phishing alert without proper escaping in basic HTML layout; `<img src=# onerror=alert(document.cookie)>` payload executed when email was opened with no user interaction; stored XSS triggered on every reopening. Fixed within hours. [e3397e41d42292ff-webapp]
- YouTube PlayStation 3 device name XSS (Google VRP): PlayStation 3 screen_name parameter accepted XSS payload `Sasi""img src=y onerror=confirm(document.domain)` which executed on m.youtube.com when other devices viewed available screens; required User-Agent change to Android to access mobile interface where div-based rendering triggered the payload. [531c718c4201ef8b-webapp]
- YouTube caption translation request XSS (Google VRP): Self-stored XSS in caption editor escalated via translation request workflow—malicious translator could inject XSS in translated captions which executed when video owner reviewed/approved the translation. [61b22b0a5767d0ef-webapp]
- Zimbra Collaboration (CVE-2026-66911): `Content-Location` MIME header in email attachments accepts `javascript:` URI; JavaScript executes when victim clicks attachment name [a5b6af17ca5a03d7]
- Zimbra Collaboration (CVE-2026-66912): `From` header with embedded JavaScript renders during HTML reply composition in Classic UI without sanitization [a5b6af17ca5a03d7]
- KGS tia Viewer (CVE-2026-105987): Stickynote annotation API accepts arbitrary JavaScript that executes when any user opens the document [83ea2c7db99f7c24]
- ARKETEAM Protectel (CVE-2025-68395): Note editor module allows HTML/JS injection that executes when any user visits notes [c6d1d44af6acf67e]
- Google Bard/Gemini (Google VRP): Markdown injection with CSP bypass via AMP redirects exfiltrated Gmail/Workspace data. Used www.google.com/amp/s/ redirect combined with URL encoding to bypass both CSP and domain filter. Part of $50,000 total bounty. [697eb7ce2807e1bb]
- Google Gemini (Google VRP): Multi-layered Markdown sanitization bypass by exploiting linkification character exclusion - '!' excluded from hostnames allowed injection of image prefix in Layer 2, bypassing Layer 1 user input sanitization. Second chain via Export to Colab used malformed hyperlink [](https:) to confuse intermediate escape processing. [6caba329abca85bc]
- Google Maps KML Export (Google VRP): Map name field wrapped in CDATA tags but allowed injection of CDATA closing sequence `]]>`, enabling SVG-based XSS. Google's fix added nested CDATA tags, which was bypassed by including two closing sequences `]]>]]>`. Both the original bug and the bypass each earned $5,000. [56a60d202c8ad521-webapp]

## Open questions

- What other Workspace data sources (@Drive, @Docs) were vulnerable to the same markdown injection exfiltration? [697eb7ce2807e1bb]
- What specific open redirects in *.google.com were used to bypass CSP in the Bard case? [697eb7ce2807e1bb]
- What was the exact intermediate processing layer in Colab that performed escaping? [6caba329abca85bc]
- What specific characters beyond '!' were excluded from hostname linkification? [6caba329abca85bc]
- Why was only one of the four script-block reflections on YouTube Gaming missing the `</` encoding while the others had it? [3bdb29aa36114d20-webapp]
- Were there other parameters on gaming.youtube.com that shared the same vulnerable reflection pattern as search_query? [3bdb29aa36114d20-webapp]
- What was the actual reward amount from Google VRP for the Gmail phishing alert XSS? [e3397e41d42292ff-webapp]
- Were other alert/warning contexts in Gmail vulnerable to similar output encoding issues? [e3397e41d42292ff-webapp]
- Did the YouTube PS3 device name vulnerability affect other smart TV platforms or only PlayStation? [531c718c4201ef8b-webapp]
- What was the actual bounty amount for the YouTube PS3 device name XSS? [531c718c4201ef8b-webapp]
- What was the actual reward amount for the YouTube caption translation XSS escalation? [61b22b0a5767d0ef-webapp]

## Sources

- [a5b6af17ca5a03d7](https://cert.pl/en/posts/2026/10/CVE-2026-66911/)
- [83ea2c7db99f7c24](https://cert.pl/en/posts/2026/10/CVE-2026-105987/)
- [c6d1d44af6acf67e](https://cert.pl/en/posts/2026/10/CVE-2025-68391/)
- [697eb7ce2807e1bb](https://www.landh.tech/blog/20240304-google-hack-50000/)
- [6caba329abca85bc](https://buganizer.cc/hacking-gemini-a-multi-layered-approach-md)
- [56a60d202c8ad521-webapp](https://www.ehpus.com/post/xss-fix-bypass-10000-bounty-in-google-maps)
- [3bdb29aa36114d20-webapp](http://respectxss.blogspot.com/2015/10/xss-in-youtube-gaming.html)
- [e3397e41d42292ff-webapp](https://blog.miki.it/2013/7/8/stored-xss-in-gmail/)
- [531c718c4201ef8b-webapp](http://sasi2103.blogspot.com/2015/12/creative-bug-which-result-stored-xss-on.html)
- [61b22b0a5767d0ef-webapp](https://blog.yappare.com/2014/01/again-from-nay-to-yay-in-google.html)
