---
agent: webapp
version: 1
updated: '2026-12-15'
last_confirmed: '2026-12-15'
sources: 1
claims: 74
single_source_claims: 35
uncited_claims: 39
confidence: low
from_proposal: 20261130-051631.json
---

# innerHTML XSS via selectedcontent Cloning and SVG Namespace Confusion

The selectedcontent HTML element's automatic node cloning behavior combined with Chrome's differential handling of the 'already started' flag for SVG vs HTML script elements enables JavaScript execution via innerHTML assignment, bypassing innerHTML's specification-mandated script execution prevention. When selectedcontent clones an SVG script element that was inserted via innerHTML, Chrome ≤152 failed to set the 'already started' flag, allowing execution. Safari 27.2 remains vulnerable.

## When this applies

- Applications accepting user HTML that is inserted via innerHTML (not direct DOM manipulation)
- Content sanitizers that allow selectedcontent, option, button, or SVG elements
- XSS contexts where equals sign `=` is blocked or filtered
- innerHTML-based sanitization boundaries assumed to prevent script execution
- Testing modern browsers (Chrome, Safari) for XSS in innerHTML contexts

## Triage signals

- innerHTML assignments with user-controlled content
- Sanitizers allowing selectedcontent element (introduced recently in HTML)
- Filters blocking equals signs, forward slashes, or whitespace in XSS payloads
- Applications treating innerHTML as a safe sanitization boundary
- SVG or MathML elements allowed in user content
- Select elements with option children in user-controlled markup

## Investigation path

### Test basic selectedcontent cloning with scripts

1. Identify innerHTML assignment accepting user input [958840aa8fb15a24-webapp]
2. Inject selectedcontent with nested option containing unclosed script:
   ```html
   <select><selectedcontent><button><option><script>alert(1)
   ```
3. Test in Chrome ≤152 and Safari 27.2 [958840aa8fb15a24-webapp]
4. Observe if script executes despite innerHTML context
5. Note: unclosed script tag inside option executes when cloned by selectedcontent, but subsequent page content causes syntax errors [958840aa8fb15a24-webapp]

### Wrap script in SVG to control parser behavior

1. Add SVG wrapper around script element [958840aa8fb15a24-webapp]:
   ```html
   <select><selectedcontent><button><option><svg><script>alert(1)</script></svg>
   ```
2. SVG script elements allow parser to close script context earlier than HTML script [958840aa8fb15a24-webapp]
3. Test with trailing legitimate page content to verify syntax errors are prevented
4. Confirm script executes and page renders normally

### Test direct innerHTML assignment

1. Create test page with innerHTML assignment [958840aa8fb15a24-webapp]:
   ```javascript
   element.innerHTML = '<select><selectedcontent><button><option><svg><script>alert(document.domain)</script></svg>';
   ```
2. Verify script executes in Chrome ≤152 or Safari 27.2
3. This should NOT work per specification but does due to implementation bug [958840aa8fb15a24-webapp]

### Isolate necessary conditions

1. Test removing SVG wrapper (use HTML script instead) [958840aa8fb15a24-webapp]
2. Observe execution fails with HTML script elements
3. Test removing selectedcontent (use direct SVG script in innerHTML)
4. Observe execution fails without cloning step [958840aa8fb15a24-webapp]
5. Both conditions required: SVG namespace AND selectedcontent cloning

### Verify with manual cloning

1. Insert SVG script via innerHTML without selectedcontent [958840aa8fb15a24-webapp]:
   ```javascript
   element.innerHTML = '<svg><script>alert(1)</script></svg>';
   ```
2. Script does not execute (normal innerHTML behavior)
3. Manually clone the SVG script element:
   ```javascript
   const cloned = element.querySelector('script').cloneNode(true);
   element.appendChild(cloned);
   ```
4. Cloned SVG script executes, demonstrating cloning resets execution state [958840aa8fb15a24-webapp]
5. HTML script elements do not execute when cloned; SVG scripts do

### Minimize payload for specific filter bypasses

1. For contexts blocking equals signs, verify no attributes needed [958840aa8fb15a24-webapp]
2. For contexts blocking forward slashes, test unclosed script variant:
   ```html
   <select><selectedcontent><button><option><script>alert(1)
   ```
3. For contexts blocking whitespace, collapse all spaces [958840aa8fb15a24-webapp]
4. Document minimum character set required for exploitation

## Vulnerable patterns

- **selectedcontent cloning capability**: Uniquely clones child nodes from selected option elements, including HTML elements, without requiring JavaScript execution [958840aa8fb15a24-webapp]
- **SVG namespace 'already started' flag bug**: Chrome ≤152 set 'already started' to true for HTML scripts created via innerHTML but left it false for SVG scripts, allowing cloned SVG scripts to execute [958840aa8fb15a24-webapp]
- **innerHTML script prevention bypass**: Specification mandates innerHTML prevents script execution, but cloning SVG scripts bypasses this protection in affected browsers [958840aa8fb15a24-webapp]

## Proof of impact

- **Script execution in innerHTML context**: Demonstrate JavaScript executing from innerHTML assignment, violating specification expectations
- **Document origin access**: Show `alert(document.domain)` or cookie theft proving execution in page origin, not null origin
- **No equals sign required**: Prove exploitation without equals, forward slash, or whitespace depending on filter context [958840aa8fb15a24-webapp]
- **Sanitizer bypass**: If sanitizer allows selectedcontent and SVG/option elements, demonstrate full XSS

## Detection ideas

- Flag innerHTML assignments containing `<selectedcontent>` combined with `<svg><script>` or `<option><script>` patterns
- Alert on select elements with selectedcontent children containing script elements in any namespace
- Monitor for nested option elements containing SVG or script tags in user-generated content
- Detect cloneNode() calls on script elements in SVG namespace
- Block selectedcontent element entirely in user content sanitizers until browser fixes are verified

## Pitfalls

- Chrome patched in version 153+; only Chrome ≤152 and Safari 27.2 remain vulnerable [958840aa8fb15a24-webapp]
- Requires both SVG namespace and selectedcontent cloning; neither alone is sufficient [958840aa8fb15a24-webapp]
- Unclosed script variant causes syntax errors with trailing page content; SVG wrapper required for production exploitation [958840aa8fb15a24-webapp]
- Some sanitizers may already block selectedcontent as a novel/untrusted element
- Testing requires affected browser versions; patched browsers will not reproduce

## Related techniques

- DOM-based XSS via innerHTML
- DOMPurify mutation-based bypasses (mXSS)
- SVG/MathML namespace confusion attacks
- Script execution via DOM clobbering
- innerHTML sanitization bypasses

## Program notes

- This was an "impossible" XSS challenge solved after years; demonstrates high novelty [958840aa8fb15a24-webapp]
- Chrome paid bounty and patched in version 153 [958840aa8fb15a24-webapp]
- Safari 27.2 remains vulnerable as of publication [958840aa8fb15a24-webapp]

## Real-world cases

- Masato Kinugawa's "impossible" XSS challenge solution: Exploited selectedcontent element's node cloning combined with SVG script elements to execute JavaScript via innerHTML without equals signs. Worked in Chrome ≤152, patched in 153. Safari 27.2 remains vulnerable. First known vector to execute JS via innerHTML without equals, forward slash, or whitespace. [958840aa8fb15a24-webapp]

## Takeaways

- When testing innerHTML injection, try wrapping script elements in SVG namespace and using selectedcontent cloning—Safari 27.2 still allows execution where HTML scripts are blocked [958840aa8fb15a24-webapp]
- Monitor new HTML element introductions (especially those with automatic DOM manipulation like cloning) for XSS potential—elements that transform or copy content may bypass existing protections [958840aa8fb15a24-webapp]
- When equals sign is blocked in XSS context, consider vectors using selectedcontent with nested button/option/script structure that require no attributes [958840aa8fb15a24-webapp]
- Test differential namespace handling: when a vector fails with HTML elements, wrap in SVG or MathML and retest—implementation inconsistencies between namespaces may allow execution [958840aa8fb15a24-webapp]
- If a payload causes syntax errors due to trailing legitimate content, wrapping script in SVG allows the parser to close the script context earlier than HTML script would [958840aa8fb15a24-webapp]
- Use cloneNode testing to identify whether script elements in different namespaces have different execution flags—manual cloning can reproduce selectedcontent behavior for debugging [958840aa8fb15a24-webapp]
- Study selectedcontent's node cloning capability when it appears in sanitizer allowlists—the unique feature that clones child nodes from option elements may enable novel bypasses [958840aa8fb15a24-webapp]

## Open questions

- Are there other recently introduced HTML elements with similar cloning or state-transformation behaviors that could bypass XSS protections? [958840aa8fb15a24-webapp]
- Does Firefox have different handling of the 'already started' flag for SVG scripts that might enable similar vectors? [958840aa8fb15a24-webapp]
- Can selectedcontent's cloning behavior be combined with other namespace confusion techniques (MathML, XHTML) to bypass additional protections? [958840aa8fb15a24-webapp]
- Are there Content Security Policy bypass implications if the victim page allows unsafe-inline but uses innerHTML as a sanitization boundary? [958840aa8fb15a24-webapp]

## Sources

- [958840aa8fb15a24-webapp](https://portswigger.net/research/achieving-the-impossible-xss-in-innerhtml-without-equals)
