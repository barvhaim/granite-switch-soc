---
agent: webapp
version: 1
updated: '2026-12-15'
last_confirmed: '2026-12-15'
sources: 1
claims: 40
single_source_claims: 18
uncited_claims: 22
confidence: low
from_proposal: 20261129-081407.json
---

# Sandbox Escape via Cross-Language Type Conversion

Scripting platforms that bridge multiple languages (JavaScript/Java, Python/C, etc.) may implement security whitelists or sandboxes that can be bypassed by exploiting how objects are converted across language boundaries. When methods return arrays or collections, the type conversion logic may unwrap or transform restricted objects in ways that bypass security controls, particularly when using native language methods on the converted objects.

## When this applies

- Multi-language runtime environments (Rhino, Nashorn, GraalVM, Jython)
- Sandboxed scripting platforms (Google Apps Script, cloud function environments)
- Platforms with object whitelisting or restricted reflection
- Services where scripting languages interact with native code
- Cloud development environments with language bridges

## Triage signals

- Platform runs scripts on top of different runtime (JavaScript on Java, Python on C)
- Error messages about blocked or restricted object access
- Whitelist-based security models for object access
- Reflection methods (getClass, getMethods) partially accessible
- Different behavior when accessing objects via different methods

## Investigation path

1. **Identify multi-language runtime environment** → Determine which languages and runtimes are bridged *(via Platform documentation, error messages, or runtime testing)* → Common combinations: JavaScript/Rhino/Java, Python/Jython/Java [a0f76a5737627360-webapp]
2. **Test reflection methods on accessible objects** → Call getClass(), getMethods(), getFields() on enumerations and constants *(via Script runtime)* → Check if reflection methods return Class objects or other internal types [a0f76a5737627360-webapp]
3. **Enumerate return types that bypass whitelist** → Test methods that return different types: primitives, arrays, collections, objects *(via Systematic method calling)* → Focus on array and collection return types as they often undergo special conversion [a0f76a5737627360-webapp]
4. **Test native language methods on converted objects** → Use JavaScript array methods (shift, pop, map, filter) on returned arrays *(via Script runtime)* → Check if these methods unwrap or transform objects in ways that bypass whitelist [a0f76a5737627360-webapp]
5. **Extract information via side channels** → Use logging, string conversion, or serialization on unwrapped objects *(via Logger.log(), toString(), JSON.stringify())* → Attempt to extract internal class names, method signatures, or other sensitive information [a0f76a5737627360-webapp]

## Common vulnerable patterns

- **Array conversion bypass**: Methods returning arrays automatically convert to native JavaScript arrays, allowing shift() to unwrap restricted objects [a0f76a5737627360-webapp]
- **Whitelist type confusion**: Security controls check object type before conversion but not after
- **Reflection on enumerations**: Enumeration objects expose getClass() without restriction, returning Java Class objects [a0f76a5737627360-webapp]
- **Logger/serialization side channel**: Even when direct access is blocked, logging or string conversion reveals object details [a0f76a5737627360-webapp]

## Proof of impact

- **Internal class disclosure**: Show extraction of internal class names (com.google.internal.*, etc.) that reveal architecture [a0f76a5737627360-webapp]
- **Whitelist bypass**: Demonstrate access to objects that should be blocked by security controls
- **Information leakage**: Extract method signatures, field names, or other reflection data
- **Potential escalation path**: Document how disclosed information could enable further attacks

## Detection ideas

```heuristic
Monitor for scripts calling reflection methods (getClass, getMethods, getFields) on enumeration objects or constants, especially when followed by array method calls (shift, pop) or logging operations.
```

```heuristic
Alert when logging or serialization functions receive objects that originated from reflection operations, as this may indicate attempts to extract internal information via side channels.
```

## Pitfalls

- Information disclosure alone may be rated low severity; emphasize potential escalation
- Not all array conversions bypass security—test systematically across different return types
- Some platforms log all reflection access; check if testing will be detected
- Side channel extraction requires specific output methods (logging, toString); not all platforms expose these

## Related techniques

- Classic reflection abuse for privilege escalation
- Prototype pollution in JavaScript environments
- Type confusion vulnerabilities
- Serialization/deserialization attacks

## Takeaways

- On scripting platforms that bridge multiple languages (JavaScript/Java, Python/C, etc.), test how objects are converted across language boundaries—type conversion logic may bypass security controls [a0f76a5737627360-webapp]
- When a service implements object whitelisting, enumerate which return types or wrapper patterns are automatically allowed through (arrays, collections, primitives) [a0f76a5737627360-webapp]
- If direct object inspection is blocked, try side-channel methods like logging, string conversion, or serialization to extract information from otherwise inaccessible objects [a0f76a5737627360-webapp]
- On platforms using reflection, systematically test common reflection methods (getClass, getMethods, getFields) on all accessible object types, including enumerations and constants [a0f76a5737627360-webapp]
- When you hit a whitelist block, test JavaScript/native language methods (shift, pop, map, filter) on returned collections—they may unwrap or transform objects in ways the whitelist doesn't account for [a0f76a5737627360-webapp]

## Real-world cases

- Google Apps Script Java Reflection (Google VRP): Researcher discovered getClass() method was accessible on enumeration objects like Utilities.Charset, returning Java Class objects. While most returned objects were blocked by a whitelist, methods returning arrays were allowed. Using JavaScript shift() method on these arrays unwrapped objects into whitelisted wrappers, bypassing the whitelist. Logger.log() revealed internal Google class names including com.google.apps.maestro.server.beans.memegen.api.MemegenService. $500 bounty. [a0f76a5737627360-webapp]

## Open questions

- What other Java methods returning arrays could be exploited in similar sandboxed environments? [a0f76a5737627360-webapp]
- Were there other type conversion mechanisms beyond arrays that could bypass the whitelist? [a0f76a5737627360-webapp]
- What internal information beyond class names could have been extracted if more wrapper methods were accessible? [a0f76a5737627360-webapp]

## Sources

- [a0f76a5737627360-webapp](https://www.ezequiel.tech/p/500-getclass.html)
