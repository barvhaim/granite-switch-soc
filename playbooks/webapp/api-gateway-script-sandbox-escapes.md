---
agent: webapp
version: 1
updated: '2026-12-15'
last_confirmed: '2026-12-15'
sources: 3
claims: 22
single_source_claims: 16
uncited_claims: 2
confidence: medium
from_proposal: 20261129-131327.json
---

# Sandbox Escapes in API-Gateway / Middleware Script Policies

API gateways and middleware (Apigee, and by analogy Kong, Tyk) let tenants run custom code (JavaScript via Rhino, Python via Jython, Java callouts). Each runtime has its own sandbox (Rhino ClassShutter, Java Security Manager). Escapes come from gaps: between policy types, in undocumented methods on objects the platform hands to scripts, and in objects passed between runtimes [3f81241f4d6f1caa, 668a7614ea1c8060, 10a0a4324f77d472]. All three known Apigee cases come from one researcher/site (codesent.io), so treat the generalisation to other gateways as a lead.

## When this applies

- Any platform where you, as a tenant, can upload scripts or JARs that run in a shared runtime (API proxies, serverless policies, workflow engines) [3f81241f4d6f1caa, 10a0a4324f77d472]
- Platforms supporting more than one scripting language or policy type, with different sandbox mechanisms per type [10a0a4324f77d472]
- Programs that scope the platform itself (e.g. Google VRP for Apigee), not other tenants' proxies

## Triage signals

- Error messages listing supported resource types/schemes (e.g. `js`, `jsc`, `py`) that do not match the policy you are configuring [3f81241f4d6f1caa]
- Context objects (`flow`, `context`, `messageContext`) whose real class (shown by `type()`) is an internal implementation class (e.g. `MessageContextImpl`) [668a7614ea1c8060]
- Documentation describing different isolation per feature (Security Manager for Java/Python, ClassShutter for JS) [10a0a4324f77d472]
- Shared variable stores (flow variables) that accept objects, not just strings [10a0a4324f77d472]

## Investigation path

1. **Map the sandbox per policy type.** Write down which mechanism guards each runtime and what it blocks (e.g. `java.lang.Runtime`, `getClass`) [10a0a4324f77d472].
2. **Typo the resource scheme on purpose.** In each policy's ResourceURL, enter an invalid scheme and read the error. If a PythonScript policy accepts `js://`, reference a JS file that calls `java.lang.Runtime`. In Apigee that JS ran with no Rhino sandbox [3f81241f4d6f1caa].
3. **Enumerate undocumented methods on context objects.** In Jython, call `dir(flow)` and `type(flow)`, then follow methods like `getExecutionContext()` [668a7614ea1c8060].
4. **Use reflection for signatures.** `obj.getClass().getMethods()` and `m.getParameterTypes()`. Look for methods that take `Runnable`/`Callable` (`submitTask`, `executeTask`, `runTask`) [668a7614ea1c8060].
5. **Submit a task.** Create a Python class that implements `java.lang.Runnable`, with `run()` calling `Runtime.getRuntime().exec(...)`, and pass it to `submitTask(Runnable)`. In Apigee the task ran outside Security Manager checks [668a7614ea1c8060].
6. **Test cross-policy object passing.** In a JavaCallout, instantiate a custom class that has a command-running method and `setVariable('rceObject', obj)`. Then in a JavaScript policy, `context.getVariable('rceObject').run('curl ...')`. ClassShutter checks class loading, not method calls on objects that already exist [10a0a4324f77d472]. Also try classes in allow-listed package prefixes (the researcher used `com.apigee.javascript.generated`) [10a0a4324f77d472].
7. **Prove execution out-of-band.** Use a Canarytoken or Burp Collaborator `curl`, because direct output is often suppressed [668a7614ea1c8060, 10a0a4324f77d472].
8. **Build exploits in a local emulator first.** Apigee Emulator matching the production version avoids noisy production work [10a0a4324f77d472].

## Impact (as accepted)

- Full runtime control on Apigee: Cassandra keyspaces held OAuth tokens, cached API responses and KVMs with credentials. The researcher also modified core Java libraries to change HTTP method handling for every API on the instance [3f81241f4d6f1caa]. Stop well before this on a live program: once code execution is proven, state the reachable data rather than reading it.
- Payout data point: the cross-policy object passing bug paid $1,337 [10a0a4324f77d472]. Payouts for the other two are not given in the cards.

## Detection ideas

- Alert on PythonScript policies calling `getExecutionContext()`/`submitTask()` or defining classes that implement `java.lang.Runnable` [668a7614ea1c8060]
- Alert when a JavaCallout stores non-primitive objects in flow variables that other policy types later read [10a0a4324f77d472]
- Host level: alert on processes spawned by the runtime via `Runtime.exec`/`ProcessBuilder` and on unexpected outbound connections [3f81241f4d6f1caa, 10a0a4324f77d472]

## Pitfalls

- Only attack your own tenant/proxy. Other tenants' data on a shared runtime is the impact you describe, not data you collect.
- A blocked `Runtime.exec` in one context does not mean the platform is safe. Indirect execution through task submission or object references is the class to hunt [668a7614ea1c8060, 10a0a4324f77d472].

## Sources

- [3f81241f4d6f1caa](https://codesent.io/r/kRM)
- [668a7614ea1c8060](https://codesent.io/r/N6Q)
- [10a0a4324f77d472](https://codesent.io/r/XvI)
