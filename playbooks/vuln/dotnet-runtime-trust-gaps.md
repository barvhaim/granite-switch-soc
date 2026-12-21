---
agent: vuln
version: 1
updated: '2026-12-15'
last_confirmed: '2026-12-15'
sources: 2
claims: 26
single_source_claims: 16
uncited_claims: 10
confidence: medium
from_proposal: 20261205-165115.json
---

# .NET runtime trust gaps: unkeyed deserialization and loader fallbacks

## When it applies
- ASP.NET WebForms apps and third-party IHttpModules, especially security modules (CSRF, auth, rate limiting) that parse form, cookie or header data early in the pipeline [659149ed49d822a8].
- Windows process hardening that relies on image-load validation: UMCI/WDAC S Mode, VirtualBox hardening, PPL [372382395c6e6dd9].

## Pattern A: unkeyed formatter on request data (CVE-2026-131914)
- Idunno.AntiCsrf, a library unmaintained since 2008, has `AntiCsrfModule` deserialise the CSRF form token with `System.Web.UI.ObjectStateFormatter`, with no MAC or signature. A single unauthenticated POST carrying a Base64 gadget chain gets code execution in w3wp.exe. Exploited in the wild [659149ed49d822a8].
- **The lesson from my miss:** a 'CSRF library' was really a deserialisation sink. When auditing any token or state library, first ask how the token is decoded, before asking how it is generated [659149ed49d822a8].
- **Audit steps:**
  1. Grep for ObjectStateFormatter, LosFormatter, BinaryFormatter and NetDataContractSerializer, and for `EnableViewStateMac=false`.
  2. Trace whether the input is request data and whether a MAC is checked before deserialising.
  3. Prioritise IHttpModules hooked at BeginRequest or AuthenticateRequest [659149ed49d822a8].
- **Confirming:** build an ObjectStateFormatter gadget-chain PoC from known .NET gadgets and POST it in the token field [659149ed49d822a8].
- **Exposure and exploitation hunt:**
  - find `Idunno.AntiCsrf` or `AntiCsrfModule` in Web.config/applicationHost.config and the DLL in bin/;
  - scope IIS log review to the confirmed apps: POSTs to .aspx with 302/500 responses and unusually large cs-bytes (baseline per app);
  - .NET serialisation magic `AAEAAAD` in Base64 body content [659149ed49d822a8].
- **Cleanup:** rotate the machineKey and other secrets, and sweep the webroot for dropped .aspx files [659149ed49d822a8].

## Pattern B: loader fallback skips validation (CVE-2026-87268, CVE-2026-108398)
- When image mapping fails, .NET Framework 4 falls back to loading the assembly from memory, which skips the image-load checks that hardening hooks. VirtualBox hardening returned exactly the error that triggers this fallback for AnyCPU assemblies [372382395c6e6dd9].
- Clearing IMAGE_FILE_EXECUTABLE_IMAGE (0x0002) in the PE header makes the kernel image-map call reject the file. A logic error in .NET's own UMCI policy check then lets the fallback load it anyway, which bypasses code integrity on Windows 11 S Mode [372382395c6e6dd9].
- **Delivery** is a COM hijack under HKCU. It reached a VirtualBox VM process and WerSecureFault.exe running as PPL at the highest level, without admin. Full Protected Process resisted, because .NET runtime files lack page hashes [372382395c6e6dd9].
- **Audit steps:**
  1. List every validator in a load chain (kernel section creation, framework policy, hardening hooks).
  2. Find fallback paths taken on specific errors.
  3. Test the cases where validators disagree, e.g. flipped PE flags.
  4. Confirm the policy check runs on the fallback path too [372382395c6e6dd9].
  5. Test PP and PPL separately [372382395c6e6dd9].

## Variant hypotheses
- Other abandoned ASP.NET security modules that keep state in form fields or cookies [659149ed49d822a8].
- Other runtimes with in-memory fallback loading (e.g. Java, native Python extensions). Other protected processes that load HKCU-hijackable CLSIDs. Diff the October 2026 .NET patch: one source suggests it fixed UMCI but not protected-process loading [372382395c6e6dd9].

## Detection ideas
- .NET PE images loaded without the 0x0002 Characteristics bit. HKCU CLSID registrations pointing at assemblies loaded by PPL or VirtualBox processes. The CLR loading user-writable assemblies into protected processes (ETW CLR providers) [372382395c6e6dd9].

## Sources
- 659149ed49d822a8: https://thehackernews.com/2026/11/hackers-exploit-critical-aspnet-anti.html
- 372382395c6e6dd9: https://thehackernews.com/2026/11/google-researcher-shows-how-single-bit.html
