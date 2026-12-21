---
agent: hunter
version: 1
updated: '2026-12-15'
last_confirmed: '2026-12-15'
sources: 1
claims: 25
single_source_claims: 25
uncited_claims: 0
confidence: low
from_proposal: 20261205-215537.json
---

# Device-code OAuth phishing against Microsoft 365 (SkyW4lker, Gabagool-family kits)

## When it applies
- Victims authorise an attacker-initiated device-code session on the real Microsoft login page. No password is harvested; the attacker receives tokens [6e3b4aa0b3121326].
- Delivery is business-themed email with password-protected PDF/DOCX/XLSX (password in the body) to defeat sandboxing. Embedded links pass through CAPTCHA (Cloudflare Turnstile or self-hosted) and legitimate redirectors (Google Sites, Miro, Zoom) [6e3b4aa0b3121326].
- You are researching a kit from sandbox data, or hunting for exposure in your tenant [6e3b4aa0b3121326].

## Triage signals
- Successful Entra sign-in with authenticationProtocol = deviceCode by a user who never uses Azure CLI, PowerShell or device enrolment [6e3b4aa0b3121326].
- Proxy hits to kit backends: `/session_public.php?action=start` then repeated `action=poll`, `client_geo.js`, `endpoint.js` → `/accounts.php`, `url_helper.js`, `confirm_visit.php`, and an admin panel at `/admin/index.php` [6e3b4aa0b3121326].
- Browser calls to IP geolocation APIs (ip-api.com, ipapi.co, ipwho.is) from a phishing page [6e3b4aa0b3121326].
- Post-compromise: MailItemsAccessed from new IPs, new inbox or forwarding rules, new OAuth grants within the session window [6e3b4aa0b3121326].

## Investigation path (research: kit-centric)
1. **Scale via sandbox corpus:** query the sandbox database (ANY.RUN TI Lookup or equivalent) for analyses involving the Microsoft device-code page (`microsoft.com/devicelogin` / `login.microsoftonline.com/common/oauth2/deviceauth`). The researchers found 618 analyses from June to October 2026 [6e3b4aa0b3121326].
2. **Interactive detonation:** step through the chain manually: open the document with the password from the email, solve the CAPTCHA, follow the redirects, and reach the device-code page with the attacker-generated code. Automated sandboxes stall at the password and CAPTCHA gates [6e3b4aa0b3121326].
3. **Extract backend endpoints and JS modules** from the network capture: the session start/poll PHP, geolocation module, auth-monitoring module and visit confirmation. Map what each one sends (IP, geo, browser, email, MFA status) [6e3b4aa0b3121326].
4. **Compare components against known kits.** SkyW4lker shares client_geo.js, url_helper.js, endpoint.js, confirm_visit.php and self-hosted CAPTCHA with Gabagool, which gives high confidence in a common developer [6e3b4aa0b3121326].
5. **Pivot on the endpoint signature** (`/session_public.php` + `action=poll`) across sandbox and URL datasets to map infrastructure, sectors and regions [6e3b4aa0b3121326].
6. **Admin panel artifacts** reveal operator features: Telegram MFA, visitor stats, link generation, live notifications [6e3b4aa0b3121326].

## Investigation path (tenant exposure)
1. List all successful deviceCode sign-ins over 30–90 days. Baseline the legitimate users and apps (Azure CLI, PowerShell modules, Teams Rooms/enrolment) [6e3b4aa0b3121326].
2. For outliers, check the preceding inbound mail: attachment present, password hint in the body, business subject [6e3b4aa0b3121326].
3. Check proxy/DNS for the kit endpoints and redirector services in the same window [6e3b4aa0b3121326].
4. Scope the post-auth session: mailbox access, inbox and forwarding rules, OAuth consent, file access. Revoke refresh tokens and sessions [6e3b4aa0b3121326].

## Detection ideas
- **Device-code sign-in outliers (KQL, rewritten).** The card used `prev()` without ordering, so its output is meaningless; this version doesn't. Cheap, one table, easy yes/no [6e3b4aa0b3121326].
```kql
let known = SigninLogs | where TimeGenerated between (ago(90d)..ago(1d))
  | where AuthenticationProtocol == "deviceCode" and ResultType == "0" | distinct UserPrincipalName;
SigninLogs | where TimeGenerated > ago(1d)
| where AuthenticationProtocol == "deviceCode" and ResultType == "0"
| where UserPrincipalName !in (known)
| project TimeGenerated, UserPrincipalName, IPAddress, Location, AppDisplayName, ResourceDisplayName, RiskLevelDuringSignIn
```
- **Email → device-code within 2 h (KQL, from card):** join EmailEvents (inbound, attachment, business subject) to deviceCode sign-ins by recipient within 2 h. Email body text isn't in EmailEvents, so the card's password-hint filter needs a different source (e.g. MDO content or a mail-gateway export) [6e3b4aa0b3121326].
- **Kit polling (Suricata/proxy):** URI contains `session_public.php` and `action=poll`, repeated at short intervals. More resilient variant: any client polling one PHP endpoint with `action=` every few seconds for more than 1 min after visiting a page that loaded a geo-IP API [6e3b4aa0b3121326].
- **Prevention:** a Conditional Access authentication-flows policy that blocks device code flow except for named users and devices removes most of this risk. This is my recommendation; the card asks how effective CA is [6e3b4aa0b3121326].

## Pitfalls
- Device-code flow is legitimate for CLIs and shared devices. Alerting without a baseline drowns you [6e3b4aa0b3121326].
- Password-protected attachments defeat automated detonation. Research requires interactive analysis [6e3b4aa0b3121326].
- Endpoint paths and JS filenames are enrichment and retro-hunt pivots, not durable blocks. They change between kit versions [6e3b4aa0b3121326].
- Single source (an ANY.RUN post) for the kit details, so treat the Gabagool linkage as a lead [6e3b4aa0b3121326].

## Sources
- 6e3b4aa0b3121326-hunter: https://medium.com/@anyrun/skyw4lker-phishkit-overview-65099bcb0c7c?source=rss------malware-5
