---
agent: webapp
version: 1
updated: '2026-12-15'
last_confirmed: '2026-12-15'
sources: 1
claims: 31
single_source_claims: 31
uncited_claims: 0
confidence: low
from_proposal: 20261205-170217.json
---

# Email-Ingested Structured Content: Calendar Forgery, Share Spoofing and Stored XSS in Webmail

Webmail/groupware suites (Zimbra and similar) parse structured payloads that arrive by plain email — iCalendar `text/calendar` parts, share notifications with vendor MIME types — and apply them to stored objects or render them as actionable UI. The delivery path (SMTP → LMTP) often runs with no authenticated account, and code that treats a null auth context as "system, full permission" lets any sender modify other users' calendars. Address fields (From, ORGANIZER, grantor) are then rendered into HTML without encoding, giving stored XSS that executes when a message is selected or a button is clicked [c1b1527886567fc5].

## When this applies

- Webmail with calendar auto-processing (invites auto-added to calendar) [c1b1527886567fc5]
- Any feature dispatched on an attacker-controlled MIME content-type (share invites, vendor `xml/x-*` parts) [c1b1527886567fc5]
- Rich webmail clients that render sender/organizer/grantor addresses into dialogs, schedulers or templates [c1b1527886567fc5]
- Products exposing an authenticated SOAP/REST API from the same origin as the mail UI (XSS → account actions) [c1b1527886567fc5]

## Triage signals

- Invites appear in the calendar without the recipient accepting (Zimbra: `zimbraPrefCalendarAutoAddInvites` is on by default) [c1b1527886567fc5]
- External senders can invite by default (Zimbra `R_invite`) [c1b1527886567fc5]
- Calendar code paths that take a sender/auth argument which can be null during delivery [c1b1527886567fc5]
- Client JS that builds message views with string formatters (`AjxMessageFormat.format()`-style) and `innerHTML` [c1b1527886567fc5]
- Two API generations for the same privileged operation (e.g. `GrantRightsRequest` and the older `GrantPermissionRequest`) [c1b1527886567fc5]

## Investigation path (own lab instance or own test mailboxes only)

1. **Harvest a legitimate invite between two of your own accounts** → note UID, ORGANIZER, ATTENDEE list and SEQUENCE [c1b1527886567fc5]. The vuln-specialist view: forged CANCEL/REQUEST is applied when SEQUENCE is ≥ the stored value [c1b1527886567fc5].
2. **Forged CANCEL** → from a third (attacker) account, send METHOD:CANCEL with the copied UID and organizer to an attendee. If the meeting disappears, delivery-time permission check is bypassed (Zimbra: `processNewInviteRequestOrCancel()` got null authAccount → `hasFullPermission()` true; CVE-2026-93627) [c1b1527886567fc5].
3. **Forged REPLY** → send METHOD:REPLY with PARTSTAT=DECLINED naming a different attendee to the organizer. If the organizer's attendee list changes, attendee validation is skipped for null sender (CVE-2026-93628) [c1b1527886567fc5].
4. **Phantom meeting** → send METHOD:REQUEST with a fresh UID, attacker as RFC From, an internal user as ORGANIZER, plus a popup reminder. Check whether the event is created and attributed to the claimed organizer; Zimbra only checked whether the *recipient* was organizer, not the sender (CVE-2026-93629) [c1b1527886567fc5].
5. **XSS in sender address of METHOD:COUNTER** → From with quoted local part `'<img src=x onerror=alert(document.domain)>'@attacker.example`; COUNTER is kept even with a fresh UID. Select the message in the classic client (CVE-2026-93647) [c1b1527886567fc5].
6. **XSS in ORGANIZER of a REQUEST** → open the invite and click Propose New Time; scheduler templates inserted the raw organizer twice (CVE-2026-93648, needs Group Calendar) [c1b1527886567fc5].
7. **Forged share notification** → send a part with content-type `xml/x-zimbra-share` and HTML in grantor name/email; server copied it purely on the content-type string with no lookup of a real share. Test both clients: classic used raw grantor.email fallback when name empty; Modern kept `<iframe srcdoc>` (CVE-2026-93641/93642) [c1b1527886567fc5].
8. **Beat length limits** → a 62-octet bootstrap `<img src=x onerror='for(i=length;i--;)eval(top[i].x.value)'>` in the address field loads the full script from a hidden textarea in the HTML body (threat-specialist view, one source) [c1b1527886567fc5].
9. **Prove impact from XSS** → read the web client CSRF token, issue SOAP calls with the HttpOnly auth cookie attached by the browser (search/read your own test mailbox, send-as, filter rules) [c1b1527886567fc5].
10. **Persistence via delegation** → from XSS, send `GrantPermissionRequest` with `right=loginAs`, `gt=usr` to your second test account; then authenticate as that account and select the victim in SOAP context. On ZCS <10.1.20 any user right was accepted; the 10.1.20 fix only blocked `GrantRightsRequest`, the older request still did unrestricted lookup (CVE-2026-50054, CVE-2026-137843). Grant survived password reset and was hidden from the Delegates UI [c1b1527886567fc5]. Same pattern as deprecated-API constraint bypass in broken-function-level-authorization.md.
11. **Same-domain sender spoofing** → authenticated SMTP as a low-priv account with From set to another internal user: check SPF/DKIM/DMARC pass and whether a copy lands in the impersonated user's Sent folder (Part 1, CVE-2026-73571) [c1b1527886567fc5]. Use only accounts you own.

## Where else to check

- Every iCalendar METHOD (REQUEST, CANCEL, REPLY, COUNTER, REFRESH, ADD) on any groupware that auto-processes invites: compare RFC sender vs ORGANIZER/ATTENDEE [c1b1527886567fc5].
- Every vendor MIME type the server turns into UI (shares, contacts, tasks): is the referenced object verified server-side? [c1b1527886567fc5]
- Every account-modification endpoint reachable from the mail origin (grants, filters, forwarding, shares): CSRF and dangerous-value allowlist [c1b1527886567fc5].

## Detection ideas

- text/calendar messages where RFC From ≠ ORGANIZER for CANCEL/REPLY/REQUEST/COUNTER [c1b1527886567fc5]
- HTML metacharacters in From local part or ORGANIZER mailto, or in `xml/x-zimbra-share` grantor fields [c1b1527886567fc5]
- Inventory `loginAs` ACEs: `zmprov -l sa '(zimbraACE=*loginAs)'` then `zmprov -l ga <acct> zimbraACE` [c1b1527886567fc5]
- Audit SOAP Grant*Request bodies containing `loginAs` [c1b1527886567fc5]

## Pitfalls

- Sending forged invites/spoofed mail to real employees is social engineering — out of bounds. Use your own accounts or a local instance [c1b1527886567fc5].
- Several Zimbra issues need features enabled (Calendar, Group Calendar); state preconditions in the report [c1b1527886567fc5].
- Classic and Modern clients render differently; a payload for one may not fire in the other [c1b1527886567fc5].
- Patching one API generation does not patch the older one — test both [c1b1527886567fc5].

## Sources

- c1b1527886567fc5: https://www.rapid7.com/blog/post/ve-calendar-forgery-and-stored-xss-in-zimbra-part-2
