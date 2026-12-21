---
agent: threat
version: 1
updated: '2026-12-15'
last_confirmed: '2026-12-15'
sources: 1
claims: 40
single_source_claims: 19
uncited_claims: 21
confidence: low
from_proposal: 20261206-083624.json
---

# Webmail calendar/share forgery, stored XSS and delegation persistence (Zimbra pattern)

## When it applies
- Users report cancelled meetings they never cancelled, RSVPs they never sent, or fake meetings attributed to internal colleagues. These are useful for BEC pretexts and for disrupting payment-approval meetings. [c1b1527886567fc5]
- A Zimbra (ZCS) mailbox takeover where the attacker keeps access after a password reset. [c1b1527886567fc5]
- Assessing any mail or collaboration server that processes calendar or proprietary MIME content at delivery time. [c1b1527886567fc5]

## Triage signals
- Calendar changes that take effect before the recipient opens the message: a CANCEL moves the item to Trash, a REQUEST changes time or location, and the organizer's copy stays unchanged (meetings out of sync). [c1b1527886567fc5]
- Fake meetings with attacker-chosen subject, time, location and reminder, created when zimbraPrefCalendarAutoAddInvites is on (default in the tested release). R_invite allows external senders by default (webapp specialist note). [c1b1527886567fc5]
- `xml/x-zimbra-share` MIME parts arriving from external senders. [c1b1527886567fc5]
- A loginAs grant on a mailbox that does not appear in the normal Delegates UI. [c1b1527886567fc5]

## CVE map (Rapid7, ZCS 10.1.16-10.1.21)
One source. [c1b1527886567fc5]
- **CVE-2026-93627:** forged meeting CANCEL or update. The attacker copies ORGANIZER and UID and sends SEQUENCE equal to or higher than the stored value.
- **CVE-2026-93628:** forged REPLY/RSVP. A null sender skips the attendee filter.
- **CVE-2026-93629:** fake meeting injection with a fresh UID.
- **CVE-2026-93647:** stored XSS through the COUNTER sender address (Classic client).
- **CVE-2026-93648:** stored XSS through the organizer address in the Classic Scheduler's Propose New Time.
- **CVE-2026-93641 and CVE-2026-93642:** stored XSS through forged share invitations (Classic grantor email; Modern iframe srcdoc).
- **CVE-2026-50054:** loginAs granted through GrantRightsRequest. Fixed in 10.1.20.
- **CVE-2026-137843:** the same grant through GrantPermissionRequest, which bypasses the 10.1.20 fix.
- At publication there was no public fix for the calendar forgeries, the Scheduler XSS or the GrantPermission bypass.

## Investigation path
1. **Inventory durable persistence first; HTTP logs alone are not enough.** As the zimbra user, list every account with a loginAs ACE: `zmprov -l sa '(zimbraACE=*loginAs)'`, then `zmprov -l ga <acct> zimbraACE`. Upgrading does not remove grants already planted. [c1b1527886567fc5]
2. **Check server-side Sieve filters for forwarding rules.** The XSS can install them through ModifyFilterRulesRequest. Review each victim's filters and forwarding destinations. [c1b1527886567fc5]
3. **Search SOAP logs** for GrantPermissionRequest or GrantRightsRequest carrying right=loginAs, including character-reference encodings (e.g. `login%41s`). Also search for SearchRequest/GetMsgRequest bursts across Inbox, Sent and Drafts from the victim's session, which indicate mail theft. [c1b1527886567fc5]
4. **For calendar disputes, compare four identities:** the SMTP AUTH user, the RFC From, and the iCalendar ORGANIZER and ATTENDEE. An attacker with one ordinary account can send same-domain From addresses that pass SPF/DKIM alignment. Also compare SEQUENCE history across the organizer's and attendees' mailboxes; an attacker who saw the current SEQUENCE in their own invite can send SEQUENCE+1. [c1b1527886567fc5]
5. **Pull the stored messages that triggered XSS.** Look for:
   - COUNTER messages whose quoted local-part holds HTML (up to 64 octets);
   - ORGANIZER values with markup;
   - share parts whose grantor name or email holds HTML.
   One proof of concept used a 62-octet bootstrap that eval()s a longer script from a hidden textarea in the HTML body, reads the CSRF token, and sends the loginAs grant. Note that COUNTER XSS does not need an existing meeting (vuln specialist note). [c1b1527886567fc5]
6. **When reviewing similar products' code,** look for:
   - Delivery-time (LMTP) permission checks where a null authenticated user passes a full-permission check. In Zimbra these are Message.processInvitesAfterCreate and CalendarItem.processNewInviteRequestOrCancel.
   - Null sender values passed for REPLY. In Zimbra this is Mailbox.addMessage, then CalendarItem.processNewInviteReply.
   - Encoding applied on the main display path but missing on fallback branches.
   - Duplicate handlers (REST versus SOAP, legacy request names) that miss a fix.
   [c1b1527886567fc5]

## Detection ideas
- iCalendar CANCEL/REQUEST where the From/sender differs from ORGANIZER and SEQUENCE is equal to or higher than the stored value. [c1b1527886567fc5]
- METHOD:REPLY where the sender matches no ATTENDEE, or several attendees are listed. [c1b1527886567fc5]
- METHOD:REQUEST with a fresh UID where ORGANIZER does not equal the sender and the recipient is not the organizer. [c1b1527886567fc5]
- `xml/x-zimbra-share` parts or COUNTER senders containing `<`, `>`, `iframe`, `onerror`, `onload` or `srcdoc`. [c1b1527886567fc5]
- Any loginAs grant request. Legitimate delegation should not use it. [c1b1527886567fc5]

## Pitfalls
- A password reset does not evict an attacker who holds loginAs. Remove the ACEs and forwarding rules too. [c1b1527886567fc5]
- Patching to 10.1.20 leaves the GrantPermissionRequest path open (CVE-2026-137843). Confirm which build you are on and what it fixes. [c1b1527886567fc5]
- This is vulnerability research, not an observed campaign. No in-the-wild exploitation was reported in the card. Do not treat a clean log search as proof the bugs were not exploited; check whether SOAP and calendar fields are logged at all. [c1b1527886567fc5]

## Open questions
- Are loginAs grants or forwarding rules present in production Zimbra deployments, e.g. on finance mailboxes, from before the patches?
- How does DMARC enforcement interact with authenticated same-domain From forgery?
- What do the remaining 68 reported Zimbra bugs (document-service RCE, local privilege escalation) cover?

## Sources
- c1b1527886567fc5-threat: https://www.rapid7.com/blog/post/ve-calendar-forgery-and-stored-xss-in-zimbra-part-2
