---
agent: hunter
version: 1
updated: '2026-12-15'
last_confirmed: '2026-12-15'
sources: 1
claims: 17
single_source_claims: 14
uncited_claims: 3
confidence: low
from_proposal: 20261205-163900.json
---

# Your network as a residential-proxy exit node (proxyware SDKs, BYOD)

## When it applies
- Free apps that bundle residential-proxy SDKs turn employee devices into rentable exit nodes. Example: 28 proxy services sold exits from six IPs in the White House ASN (AS2650), Oct–Nov 2026, linked to Infatica on Windows 11 [a268ea9382891c77].
- Risk: anyone can appear to come from your IPs, and some proxy services let renters probe the local network [a268ea9382891c77].

## How the author found it
- The researchers didn't start from internal logs. Proxy-tracking vendors (Layer3 Intel, Synthient, Spur) route traffic through proxy services and record which ASN each exit sits in. That showed 236 exits on 26 of 30 days, mostly between 5 PM and midnight [a268ea9382891c77].
- They then counted every proxy service able to exit through the ASN. 28 services points to SDK bundling rather than one compromised device [a268ea9382891c77].

## Investigation path
1. Look up your organisation's ASN and egress IPs in commercial proxy databases (Spur, Synthient, Layer3). It's the cheapest yes/no check [a268ea9382891c77].
2. If listed, map exit timestamps to internal NAT/DHCP to find the devices. The evening timing suggests personal devices [a268ea9382891c77].
3. On those devices, use DNS to proxy-provider domains (from a feed) and process/software inventory for proxyware or SDK hosts [a268ea9382891c77].
4. Check for local scanning (SMB, RDP) coming from those hosts [a268ea9382891c77].
5. Fix at onboarding: scan for proxy SDKs at NAC/device enrolment before network access [a268ea9382891c77].

## Detection ideas
- DNS hunt (reconstructed): load a proxy-provider domain feed as external data. Flag devices querying 2+ providers, or one provider persistently over several days [a268ea9382891c77].
  - What breaks it: IP-only control channels.
- Beacon shape (reconstructed): a single device connecting to the same external host across more than 10 distinct hours and at least 3 days, with an evening bias [a268ea9382891c77].
  - False positives: sync clients. Restrict to destinations in proxy ASN feeds.
- Process/software inventory for known proxyware names (reconstructed) [a268ea9382891c77].
  - What breaks it: an SDK running as a DLL inside a benign-looking app. Prefer the network signals.

## Pitfalls
- Infoblox reports that 65% of its customers query residential-proxy domains (one source). If your DNS shows zero, suspect a visibility gap before concluding you're clean [a268ea9382891c77].
- Hardcoded domain lists expire. Use maintained feeds [a268ea9382891c77].

## Sources
- a268ea9382891c77-hunter: https://krebsonsecurity.com/2026/11/want-to-rent-an-internet-address-at-the-white-house/
