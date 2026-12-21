---
agent: hunter
version: 1
updated: '2026-11-04'
last_confirmed: '2026-11-04'
sources: 1
claims: 13
single_source_claims: 8
uncited_claims: 5
confidence: low
from_proposal: 20261103-160324.json
---

# TCP-option protocol visibility (Multipath TCP and similar)

## When it applies
- A news item or CVE names a transport protocol or TCP option (e.g. a Linux MPTCP CVE). Before chasing the CVE, ask whether you can even see the protocol on the wire [ab6c034f8492b0e3].
- You suspect sessions split across interfaces or addresses to reshape flows.

## Key facts
- MPTCP (RFC 8684) is TCP option kind 30 (0x1e). Subtypes: MP_CAPABLE, MP_JOIN, DSS, ADD_ADDR/REMOVE_ADDR. MP_CAPABLE is 12 bytes in the SYN and 20 bytes (0x14) in the third ACK when it carries both keys. MP_JOIN can be server-initiated, which breaks firewall assumptions [ab6c034f8492b0e3].
- Baseline: Apple iOS/iPadOS (17.0.0.0/8 services such as Siri and Music) is the main real-world user. MPTCP from servers, unexpected ASNs or non-mobile hosts is the anomaly. This baseline is anecdotal [ab6c034f8492b0e3].

## Investigation path
1. Confirm which sensors parse TCP options: Wireshark/tshark `mptcp` filter yes; Suricata `tcp.hdr` byte match yes (position-agnostic); Snort has no option keyword; Zeek needs an explicit `tcp_option` handler and doesn't log options by default [ab6c034f8492b0e3].
2. Sample PCAPs and filter `mptcp` (or `tcp.option_kind == 30`).
3. Behavioural hunt: one logical session (same MPTCP token) with several source IPs, or server-initiated MP_JOIN.

## Detection ideas
- Zeek: `event tcp_option(c, is_orig, opt, optlen) { if (opt == 30) … }`. Write to a custom log with c$uid and is_orig so it joins conn.log. You can also filter on optlen [ab6c034f8492b0e3].
- Suricata (reconstructed, test on PCAP first): `tcp.hdr; content:"|1e 14 00|"` / `"|1e 14 01|"` for third-ACK MP_CAPABLE v0/v1. Add a SYN variant with length 0x0c. It misses subflows that carry only MP_JOIN or DSS, and the bytes can match elsewhere in the header [ab6c034f8492b0e3].
- tcpdump `tcp[12] > 0xd0` (data offset over 13 words) only finds options-heavy headers. It's a candidate filter, not an MPTCP check [ab6c034f8492b0e3].

## Pitfalls
- Anchor on option kind, not header length.
- Confirm which packet carries the signature (SYN vs third ACK).
- The post's RFC label is mistyped (8694 vs 8684). Verify citations [ab6c034f8492b0e3].

## Sources
- ab6c034f8492b0e3-hunter: https://isc.sans.edu/diary/rss/33482
