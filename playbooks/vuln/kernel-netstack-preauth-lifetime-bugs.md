---
agent: vuln
version: 2
updated: '2026-12-15'
last_confirmed: '2026-12-15'
sources: 2
claims: 34
single_source_claims: 26
uncited_claims: 8
confidence: medium
from_proposal: 20261206-033049.json
---

# Kernel network stack: pre-auth packet-parsing bugs (lifetime races, offset truncation)

## When it applies
- An advisory describes a remote, unauthenticated kernel bug triggered by crafted packets sent to any listening port. Typical triggers are IP options, TCP options, or SYN/SYN-ACK retransmit timing.
- An advisory describes a stateful firewall (netfilter/conntrack) bypass triggered by fragmented or extension-header-heavy IPv6 packets. [dcfb10888b4cb3bf]
- A vendor score is high (9.x) but there's no public root cause, or vendors disagree on severity.
- Someone claims a working remote root exploit (an AI lab, a vendor, a researcher) and no code has been published.

## Triage signals
- Trigger needs only packet header fields such as IPv4 Record Route or Timestamp options (IHL > 5). That means the bug is pre-auth, scannable and easy to filter. [b84cad2a2e67203e-vuln]
- The root cause is described as state passed from a request socket to a child socket "without being copied", plus a race with a retransmit on another CPU. That is the classic shape of a UAF caused by unclear ownership. [b84cad2a2e67203e-vuln]
- Vendor CVSS differs widely (Red Hat/Linux CNA 9.8 vs Amazon 8.1). The gap usually comes from whether the vendor assumes code execution or only a crash. [b84cad2a2e67203e-vuln]
- A "one-line fix" in a parser plus "long chains of extension headers" usually means a narrow integer type was widened. Expect a truncation or wrap bug, not a memory-safety bug. [dcfb10888b4cb3bf]

## Investigation path (lifetime / UAF)
1. Find the upstream fix commit. Read the advisory text and the CNA record, then the stable-tree commit, to get the function and the object (e.g. ip_options on the request sock). The card's post did not name the commit, so this is the first gap to close. [b84cad2a2e67203e-vuln]
2. Model the lifetime. Where is per-request state (IP options, TCP options, saved SYN, MD5/AO keys) allocated? Is it copied or only referenced when the child socket is created in the accept path? Which paths free it: SYN retransmit, request-sock timeout, or reqsk replacement? Check which RCU or refcount protects readers. [b84cad2a2e67203e-vuln]
3. Hunt for variants:
   - Neighbouring request-sock code: the IPv6 equivalents (the advisory said IPv6 was "not affected on main path", so check the side paths), SYN cookies, the MPTCP subflow request path, and TCP Fast Open.
   - Any other per-request blob handed to the child socket by pointer. [b84cad2a2e67203e-vuln]
4. Check whether proposed workarounds actually remove the vulnerable code. Disabling MPTCP was circulated, but the bug sits in the core IPv4 TCP path, so that workaround does not help. [b84cad2a2e67203e-vuln]
5. Check the coverage limits of interim filters:
   - An nftables `ip hdrlength > 5` drop on input covers only host-ingress traffic. It does not cover container-to-container traffic on the same host.
   - It may break legitimate traffic that uses IP options.
   - It is unclear whether it covers fragments or options in a SYN-ACK. [b84cad2a2e67203e-vuln]
6. Track patches per distro. Ubuntu fixes land in the -proposed pocket first. Cloud, FIPS and real-time kernel flavours lag behind, and some old LTS releases may get no fix. Compare `uname -r` with the fixed version for each flavour. [b84cad2a2e67203e-vuln]

## Investigation path (offset/position width truncation, e.g. CVE-2026-139281)
Root cause in one sentence: in net/ipv6/netfilter/nf_conntrack_reasm.c, a variable that tracks a header field's position was 8 bits wide. With more than 255 bytes of extension headers it wraps, reassembly patches the wrong byte, and conntrack records the wrong destination port. [dcfb10888b4cb3bf]
1. Compare each offset/position variable's width with the protocol maximum. IPv6 extension-header chains can be arbitrarily long, so any u8 or unsigned char position is suspect. Grep net/ for `u8 .*off`, `u8 .*pos`, `unsigned char .*pos` and check whether fragmentation, extension headers or option chains can push the value past 255. [dcfb10888b4cb3bf]
2. Trace the wrap to the trust decision. Which byte gets written or read at the truncated offset, and does conntrack record fields before reassembly or validation finishes? A divergence between recorded state and the actual delivery target is the security bug. [dcfb10888b4cb3bf]
3. Build a two-fragment PoC whose conntrack entry says one port (UDP 53) while the payload is delivered to another (UDP 9999). Confirm at the trust boundary: does the traffic reach the blocked service? Seeing the variable overflow is not enough. [dcfb10888b4cb3bf]
4. Date the bug with git blame or log on the vulnerable line. This one dates to the conntrack reassembly code in 2.6.15 (Jan 2006). An old origin means every downstream kernel fork is in scope. [dcfb10888b4cb3bf]
5. Hunt for variants in sibling parsers: IPv4 defrag, nf_defrag_ipv6, IPv6 options parsing in the core stack (non-netfilter), and other conntrack helpers that cache header offsets. [dcfb10888b4cb3bf]
6. Scope the impact by deployment. It matters most where host netfilter is the only filter, and less behind appliances that do their own reassembly. [dcfb10888b4cb3bf]

## Detection ideas
- Network IDS: alert on TCP SYNs that carry IPv4 options (Suricata `ipopts:rr` / `ipopts:ts` with `ip_proto:6`). Legitimate use of these options is rare, so the alerts are a high-signal source for spotting scanning. [b84cad2a2e67203e-vuln]
- Host: add counters on an nft rule that matches IHL > 5. A rising count shows probing even after the host is patched. [b84cad2a2e67203e-vuln]
- A proof-only trigger that "detects freed-memory echo in SYN-ACK" implies the bug leaks memory into responses. Look for anomalous option bytes in SYN-ACKs. [b84cad2a2e67203e-vuln]
- Conntrack bypass: for the same source, look for a conntrack entry to an allowed port X, a socket (ss/netstat) established on a blocked port Y, and a pcap of IPv6 fragments carrying long extension-header chains. All three together confirm a real bypass. [dcfb10888b4cb3bf]

## Pitfalls
- Do not count a claimed root exploit, even one with timings (e.g. 48-minute KASLR leak, 5 minutes to root), as confirmed until code exists or someone reproduces it independently. Track three separate states: claimed, proof-only trigger, and reproduced RCE. [b84cad2a2e67203e-vuln]
- Don't reason from the headline CVSS number. Read the vector and the stated impact. [b84cad2a2e67203e-vuln]
- Check whether the KEV/"not exploited" status is current. The card cited a KEV snapshot dated before the post. [b84cad2a2e67203e-vuln]
- A public patch can sit for months before a CVE is assigned (Aug 22 patch, CVE in Dec). Watch netdev/netfilter-devel for security fixes before CVE feeds pick them up. [dcfb10888b4cb3bf]
- The fix carried a "Codex:gpt-5" trailer. Its role (finding, fixing or verifying) is not stated, so don't count it as AI discovery. [dcfb10888b4cb3bf]

## Sources
- b84cad2a2e67203e-vuln: https://thehackernews.com/2026/11/red-hat-patches-98-rated-linux-tcp-rce.html (CVE-2026-98432, IPv4 SYN IP-options UAF)
- dcfb10888b4cb3bf: https://thehackernews.com/2026/12/critical-21-year-old-linux-kernel-flaw.html (CVE-2026-139281, netfilter IPv6 reassembly u8 position overflow, conntrack bypass)
