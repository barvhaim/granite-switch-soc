---
agent: hunter
version: 2
updated: '2026-11-05'
last_confirmed: '2026-11-05'
sources: 2
claims: 40
single_source_claims: 39
uncited_claims: 1
confidence: medium
from_proposal: 20261105-101235.json
---

# Linux kernel IPv4 TCP stack RCE and DoS via crafted packets (remote, unauthenticated)

## When it applies
- A remotely exploitable Linux kernel vulnerability in the IPv4 TCP accept path, triggered by crafted packets with IP options on SYN retransmissions. Example: CVE-2026-98432 (CVSS 9.8, use-after-free via Record Route or Timestamp IP options) [b84cad2a2e67203e].
- You see kernel crashes, memory corruption or unexpected privilege escalation on Linux servers with listening TCP ports.
- Active scanning for MPTCP-enabled endpoints targeting CVE-2026-98432, especially from residential proxies or Russian VPN infrastructure [63814847715665c7].
- Internet-facing systems running Debian-based distributions, Go 1.24+ applications, or Caddy web servers (MPTCP enabled by default) [63814847715665c7].

## Triage signals
- Kernel crash logs or memory-corruption panics on servers with IPv4 TCP listeners [b84cad2a2e67203e].
- Repeated SYN packets carrying IP options (IP header length > 5, IHL > 5) from external sources [b84cad2a2e67203e].
- Claims of working exploit PoC (e.g. Anthropic's unpublished model-generated root shell) against MPTCP-listener servers [b84cad2a2e67203e].
- Vendor severity ratings that change over time or disagree across distributions (e.g. Red Hat 5.9 → 9.8, Amazon Linux 8.1) [b84cad2a2e67203e].
- MPTCP connection attempts on port 443 (or other listening ports) that do not complete application-layer handshakes (e.g., no HTTP data sent after TLS negotiation) [63814847715665c7].
- Scanning traffic from residential proxy ranges or Russian VPN exit nodes, particularly targeting known MPTCP-capable endpoints [63814847715665c7].
- Multiple MPTCP SYN probes from the same source IP within short timeframes (reconnaissance pattern) [63814847715665c7].

## Investigation path
1. Check the vulnerable code path: for CVE-2026-98432, it is IPv4 TCP accept where IP options from the incoming SYN are passed to the new socket without a copy. Race condition on SYN retransmission with IP options leads to use-after-free [b84cad2a2e67203e].
2. Identify the trigger: any listening TCP port with SYN retransmission carrying IP options (Record Route or Timestamp), no authentication needed [b84cad2a2e67203e].
3. Review oss-security discussion and vendor advisories for bypass conditions: container-to-container traffic on the same host can bypass host input-hook nftables filters [b84cad2a2e67203e].
4. Map fixed kernel package versions per distro (RHSA errata, Ubuntu -proposed packages) and give uname -r comparison guidance [b84cad2a2e67203e].
5. Check exploit status via public PoC repos, CISA KEV, and vendor statements. Distinguish proof-of-trigger code from working code execution [b84cad2a2e67203e].
6. Capture trigger traffic: tcpdump/BPF for SYN packets with IHL > 5, count repeated SYN retransmits from the same source with options [b84cad2a2e67203e].
7. For patch verification, compare the running kernel (uname -r) with the fixed NVRA, and note that -proposed or work-in-progress versions are not deployed. A reboot is required [b84cad2a2e67203e].
8. Asset inventory for MPTCP exposure: identify all internet-facing systems with MPTCP enabled (check kernel parameter net.mptcp.enabled=1 via sysctl, and listening sockets via 'ss -Mlnp'). Cross-reference with listening services on common ports (443, 80, 8080). Prioritise systems running Go 1.24+ applications (MPTCP enabled by default), Caddy web servers, or Debian-based distributions [63814847715665c7].
9. Scan reconnaissance analysis: monitor for MPTCP connection attempts from residential proxy or VPN infrastructure, particularly sources that negotiate MPTCP but do not send application-layer data. Correlate with IP reputation and VPN/proxy attribution data [63814847715665c7].
10. Post-mitigation validation: after applying sysctl changes (net.mptcp.enabled=0), check running process start times against patch deployment timestamps to identify services that did not restart and remain bound to MPTCP sockets [63814847715665c7].

## Detection ideas
- nftables mitigation (vendor-published, Red Hat, Oct 30): drop inbound IPv4 TCP packets with IP header length > 5 at input hook priority -310. Blocks the trigger but not full exploitation. Breaks legitimate IPv4-options workloads. Input hook only, so forwarded and container traffic on the same host bypasses it [b84cad2a2e67203e].
```
table inet cve_2026_98432 {
    chain input {
        type filter hook input priority -310; policy accept;
        ip protocol tcp ip hdrlength > 5 counter drop
    }
}
```
- Suricata (reconstructed): alert on SYN with Record Route or Timestamp IP options to any listener. Expect benign noise from traceroute-like tools and some network appliances; tune to alert-only first [b84cad2a2e67203e].
```
alert tcp any any -> $HOME_NET any (msg:"HUNT IPv4 TCP SYN carrying Record Route option (CVE-2026-98432 trigger)"; flags:S,12; ipopts:rr; classtype:attempted-admin; sid:9000001; rev:1;)
alert tcp any any -> $HOME_NET any (msg:"HUNT IPv4 TCP SYN carrying Timestamp option (CVE-2026-98432 trigger)"; flags:S,12; ipopts:ts; classtype:attempted-admin; sid:9000002; rev:1;)
```
- Host-side hunt: tcpdump/BPF capture on listening ports for SYN packets with IHL > 5, e.g. 'tcp[tcpflags] & tcp-syn != 0 and (ip[0] & 0x0f) > 5', then count repeated SYN retransmits from the same source with options [b84cad2a2e67203e].
- Patch-state hunt: compare 'uname -r' (or the kernel package NVRA) across the fleet against fixed versions: RHEL 8 >= 4.18.0-553.182.1.el8_10, RHEL 9 >= 5.14.0-687.64.1.el9_8, RHEL 10 >= 6.12.0-211.72.1.el10_2, Ubuntu 22.04 >= 5.15.0-203.213 / 24.04 >= 6.8.0-149.149 / 26.04 >= 7.0.0-43.43 (proposed versions, not yet in release channel) [b84cad2a2e67203e].
- MPTCP scanning reconnaissance (Suricata, reconstructed from 63814847715665c7): detect MPTCP connections to port 443 (or other listening ports) without application-layer traffic. Requires Suricata with MPTCP decoding support. Will generate FPs from legitimate MPTCP connections that don't immediately send HTTP. Tune thresholds based on local baseline [63814847715665c7].
```suricata
alert tcp any any -> $HOME_NET 443 (msg:"Potential CVE-2026-98432 MPTCP Scanning Activity"; flow:to_server; tcp.mptcp; content:!"GET"; content:!"POST"; content:!"HTTP"; threshold:type both, track by_src, count 10, seconds 300; classtype:attempted-recon; sid:9000003; rev:1;)
```
- MPTCP exposure hunt (local command, from 63814847715665c7): identify if a system is potentially vulnerable by checking for MPTCP listeners and kernel MPTCP enablement [63814847715665c7].
```
# Hunt for systems with MPTCP listeners (local check)
sudo ss -Mlnp

# Check if MPTCP is enabled in kernel
sysctl net.mptcp.enabled
```
- KQL MPTCP scanning hunt (reconstructed from 63814847715665c7): hunt for inbound MPTCP connection attempts. Requires network flow logs with MPTCP capability, which most EDR products do not natively collect. High FP risk without proper baselining [63814847715665c7].
```kql
// Hunt for inbound MPTCP connection attempts (requires network flow logs with MPTCP capability)
DeviceNetworkEvents
| where ActionType == "InboundConnectionAccepted"
| where RemotePort == 443 or LocalPort == 443
| where AdditionalFields contains "mptcp" or AdditionalFields contains "MPTCP"
| where InitiatingProcessCommandLine !contains "GET" and InitiatingProcessCommandLine !contains "POST"
| summarize ConnectionCount=count(), UniqueSourceIPs=dcount(RemoteIP) by LocalIP, LocalPort, bin(TimeGenerated, 1h)
| where ConnectionCount > 5
| order by ConnectionCount desc
```
- Multi-stage MPTCP exposure hunt (heuristic, from 63814847715665c7): (1) Identify all internet-facing systems with MPTCP enabled (kernel parameter net.mptcp.enabled=1). (2) Cross-reference with listening services on common ports (443, 80, 8080, etc.). (3) Prioritise systems running Go 1.24+ applications, Caddy web servers, or Debian-based distributions. (4) Monitor for increased connection attempts from residential proxy ranges or VPN exit nodes (particularly Russian VPN providers). (5) Alert on MPTCP SYN packets that do not complete full application-layer handshakes. (6) Baseline normal MPTCP traffic volume and alert on deviations exceeding 3x standard deviation [63814847715665c7].

## Pitfalls
- When a network-reachable kernel bug is announced, first check whether the trigger is a packet property (here IP options in SYN) that you can match on the wire or in IPS, and write the rule before the patch is widely deployed [b84cad2a2e67203e].
- Vendor-supplied mitigations are often input-hook only. Always ask whether forwarded, container, or same-host traffic bypasses them before reporting a mitigation as covering a host [b84cad2a2e67203e].
- Severity scores disagree across vendors and change over time (Red Hat 5.9 to 9.8). Record the score date and source rather than a single number, and treat 'crash' vs 'RCE' wording as a difference in what is proven [b84cad2a2e67203e].
- Distinguish public proof-of-trigger code from working code execution. Here the public GitHub code only detects the race, and the working exploit was not published. Do not escalate severity based on claimed but unpublished exploits, but do monitor for leaks [b84cad2a2e67203e].
- For kernel patch verification, compare the running kernel (uname -r) with the fixed NVRA, and note that -proposed or work-in-progress versions are not deployed. A reboot is required, so a package install alone is not evidence of remediation [b84cad2a2e67203e].
- Check whether the IP options trigger would be legitimate on the network (traceroute, appliances) before blocking; tune alerts first [b84cad2a2e67203e].
- For protocol-specific vulnerabilities like MPTCP, detection requires packet capture or enhanced flow logs that most EDR products do not natively collect. Validate your data source capabilities before deploying detections [63814847715665c7].
- MPTCP is enabled by default in Debian-based distributions, Go 1.24+ applications, and Caddy servers. Internet-wide scans revealed 2.1M MPTCP-capable hosts vs expected 'rare' configuration—query CMDB for Go runtime versions and distribution types to understand real exposure [63814847715665c7].
- Sysctl changes for net.mptcp.enabled=0 only affect NEW sockets, not already-bound ones. Check running process start times against patch deployment to hunt for services that didn't restart post-mitigation [63814847715665c7].
- Residential proxy and Russian VPN usage for scanning is a strong indicator of threat actor activity vs security research. Correlate scanning source reputation with connection patterns to prioritise alerts, but never block on hosting/VPN type alone [63814847715665c7].
- When scanning behaviour avoids application-layer interaction (no HTTP requests sent to port 443), traditional web server logs will be blind to reconnaissance—detection must occur at network flow or packet capture layer [63814847715665c7].

## Sources
- b84cad2a2e67203e-hunter: https://thehackernews.com/2026/11/red-hat-patches-98-rated-linux-tcp-rce.html
- 63814847715665c7-hunter: https://infosec.exchange/@malwaretech.rss#a977b2fae5ac
