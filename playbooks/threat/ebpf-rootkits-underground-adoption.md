---
agent: threat
version: 1
updated: '2026-12-15'
last_confirmed: '2026-12-15'
sources: 1
claims: 50
single_source_claims: 29
uncited_claims: 21
confidence: low
from_proposal: 20261121-175105.json
---

# eBPF rootkits: underground adoption and detection

## When it applies
- Linux server compromises where traditional rootkit indicators (kernel modules via lsmod) are absent but behavioral indicators (process hiding, network filtering, packet-triggered activation) persist.
- Underground forum posts or Pastebin snippets referencing eBPF, XDP, BPFDoor, Symbiote, TripleCross, or BPF verifier exploits.
- Investigations where tools like bpftool, XDP programs, or BPF socket filters appear in process telemetry or network configuration.
- Incident response on Linux production servers, container orchestration nodes, or Kubernetes control planes where legitimate eBPF tooling (Cilium, Falco, Tetragon) is deployed—distinguishing malicious from operational use is critical.

## Triage signals
- `bpf()` syscall invocations from processes outside expected eBPF tooling (Cilium, Falco, Tetragon, bpftrace, kubectl). [acc7a2d0e9799faa]
- eBPF programs attached to sensitive syscalls: `getdents64` (process hiding), `execve` (execution monitoring). Check with `bpftool prog list | grep -E 'getdents64|execve'`. [acc7a2d0e9799faa]
- XDP programs attached to network interfaces (`bpftool net list`) that do not correspond to expected security or monitoring tools. [acc7a2d0e9799faa]
- Orphaned BPF maps or links: `bpftool map list` and `bpftool link list` show entries without corresponding programs in `bpftool prog list`. LinkPro malware hides programs but leaves maps/links. [acc7a2d0e9799faa]
- TCP SYN packets with unusual window sizes deviating from standard values (not 64240, 65535, or other common values); BPFDoor and tutorial examples use specific window sizes as magic packet triggers. [acc7a2d0e9799faa]
- `kernel.unprivileged_bpf_disabled` sysctl set to 0 (allowing unprivileged BPF), or unexpected grants of `CAP_BPF` or `CAP_NET_ADMIN` capabilities. [acc7a2d0e9799faa]
- Underground forum posts or Pastebin content referencing BPFDoor, Symbiote, TripleCross, eBPF rootkits, XDP packet filtering, or BPF verifier CVEs. [acc7a2d0e9799faa]

## Investigation path
1. **When you suspect an eBPF rootkit, run the full bpftool suite: `bpftool prog list`, `bpftool map list`, `bpftool link list`, and `bpftool net list`.** Compare program list against map/link inventories. Orphaned maps or links (maps/links without corresponding programs) indicate hiding attempts like LinkPro. Cross-reference XDP programs on network interfaces (`bpftool net list`) with expected security/monitoring tools. [acc7a2d0e9799faa]

2. **Baseline legitimate eBPF usage before deploying detections.** Production Kubernetes environments with Cilium, Falco, Tetragon, bpftrace, or kubectl will trigger every generic bpf() syscall detection. Enumerate expected eBPF tooling per environment, document program types (BPF_PROG_TYPE_KPROBE, BPF_PROG_TYPE_TRACEPOINT, BPF_PROG_TYPE_XDP) and attachment points, then whitelist these in EDR/SIEM rules. [acc7a2d0e9799faa]

3. **Hunt for process hiding via getdents64 hooks.** Run `bpftool prog list | grep getdents64` to identify eBPF programs attached to the getdents64 syscall. This is the standard technique for hiding processes from `ps`, `top`, and directory listings. Cross-check against expected monitoring tools; any unexpected attachment is high-confidence rootkit behavior. [acc7a2d0e9799faa]

4. **Investigate XDP programs for traffic filtering.** Run `bpftool net list` to enumerate XDP programs attached to network interfaces. Pull the program bytecode with `bpftool prog dump xlated id <ID>` and look for packet filtering logic: dropping traffic from specific IPs (e.g., 43 IPs of antivirus vendors in the Duty Free forum tutorial), inspecting plaintext HTTP traffic, or recognizing magic packets. XDP programs operate before packets reach userspace, evading network-based detection. [acc7a2d0e9799faa]

5. **Detect and analyze magic packet activation.** Capture network traffic and baseline TCP window sizes, malformed TCP packets, and unusual ICMP/UDP patterns. BPFDoor used classic BPF socket filters to recognize specially crafted TCP, UDP, or ICMP packets; newer tutorials use XDP or TC (traffic control) hooks with similar triggers. When you see TCP SYN packets with outlier window sizes on production Linux hosts, correlate with bpftool program listings for BPF_PROG_TYPE_SOCKET_FILTER or XDP programs. [acc7a2d0e9799faa]

6. **Check for encrypted C2 and dynamic linker preloading.** BPFDoor and Symbiote use AES-256-GCM encrypted C2 traffic. Symbiote additionally uses LD_PRELOAD to inject malicious shared libraries into processes, intercepting setsockopt() calls to hide network traffic. When you identify an eBPF rootkit, audit `/etc/ld.so.preload` and LD_PRELOAD environment variables, and pull network telemetry for unusual AES-GCM encrypted sessions to non-standard ports. [acc7a2d0e9799faa]

7. **Correlate with BPF verifier exploit CVEs.** CVE-2017-16995 (BPF verifier sign extension flaw) is the most frequently reposted exploit in underground datasets. Newer unverified PoCs target kTLS and eBPF sockmaps for privilege escalation via /etc/passwd corruption. When investigating privilege escalation on Linux, query audit logs for `bpf()` syscalls from unprivileged contexts, and check kernel version against known BPF verifier CVEs. [acc7a2d0e9799faa]

8. **Pivot from underground tutorials to production malware families.** When you discover underground forum posts or Pastebin snippets referencing eBPF rootkits, immediately pull vendor threat intelligence for the families they cite (BPFDoor, Symbiote, TripleCross, LinkPro). Cross-reference tutorial techniques (getdents64 hooks, XDP filtering, magic packet triggers) against validated vendor reports to map tutorial claims to real TTPs. PwC reported on BPFDoor; Elastic Security Labs, Intezer, BlackBerry, and Synacktiv covered Symbiote, TripleCross, and related families. [acc7a2d0e9799faa]

9. **Investigate initial access vectors for production malware cases.** LinkPro compromise began with an exposed Jenkins server. BPFDoor and Symbiote cases often involve prior compromise or lateral movement. When you detect eBPF rootkit artifacts, trace initial access: exposed services, credential stuffing, phishing, or lateral movement from Windows to Linux environments. [acc7a2d0e9799faa]

10. **Audit sysctl and capability grants.** Check `kernel.unprivileged_bpf_disabled` sysctl value; if set to 0, unprivileged users can load BPF programs, enabling many exploit chains. Check for unexpected grants of `CAP_BPF` (load BPF programs) or `CAP_NET_ADMIN` (attach XDP programs) via `getcap` or process capability auditing. Restricting unprivileged BPF and tightening capability grants prevent many eBPF rootkit techniques from working. [acc7a2d0e9799faa]

## Detection ideas
- **bpf() syscall monitoring:** Alert on `bpf()` syscalls from processes outside expected eBPF tooling (Cilium, Falco, Tetragon, bpftrace, kubectl). Baseline legitimate usage per environment and whitelist known callers. Monitor for program types BPF_PROG_TYPE_KPROBE, BPF_PROG_TYPE_TRACEPOINT, BPF_PROG_TYPE_XDP from unexpected processes. [acc7a2d0e9799faa]
- **Sensitive syscall attachment:** Run periodic `bpftool prog list | grep -E 'getdents64|execve'` and alert on unexpected programs attached to these syscalls. getdents64 = process hiding; execve = execution monitoring. [acc7a2d0e9799faa]
- **XDP program enumeration:** Run `bpftool net list` to enumerate XDP programs on network interfaces. Alert on XDP programs that do not correspond to expected security/monitoring tools. [acc7a2d0e9799faa]
- **Orphaned BPF maps/links:** Compare `bpftool prog list` output with `bpftool map list` and `bpftool link list`. Alert when maps or links exist without corresponding programs—this indicates hiding techniques like LinkPro. [acc7a2d0e9799faa]
- **Magic packet detection:** Baseline TCP window sizes per service on production Linux hosts. Alert on TCP SYN packets with unusual window sizes that deviate from standard values (e.g., not 64240, 65535). Correlate with bpftool program listings for BPF_PROG_TYPE_SOCKET_FILTER or XDP programs. [acc7a2d0e9799faa]
- **Unprivileged BPF capability abuse:** Alert when `kernel.unprivileged_bpf_disabled` sysctl is set to 0, or when `CAP_BPF` or `CAP_NET_ADMIN` capabilities are granted to unexpected processes. [acc7a2d0e9799faa]

## Response checks
- Immediately set `kernel.unprivileged_bpf_disabled=1` via sysctl to prevent unprivileged BPF program loading.
- Audit and restrict `CAP_BPF` and `CAP_NET_ADMIN` capability grants; only grant to legitimate eBPF tooling.
- Remove malicious eBPF programs via `bpftool prog unload id <ID>`, detach XDP programs via `ip link set <interface> xdp off`, and delete orphaned maps/links.
- Audit `/etc/ld.so.preload` and LD_PRELOAD environment variables for malicious shared libraries (Symbiote TTP).
- Rotate credentials and keys on affected systems; eBPF rootkits enable deep system access including credential interception.
- Rebuild or reimage affected systems if rootkit persistence mechanisms are unclear; eBPF programs can be loaded from initramfs or early boot.
- Patch BPF verifier CVEs (CVE-2017-16995 and newer kTLS/sockmap PoCs) to close privilege escalation paths.
- Review initial access vectors: exposed services (Jenkins), credential reuse, phishing, lateral movement.
- Document and share eBPF rootkit indicators (program types, attachment points, syscall patterns) with the broader security community.

## Pitfalls
- **Legitimate eBPF tooling will trigger generic detections.** Production Kubernetes environments with Cilium, Falco, Tetragon will light up every bpf() syscall alert. Baseline expected tooling before deploying detections; absence of a baseline means unusable alert volume. [acc7a2d0e9799faa]
- **Orphaned maps/links are the strongest hiding indicator.** Traditional rootkit detection focuses on kernel modules (lsmod) or running processes; eBPF rootkits evade both. Always run the full bpftool suite (prog, map, link, net) and compare outputs. [acc7a2d0e9799faa]
- **Magic packet triggers are environment-specific.** TCP window sizes, malformed packets, and ICMP/UDP patterns vary by implementation. Baseline normal traffic per service before deploying magic packet detection; otherwise you'll alert on legitimate protocol negotiation. [acc7a2d0e9799faa]
- **Underground tutorials cite public research but modify techniques.** The Duty Free forum tutorial referenced BPFDoor and Symbiote by name but described XDP-based traffic filtering that differs from original BPFDoor's classic BPF socket filter. Treat tutorials as derivative implementations, not exact replicas. [acc7a2d0e9799faa]
- **BPF verifier exploit PoCs are often unverified or broken.** The kTLS/sockmap PoC claiming /etc/passwd corruption was unverified and compatibility claims were incorrect. When evaluating underground exploit code, test in isolated environments before assessing operational risk. [acc7a2d0e9799faa]
- **XDP programs execute before packets reach userspace.** Network-based IDS/IPS operating in userspace cannot inspect traffic filtered by XDP programs. Deploy kernel-level monitoring (eBPF-based EDR, Falco with eBPF probes) to observe XDP activity. [acc7a2d0e9799faa]

## Open questions
- What are the specific 43 IP addresses associated with antivirus vendors that the Duty Free forum tutorial describes blocking via XDP?
- What is the exact TCP window size value used as the magic packet trigger in the Duty Free forum tutorial?
- Has the kTLS/eBPF sockmap privilege escalation PoC been independently verified on any kernel version?
- What other underground forums beyond Duty Free are hosting eBPF rootkit tutorials?
- Are there commercial eBPF rootkit offerings in underground marketplaces yet, or only tutorials and open-source code?
- What is the actual exploit mechanism in the kTLS sockmap PoC that leads to page cache corruption?
- How does LinkPro hide its eBPF programs from `bpftool prog list` specifically—what kernel internals are manipulated?
- What percentage of Pastebin posts with XDP packet-processing code represent functional malware versus proof-of-concept experiments?

## Sources
- acc7a2d0e9799faa-threat: https://www.bleepingcomputer.com/news/security/ebpf-rootkits-why-underground-actors-are-taking-notice/