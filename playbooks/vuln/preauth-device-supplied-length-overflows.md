---
agent: vuln
version: 1
updated: '2026-12-15'
last_confirmed: '2026-12-15'
sources: 2
claims: 19
single_source_claims: 15
uncited_claims: 1
confidence: medium
from_proposal: 20261205-221011.json
---

# Pre-auth overflows from device- or network-supplied lengths (firmware and kernel enumeration)

## When it applies
- Code that runs before any login or user action and parses lengths the attacker controls:
  - UEFI network boot (EDK II NetworkPkg PXE/DHCP/TFTP/ICMP) [8fa00f315dca2190]
  - kernel USB/SCSI/ATA device enumeration and feature negotiation. [60f5397ddda86f7e]

## Known cases
- **CVE-2026-97631, EDK II PXE.** A length miscalculation dating from 2008 overflows a fixed buffer when the driver handles an *oversized ICMP error message* during network boot. The bug was not in the DHCP/TFTP parsing. The PoC repaired the corrupted memory to avoid a crash, then patched the firmware's signature checks to boot an unsigned OS with Secure Boot still on. [8fa00f315dca2190]
- **CVE-2026-98232, USB2Shell.** The Linux SCSI core's Command Duration Limits (CDL) handling, added in 6.5, copies data from the device into a stack buffer using a length the device supplies. This gives a 64-byte stack read and a single-byte stack write. On Debian 6.12.22 a Cynthion programmable USB device turned that into a KASLR defeat, fake kernel structures, arbitrary write, and a root command on unplug. The exploit is probabilistic but does not crash, so it can be retried. [60f5397ddda86f7e]

## How they were found
- Google found the PXE bug with an automated Gemini review pipeline that cross-checked findings, filtered duplicates and checked reachability. Anthropic found it independently with Claude from source code alone. [8fa00f315dca2190]
- USB2Shell was first flagged by Google's Sashiko AI code review, then independently found and exploited by Drivesec. [60f5397ddda86f7e]
- Lesson: fuzzers rarely reach narrow boot windows or exotic device features. Point source review (human or LLM) plus a reachability filter at old, stable parsing code. [8fa00f315dca2190, 60f5397ddda86f7e]

## Investigation path
1. **Choose code with no owner or no recent review.** NetworkPkg had no maintainer from mid-2023 and had already produced nine PixieFail bugs. Check TianoCore's maintainer status before you audit. [8fa00f315dca2190]
2. **Cover every packet type, not just the obvious protocols.** Include ICMP/ICMPv6 error handlers, which quote attacker packets inside them. [8fa00f315dca2190]
3. **For kernel enumeration, list each device-reported capability** the probe path parses: CDL, write cache, security, power management. Grep for memcpy or copy calls whose size comes from the device descriptor or response rather than a constant. [60f5397ddda86f7e]
4. **Don't dismiss small primitives.** Map the stack slots next to a 1-byte write (pointers, sizes, indexes) and check whether a read primitive can defeat KASLR. [60f5397ddda86f7e]
5. **Prove exploitability.** Build a lab PoC: an emulated or programmable USB device, or a rogue PXE/ICMP responder on an isolated network. Show that the corruption can be repaired after the overflow so the target doesn't crash, then show what primitive is left. [8fa00f315dca2190, 60f5397ddda86f7e]
6. **Check mitigations per build.** Android builds with compiler hardening blocked the write step but still leaked memory. [60f5397ddda86f7e]
7. **Scope the fixes.** An upstream merge does not mean the firmware is fixed; check vendor BIOS bulletins per model (HPE, Supermicro, etc.). Distro kernel backports also diverge from upstream version ranges. [8fa00f315dca2190, 60f5397ddda86f7e]

## Detection and mitigation ideas
- Turn off PXE where it isn't needed and isolate provisioning networks. Filter oversized ICMP errors on those segments, but don't block all ICMP, which breaks Path MTU Discovery. [8fa00f315dca2190]
- Use USB device allowlisting for kiosks, terminals, vehicles and EV chargers, where physical access and silent retries make probabilistic exploits practical. [60f5397ddda86f7e]

## Pitfalls
- A fix posted as a public PR can break an embargo (this happened on Sept 28 for the PXE bug). Watch firmware repos for security PRs before a CVE is assigned. [8fa00f315dca2190]
- Cheap LLM runs can rediscover embargoed bugs, so assume others will find them in parallel. [8fa00f315dca2190]

## Sources
- 8fa00f315dca2190: https://thehackernews.com/2026/12/google-and-anthropic-ai-found-18-year.html
- 60f5397ddda86f7e: https://thehackernews.com/2026/12/usb2shell-linux-kernel-flaw-lets.html
