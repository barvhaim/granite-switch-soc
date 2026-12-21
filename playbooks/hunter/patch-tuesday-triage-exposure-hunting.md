---
agent: hunter
version: 1
updated: '2026-12-15'
last_confirmed: '2026-12-15'
sources: 2
claims: 29
single_source_claims: 20
uncited_claims: 2
confidence: medium
from_proposal: 20261206-032612.json
---

# Patch Tuesday / monthly vendor release triage and exposure hunting

## When it applies
- A large monthly release (Microsoft Patch Tuesday, Adobe) lands and you must decide what to hunt and patch first. November 2026 had about 1,090 Microsoft CVEs plus about 110 Adobe CVEs [85e0a7fc312382da, e6db21ab66f4d43e].
- This is reading research, not an incident. The output is a ranked exposure list, a short list of named high-risk CVEs with counts, and detections for the few exploitable ones [85e0a7fc312382da].

## Triage order (do it in this order and report counts at each step)
1. **Exploited in the wild / publicly known.** Filter the Security Update Guide on exploitation status. In November 2026 only CVE-2026-124194 was exploited (Outlook "spoofing" that discloses NTLMv2 hashes), and none was publicly known before release [85e0a7fc312382da, e6db21ab66f4d43e].
2. **Wormable.** Filter on CVSS AV:N/PR:N/UI:N plus RCE language, *regardless of the severity label*. Count them and report the number (30 in November 2026: MSMQ, DNS, DHCP, LDAP, Exchange, IIS and others) [85e0a7fc312382da].
3. **Severity label vs technical description.** Read the advisory text, not just the rating. CVE-2026-85844 (Kerberos auth bypass: an unauthenticated attacker relays to a DC and gets SYSTEM) was rated Important despite CVSS 9.8. Trust the technical description [85e0a7fc312382da].
4. **Zero-click / Preview Pane vectors.** Count the Office bugs exploitable through Preview Pane (10 in November 2026) and count Critical Office RCEs per application (22 across Word, Excel, Outlook and PowerPoint). Preview Pane bugs rank above open-file bugs [85e0a7fc312382da].
5. **Named pre-auth criticals.** Examples from November 2026:
   - CVE-2026-116928: Windows Search RCE triggered by Exchange automatically indexing an attachment, so zero-click. The fix is a Windows OS patch, not an Exchange patch, and only Exchange Subscription Edition is still supported [85e0a7fc312382da, e6db21ab66f4d43e].
   - CVE-2026-119958: LDAP out-of-bounds write (CWE-787) [85e0a7fc312382da].
   - CVE-2026-119952: Schannel pre-auth RCE, rated "exploitation more likely" despite "specific conditions". One source [e6db21ab66f4d43e].
   - CVE-2026-119961: IIS [85e0a7fc312382da].
6. **"Exploitation More Likely" and LPE volume.** Report the LPE totals (425 LPEs, 245 to SYSTEM/admin, 33 "more likely"). These are the bugs likely to be chained after initial access [85e0a7fc312382da].
7. **Odd items.** Look for cloud CVEs marked "Customer Action Required" with no stated action (CVE-2026-119990, Azure OpenAI EoP) and components getting their first or second CVE ever (Virtual Filtering Platform). These are new attack surface worth watching [85e0a7fc312382da].
8. **Exposure hunt.** Inventory hosts running the affected roles (DNS, DHCP, MSMQ, LDAP/DC, Exchange, IIS, Schannel-terminating services). Join that inventory with patch compliance and rank internet-facing and DMZ hosts first. Then hunt for exploitation signs on exactly those unpatched hosts [85e0a7fc312382da, e6db21ab66f4d43e].

## Detection ideas (all reconstructed)
- **Outlook NTLM leak (CVE-2026-124194 pattern):** outlook.exe making outbound 445/139 or WebDAV connections to public IPs. Baseline cloud file-share add-ins first. Preview Pane is NOT a vector here, so key on file-open [85e0a7fc312382da, e6db21ab66f4d43e].
```kql
DeviceNetworkEvents
| where InitiatingProcessFileName =~ "outlook.exe"
| where RemotePort in (445, 139, 80) and RemoteIPType == "Public"
| project Timestamp, DeviceName, InitiatingProcessAccountName, RemoteIP, RemotePort, RemoteUrl
```
- Security 4648 (explicit credential logon) where ProcessName is outlook.exe and the target is an IP-literal UNC [e6db21ab66f4d43e].
- Correlate email delivery with Outlook's external SMB connection within 5 minutes, per recipient and device. The card's join on NetworkMessageId to AdditionalFields is unverified schema, so join on recipient/device + time window instead [85e0a7fc312382da, e6db21ab66f4d43e].
- Hunt relay targets: NTLM authentications from client apps to SMB/LDAP/AD CS endpoints without signing or EPA [e6db21ab66f4d43e].
- **Exchange + Windows Search:**
  - SearchIndexer/SearchProtocolHost crashes or restarts (System 7034/7036) within 5 minutes of a message arriving [85e0a7fc312382da].
  - Those processes making external connections or spawning children on Exchange servers [e6db21ab66f4d43e].
  - Baseline indexer restarts during patching first [85e0a7fc312382da].
- **Kerberos bypass (CVE-2026-85844):** 4768/4769 successes for computer accounts ($) from IPs that aren't DCs or the account's own host. High FP; baseline first [85e0a7fc312382da].
- **LDAP RCE:** ldap/lsass crashes on DCs are a stronger signal than request-size rules [85e0a7fc312382da].
- **Schannel:** watch for service crashes and handshake anomalies on TLS-terminating hosts. The card's Suricata large-handshake rule is generic and very noisy [e6db21ab66f4d43e].

## Pitfalls
- The card's LDAP Sigma uses EventID 2889 with a RequestSize field. 2889 is the unsigned/simple LDAP bind event and has no request size, so don't deploy that rule; use crash telemetry instead [85e0a7fc312382da].
- Pre-auth network RCEs often leave no endpoint telemetry before the crash. Rely on service-crash and network evidence [e6db21ab66f4d43e].
- Vendor totals differ slightly (Rapid7 1,092 vs ZDI ~1,090). Cite the count with its source [85e0a7fc312382da, e6db21ab66f4d43e].
- For EOL products (old Exchange), the OS patch may be the only fix. Track the support lifecycle in your inventory [e6db21ab66f4d43e].

## Sources
- 85e0a7fc312382da-hunter: https://www.thezdi.com/blog/2026/11/10/the-november-2026-security-update-review
- e6db21ab66f4d43e-hunter: https://www.rapid7.com/blog/post/em-patch-tuesday-november-2026
