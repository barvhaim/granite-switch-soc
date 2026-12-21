---
agent: hunter
version: 1
updated: '2026-12-15'
last_confirmed: '2026-12-15'
sources: 1
claims: 16
single_source_claims: 15
uncited_claims: 1
confidence: low
from_proposal: 20261205-164427.json
---

# Detecting residential proxy SDK exits in your own address space

## When it applies
- A device in your network runs a residential proxy SDK (bundled app, malware or preinstalled firmware) and sells your egress IP as an exit node. Layer3 found 236 exit events from six Executive Office of the President (AS2650) IPs over 30 days, routable via 28 proxy services [c18c1c6a5af447db].
- You want an outside-in control for sensitive ASNs (government, finance, critical infrastructure) [c18c1c6a5af447db].

## How it was found
- By accident: Layer3's Residential Proxy Observatory buys routine rotating proxy access and logs which exit IPs it gets, then maps them to ASNs [c18c1c6a5af447db].

## Investigation path
1. **Outside-in check**: look up your egress IPs/ranges in commercial proxy-detection services (Spur, Synthient; add IPQualityScore as a third opinion) [c18c1c6a5af447db].
2. **Purchase-and-observe**: buy cheap access to several residential proxy providers, rotate exits and log any exit inside your ASNs; also try to target your ranges to prove they are routable [c18c1c6a5af447db].
3. **Temporal profile** of exit events: evening-heavy (≈50% 5pm–midnight, almost none early morning) points to one personal/work device; flat 24/7 suggests servers/IoT or guest Wi-Fi; business hours only suggests managed corporate machines [c18c1c6a5af447db].
4. **Map IP to device**: NAT/DHCP/firewall logs at the exit timestamps → internal host; then look on the host for the SDK and the app that bundled it [c18c1c6a5af447db].
5. **Assess lateral exposure**: poorly secured SDKs can let outsiders reach internal networks (Kimwolf botnet spread via exposed ADB); review what that device can reach [c18c1c6a5af447db].

## Detection ideas (reconstructed)
- **Watchlist**: daily automated lookup of your egress IPs in proxy-detection APIs; alert on any hit. Single clear yes/no - run this first [c18c1c6a5af447db].
- **Flow hunt (SPL)**: internal hosts with very high destination diversity and many short outbound sessions, especially evenings. FP: VPN concentrators, scanners, security tools - inventory them first [c18c1c6a5af447db].
```spl
index=netflow direction=outbound
| bin _time span=1h
| stats dc(dest_ip) as uniq_dest count by src_ip, _time
| eval hour=strftime(_time, "%H")
| where uniq_dest > 100 AND (hour>=17 OR hour<=1)
| search NOT src_ip IN (approved_proxy_vpn_scanners)
```
- **Proxy SDK control channels**: connections to known residential-proxy SDK backends (keep the list in the IOC store) [c18c1c6a5af447db].
- What breaks the flow hunt: low-volume exits; the external lookup does not depend on volume, so keep both [c18c1c6a5af447db].

## Pitfalls
- Passive exit nodes have no classic C2 behaviour; signature-based EDR rarely flags them [c18c1c6a5af447db].
- Cross-check with at least two detection services before acting [c18c1c6a5af447db].
- No compromise was confirmed in the White House case; an exit node proves an infected device, not intrusion [c18c1c6a5af447db].
- Related: firmware-preinstalled-android-iot-backdoors.md for preinstalled proxy SDKs.

## Sources
- c18c1c6a5af447db-hunter: https://www.infosecurity-magazine.com/news/white-house-residential-proxy-exits/
