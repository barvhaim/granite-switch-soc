---
agent: vuln
version: 1
updated: '2026-11-04'
last_confirmed: '2026-11-04'
sources: 1
claims: 38
single_source_claims: 24
uncited_claims: 14
confidence: low
from_proposal: 20261104-141214.json
---

# IoT Setup Mode Credential Exposure

## When it applies
- IoT devices with setup/pairing modes that expose local HTTP/HTTPS APIs
- Smart home devices, smart speakers, streaming devices, and connected appliances
- Devices that can be forced into setup mode via Wi-Fi deauthentication or physical reset

## Root cause in one sentence
Setup/pairing modes prioritize convenience over security and expose device credentials (cloud IDs, certificates, signing keys) via unauthenticated local APIs, allowing an attacker who forces the device into setup mode to extract credentials and remotely control it via cloud APIs.

## How it was found
Researcher discovered that Google Home devices expose `cloud_device_id`, certificate, and device name via an unauthenticated `/setup/eureka_info` endpoint in setup mode. Forcing the device into setup mode via Wi-Fi deauth attacks (802.11 deauthentication frames) granted access to these credentials, which were then used with Google cloud APIs to link an attacker's account and control the device remotely. [3dfe0c515bdaa8c0]

## Trust boundaries
- **Setup mode → normal operation**: Setup mode often disables authentication on local APIs. The boundary is the transition out of setup mode, but attackers can force the device back. [3dfe0c515bdaa8c0]
- **Local device credentials → cloud control**: Device credentials obtained locally can be used with cloud APIs to gain remote control. The trust assumption is that physical presence implies authorization, which Wi-Fi deauth breaks. [3dfe0c515bdaa8c0]
- **Device certificate/ID → account linking**: Cloud APIs that accept device credentials for account linking trust that the requester legitimately owns the device. [3dfe0c515bdaa8c0]

## Investigation path
1. **Identify setup/pairing mode trigger**: Determine how to force the device into setup mode. Options include: Wi-Fi deauthentication attacks, physical button presses, factory reset sequences, or specific network conditions. [3dfe0c515bdaa8c0]
2. **Enumerate local API endpoints in setup mode**: Connect to the device's setup network (often an open Wi-Fi AP with a predictable name like `[DeviceName].o` or `[DeviceName]-setup`) and scan for HTTP/HTTPS services. Common ports: 80, 443, 8008, 8080, 8443. [3dfe0c515bdaa8c0]
3. **Test authentication requirements**: For each endpoint, attempt access without credentials. Look for endpoints like `/setup/`, `/api/`, `/config`, or `/info` that return device information. [3dfe0c515bdaa8c0]
4. **Extract device credentials**: Check responses for cloud IDs, device certificates, signing keys, or tokens. In the Google Home case, `/setup/eureka_info?params=name,device_info,sign` returned all needed credentials. [3dfe0c515bdaa8c0]
5. **Reverse engineer cloud linking flow**: Use a legitimate app with MITM proxy (mitmproxy, Burp Suite) to capture the account linking process. Identify which device credentials are sent to cloud APIs and how they're used. [3dfe0c515bdaa8c0]
6. **Reproduce remote control**: Using extracted credentials, attempt to link an attacker account via cloud APIs. If successful, test remote control capabilities (commands, microphone access, file system access). [3dfe0c515bdaa8c0]
7. **Check for 802.11w/WPA3 support**: If Wi-Fi deauth is the attack vector, verify whether the device supports 802.11w (management frame protection) or WPA3. Older devices typically do not, making deauth attacks viable. [3dfe0c515bdaa8c0]

## Variant hypotheses
- **Other smart home ecosystems**: Amazon Echo/Alexa devices, Apple HomePod, Samsung SmartThings hubs, smart thermostats (Nest, Ecobee), smart locks, security cameras. [3dfe0c515bdaa8c0]
- **Sibling devices in the same product line**: If one model (Google Home) is vulnerable, check all variants: Google Home Mini, Nest Hub, Chromecast, Nest Audio, etc. [3dfe0c515bdaa8c0]
- **Setup SDKs and libraries**: If the vulnerability stems from a shared SDK (like Google Cast SDK), all products using that SDK may be affected. [3dfe0c515bdaa8c0]
- **Other IoT categories**: Smart TVs, routers, printers, IP cameras, baby monitors—any device with a setup mode that creates an access point or exposes local services. [3dfe0c515bdaa8c0]

## Exploitability
Successful exploitation grants persistent remote control of the device, including microphone access, command execution, and LAN access. In the Google Home case, the attacker could:
- Stream live microphone audio via the "call [phone number]" feature [3dfe0c515bdaa8c0]
- Execute arbitrary HTTP requests to other devices on the victim's LAN via Local Home SDK [3dfe0c515bdaa8c0]
- Read and write files on the device via Chrome DevTools Protocol [3dfe0c515bdaa8c0]

## Detection ideas
- **Monitor for devices entering setup mode**: Alert on devices that create open Wi-Fi networks or disappear from the main network without user action. [3dfe0c515bdaa8c0]
- **Detect Wi-Fi deauthentication attacks**: Use wireless intrusion detection systems (WIDS) to monitor for excessive deauth frames targeting IoT devices. [3dfe0c515bdaa8c0]
- **Cloud account linking anomalies**: Alert on account linking events for devices that are not physically present or where the linking request comes from an unexpected geographic location. [3dfe0c515bdaa8c0]
- **Unusual command execution**: Monitor for scheduled routines or commands that were not created by the legitimate account owner, especially those that set volume to 0 and initiate calls. [3dfe0c515bdaa8c0]

## Pitfalls
- **Assuming physical security**: The attack can be executed remotely if the attacker is within Wi-Fi range (100+ meters with directional antennas). Physical presence is not required. [3dfe0c515bdaa8c0]
- **Trusting setup mode timeouts**: Some devices automatically exit setup mode after a timeout, but attackers can repeatedly force re-entry via deauth. [3dfe0c515bdaa8c0]
- **Overlooking cloud API abuse**: Even if local APIs are secured, the cloud APIs that accept device credentials may be the weak link. [3dfe0c515bdaa8c0]

## Code review checklist
When reviewing IoT device firmware or SDKs:
1. Identify all local API endpoints accessible in setup mode
2. Verify that sensitive credentials (cloud IDs, certificates, keys) are never exposed without authentication
3. Check if setup mode APIs require mutual TLS, token-based auth, or pairing codes
4. Ensure that cloud APIs validate device ownership beyond just receiving device credentials
5. Verify that devices support 802.11w or WPA3 to prevent deauth attacks

## Tools for investigation
- **Wi-Fi attacks**: aircrack-ng suite (aireplay-ng for deauth), NodeMCU with deauther firmware
- **MITM proxy**: mitmproxy, Burp Suite, Charles Proxy
- **SSL pinning bypass**: Frida (for Android apps), SSL Kill Switch (for iOS)
- **Network scanning**: nmap, Angry IP Scanner, Fing
- **Protocol analysis**: Wireshark, tcpdump
- **Protobuf decoding**: protoc --decode_raw

## Sources
- 3dfe0c515bdaa8c0-vuln: https://downrightnifty.me/blog/2022/12/26/hacking-google-home.html (Google Home device credential exposure via unauthenticated /setup/eureka_info in setup mode, forcing setup via Wi-Fi deauth, remote microphone access and LAN pivot via cloud APIs)