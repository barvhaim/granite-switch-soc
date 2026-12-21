---
agent: vuln
version: 1
updated: '2026-12-15'
last_confirmed: '2026-12-15'
sources: 2
claims: 37
single_source_claims: 19
uncited_claims: 14
confidence: medium
from_proposal: 20261205-165115.json
---

# Remote-support tools: guest-to-technician trust inversion

## When it applies
- Remote-support or RMM software (ScreenConnect, TeamViewer, AnyDesk, other RMM agents) where the privileged side is the technician's host client and the unprivileged side is a guest or customer session [fd8cd66eade2546f].
- An MSP reports unfamiliar sessions in its console, or a technician workstation is compromised right after joining a session [fd8cd66eade2546f, a14b226021fb49fa].
- Code review of file-transfer or run-file handlers in any controller/agent protocol.

## Root cause pattern
- The technician's ScreenConnect host client (versions before 26.6.5, per one source) ran files pushed by the guest without any authorisation prompt. The technician only had to join the session. The trust direction is inverted: the controlled party can execute code on the controller [fd8cd66eade2546f].
- A second bug sits on the same path: the transfer filename was not normalised. `../../../AppData/Roaming/Microsoft/Windows/STARTM~1/Programs/Startup/Sync.bat` escaped the client's Temp folder on Windows. The same path failed on a Mac client [fd8cd66eade2546f].
- Guest enrollment needs only the relay address, and that address is embedded in Access installers that can be downloaded publicly by design. A file-scanning service had fetched one MSP's installer weeks before fake sessions appeared [a14b226021fb49fa].

## Investigation path
1. **Start from endpoint telemetry if a technician was hit.** Build a sub-second timeline from the moment the technician joined. In one case, the client launched `update_<8hex>.bat` from `Documents\...\Temp\` 0.4 s after join, and full compromise took 9 s [fd8cd66eade2546f].
2. **Pivot from the filename into the server database.** Query `App_Data\Session.db` `SessionConnectionEvent` for EventType 85 (RanFiles) and 86 (SentFiles) with ProcessType = 2 (guest), matching that filename. This revealed a spray-and-wait campaign: about 688k run-file requests across 42 servers, starting 43 minutes before the compromise [fd8cd66eade2546f].
3. **Grep the same tables for traversal (`../`, `Startup`) and canary names.** A harmless `marker.txt` pushed about 2 s after a technician joined (and opened in Notepad++) is a test that the exploit works before the real payload [fd8cd66eade2546f].
4. **Fingerprint the guest sessions.** Look for:
   - blank names or default hostnames;
   - a claimed client version equal to the server build, or one fixed version (25.3.4.9288 in the bait campaign);
   - an empty guest public key;
   - a missing or generic preview image, or reused static screenshot families;
   - CustomProperty1 values such as 'crypto client' [fd8cd66eade2546f, a14b226021fb49fa].
5. **Rule out server compromise before assuming it.** In the bait campaign the server had no web shells and no new accounts. The sessions were legitimate enrollments, which moves the investigation from server exploitation to abuse of the client registration mechanism [a14b226021fb49fa].
6. **Look for automation patterns.** Collect sessions across many servers and look for:
   - a fixed revisit cadence (151 s in the bait campaign) and fixed connect/reconnect cycles;
   - one VPS IP sourcing most connections;
   - queued technician commands that never return output (an emulator, not a host).
   Use these to separate a campaign from sandbox noise: sandboxes send keys and live screenshots [a14b226021fb49fa].
7. **Map passive presence to a CVE.** If fake guests and technician bait coincide with a recent guest-to-host RCE, the likely goal is exploitation. State this as a hypothesis until the transfer events are seen [a14b226021fb49fa].
8. **Post-exploitation checks seen on compromised technicians:**
   - `msiexec /a ... TARGETDIR=%LOCALAPPDATA%\... /qn`, an administrative-image extract that leaves no Windows Installer record;
   - `runas /trustlevel:0x20000`, after the seclogon service was enabled;
   - a rogue rebranded client beaconing to a relay on a non-standard port (8041);
   - Telegram bot check-ins [fd8cd66eade2546f].

## Variant hypotheses (checks to run)
- In each RMM tool, find the handler that processes guest-originated transfer or run messages. Check for a role/ProcessType check and an explicit technician confirmation before the local execute API is called [fd8cd66eade2546f].
- In every file-transfer receive path, check that the filename is canonicalised and kept inside the drop directory. Test `../` and 8.3 short names (`STARTM~1`) [fd8cd66eade2546f].
- List the tools whose installers embed the server or relay address and can be fetched without authentication. Test whether a fake client can enroll and show a custom name and thumbnail in the admin console [a14b226021fb49fa].
- Technician features that send data to the guest, such as 'send text', expose credentials to a malicious guest [a14b226021fb49fa].

## Detection ideas
- Process creation where the parent is `ScreenConnect.WindowsClient.exe` (or a branded variant) with RunFile arguments, and the child is cmd, powershell, wscript, msiexec or notepad, with paths under `\Temp\` [fd8cd66eade2546f, a14b226021fb49fa].
- Session.db: a guest session with more than 100 RanFiles events for the same filename, which indicates spraying [fd8cd66eade2546f].
- Many new Access enrollments from a single external IP. Sessions with an empty GuestPublicKey but otherwise valid metadata [a14b226021fb49fa].
- `msiexec /a` into user-writable directories, followed within 60 s by `runas /trustlevel` [fd8cd66eade2546f].

## Pitfalls
- **Timing matters.** The client must be online when the push arrives, so most spray requests miss. A delivery seconds after a disconnect is still evidence of targeting [fd8cd66eade2546f].
- **Two campaigns, two findings.** The two Huntress posts differ: the fake crypto-exchange campaign showed no exploitation [a14b226021fb49fa], while separate spray and targeted campaigns did exploit CVE-2026-84869 [fd8cd66eade2546f]. Don't merge them.
- **Zero AV hits.** Canary and batch payloads look benign. Hunt the parent-child process shape, not reputation [fd8cd66eade2546f].

## Sources
- fd8cd66eade2546f: https://www.huntress.com/blog/cve-2026-84869-screenconnect-technician-exploitation
- a14b226021fb49fa: https://www.huntress.com/blog/fake-crypto-exchange-sessions-screenconnect
