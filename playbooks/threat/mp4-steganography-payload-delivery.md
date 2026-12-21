---
agent: threat
version: 1
updated: '2026-12-15'
last_confirmed: '2026-12-15'
sources: 1
claims: 71
single_source_claims: 27
uncited_claims: 44
confidence: low
from_proposal: 20261210-133121.json
---

# Malware payload delivery via MP4 steganography: encrypted sections in playable video containers

## When it applies
- Investigation of infostealer or loader campaigns where payload delivery mechanism is unclear.
- Media files (MP4, AVI, MKV) with file sizes disproportionate to playback duration or visual content.
- PowerShell or Python downloaders fetching video files followed by decryption/decompression activity.
- Fake verification pages (Cloudflare, CAPTCHA) serving obfuscated scripts that download media files.

## Triage signals
- MP4 files approximately 6MB in size that play as brief (few seconds) black or placeholder clips. [a19d96f7e38e09c2]
- PowerShell loader performing sandbox checks, victim profiling (location, ISP, OS, admin rights), and Telegram exfiltration before downloading Python runtime. [a19d96f7e38e09c2]
- Downloaded Python interpreters (official python.org distribution) installed by PowerShell scripts on systems without pre-existing Python. [a19d96f7e38e09c2]
- Python scripts with custom MP4 container parsing logic that extracts data from non-standard sections. [a19d96f7e38e09c2]
- File size discrepancy: MP4 header indicates small playable video (few KB) but total file is several MB. [a19d96f7e38e09c2]
- Network activity: Python process making HTTPS requests to fetch configuration after MP4 extraction. [a19d96f7e38e09c2]

## Investigation path
1. **When you encounter a suspicious media file download, compare total file size to expected payload size for the visible content.** Use media players and ffprobe/MediaInfo to analyze container structure and stream sizes. If file size is orders of magnitude larger than playback duration suggests, suspect steganography. [a19d96f7e38e09c2]

2. **Analyze MP4 container structure using binary analysis tools (MP4Box, ffprobe, hex editor).** Look for:
   - Standard MP4 atoms (ftyp, moov, mdat) accounting for only small portion of total file size
   - Custom or non-standard atoms/sections at end of file
   - Data sections that media players skip during playback
   - Encrypted or compressed data resembling random noise in hex view
   [a19d96f7e38e09c2]

3. **If PowerShell loader is involved, deobfuscate and analyze loader behavior.** Look for:
   - Sandbox detection logic (VM checks, debugger checks, environment profiling)
   - Victim profiling: location via IP geolocation, ISP detection, OS version, admin rights check
   - Exfiltration of profiling data via Telegram Bot API or other channels
   - Download and installation of Python runtime from python.org if not present
   - Execution of Python script from memory or dropped to disk
   [a19d96f7e38e09c2]

4. **Reverse engineer the Python downloader/extractor.** Key questions:
   - How does it locate the hidden section in the MP4 file? (byte offset, atom name, marker bytes)
   - What decryption algorithm and key are used? (AES, XOR, custom)
   - What decompression is applied? (zlib, gzip, LZMA, custom)
   - Where does it write the extracted payload? (temp directory, memory, specific path)
   - Does it delete the MP4 after extraction?
   [a19d96f7e38e09c2]

5. **Extract and analyze the final payload.** Once the extraction logic is reversed, apply it to the MP4 to retrieve the malware binary. For StormStealer example:
   - Payload is an infostealer executable
   - Contacts C2 to fetch targeting configuration (keeps logic server-side)
   - Targets browser credentials, cookies, history, autofill, 186 extensions (wallets, authenticators, password managers)
   - Collects desktop wallets, Discord/Telegram sessions, cloud/SSH credentials, screenshots, clipboard
   - Attempts Google App-Bound Encryption bypass by launching second browser instance
   [a19d96f7e38e09c2]

6. **Pivot on distribution infrastructure.** Investigate:
   - Fake verification page domains (Cloudflare lookalikes, CAPTCHA pages)
   - PowerShell payload hosting URLs
   - Python runtime download sources (legitimate python.org or mirrors?)
   - MP4 file hosting infrastructure (CDN, compromised sites, attacker-controlled)
   - C2 servers for final payload configuration fetching
   [a19d96f7e38e09c2]

7. **Check for additional payloads in the same campaign.** The MP4 steganography technique may be reused across multiple loaders or payload types. Hunt for:
   - Other media files (MP4, PNG, JPG, AVI) with similar size discrepancies
   - Python scripts with MP4 or media container parsing logic
   - PowerShell downloaders fetching media files followed by Python execution
   [a19d96f7e38e09c2]

## Detection ideas
- File size anomaly: alert on downloaded MP4 files >5MB where ffprobe/MediaInfo reports playback duration <30 seconds or video stream size <500KB. [a19d96f7e38e09c2]
- PowerShell downloading Python runtime: monitor for PowerShell processes making HTTP requests to python.org followed by python.exe installation when Python was not previously installed. [a19d96f7e38e09c2]
- Python spawned by PowerShell with file I/O on recently downloaded media files: `ParentImage=powershell.exe`, `Image=python.exe`, file access to .mp4/.avi/.mkv in Downloads or Temp. [a19d96f7e38e09c2]
- Telegram Bot API exfiltration from PowerShell: monitor for `api.telegram.org` in PowerShell network connections, especially with POST requests containing system profiling data. [a19d96f7e38e09c2]
- Browser launch from Python with App-Bound Encryption bypass flags: Python parent spawning chrome.exe/msedge.exe with `--load-extension`, `--user-data-dir`, or `--disable-features` flags. [a19d96f7e38e09c2]
- Rapid access to 100+ browser extension directories: file access events targeting Chrome/Edge profile directories with extension IDs in rapid succession (>50 extensions in <60 seconds). [a19d96f7e38e09c2]

## Response checks
- Remove PowerShell loader and Python downloader scripts from temp directories; check for persistence mechanisms (scheduled tasks, Run keys).
- Delete downloaded MP4 files and extracted payloads; some loaders delete the MP4 after extraction, so check temp file timelines.
- Rotate all credentials accessible from compromised system: browser saved passwords, cookies, cloud provider credentials, SSH keys, cryptocurrency wallet passphrases.
- Revoke Telegram bot tokens used for profiling data exfiltration if identified.
- Check for second-stage payloads or lateral movement; infostealers are often first stage for ransomware or deeper intrusion.
- Review browser extension security: 186 extensions were targeted including crypto wallets, authenticators, and password managers; audit extension permissions and remove unnecessary extensions.
- If Google App-Bound Encryption bypass was attempted, check Chrome/Edge logs for unusual browser launches with extension load or user-data-dir manipulation.

## Pitfalls
- Media players and standard forensic tools may not flag MP4 steganography because the file is technically valid and plays normally; file size comparison is the first triage signal. [a19d96f7e38e09c2]
- Python runtime downloaded from official python.org mirrors may appear legitimate; pivot to what Python executes after installation, not the download itself. [a19d96f7e38e09c2]
- Sandbox evasion means samples may not execute in automated analysis environments; manual analysis or bare-metal detonation may be required. [a19d96f7e38e09c2]
- Server-side configuration fetching (rather than embedded targeting) means static analysis of the payload may not reveal full capability; attempt to retrieve live C2 config during triage. [a19d96f7e38e09c2]
- The 186 extension count is specific to StormStealer; other infostealers using the same delivery method may target different extension sets. [a19d96f7e38e09c2]
- Google App-Bound Encryption bypass attempts may not succeed in all browser versions; presence of bypass code indicates intent, not necessarily success. [a19d96f7e38e09c2]

## Open questions
- What was the initial lure or referrer that brought victims to the fake Cloudflare verification page? [a19d96f7e38e09c2]
- What are the specific C2 server domains or IPs used by StormStealer for configuration fetching? [a19d96f7e38e09c2]
- Did the App-Bound Encryption bypass succeed in practice, or was this capability aspirational based on configuration references? [a19d96f7e38e09c2]
- What is the specific decryption algorithm and key derivation used to extract the payload from the MP4 custom section? [a19d96f7e38e09c2]
- What are the Telegram bot tokens used for profiling data exfiltration? [a19d96f7e38e09c2]
- What is the full list of 186 targeted browser extension IDs? [a19d96f7e38e09c2]
- How frequently does the C2 configuration change, and what targeting variations have been observed? [a19d96f7e38e09c2]
- Is there infrastructure overlap with other infostealer campaigns or MaaS platforms? [a19d96f7e38e09c2]

## Sources
- a19d96f7e38e09c2-threat: https://www.infosecurity-magazine.com/news/stormstealer-malware-mp4/