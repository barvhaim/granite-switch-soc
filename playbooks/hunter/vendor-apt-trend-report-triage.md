---
agent: hunter
version: 1
updated: '2026-12-15'
last_confirmed: '2026-12-15'
sources: 1
claims: 14
single_source_claims: 13
uncited_claims: 1
confidence: low
from_proposal: 20261129-125421.json
---

# Turning vendor periodic APT activity reports into hunts

## When it applies
- Quarterly or half-year vendor reports (e.g. ESET APT Activity Report Q2–Q3 2026) covering many actors with few technical details [f968e8e5e4d9c0d3].
- This is research triage, not incident response: pull out how the vendor clustered activity, then decide which hunts apply to your sector and region.

## How the vendor works (and how to copy it)
1. Group telemetry by sponsoring state × region × sector. Separate clusters show up by targeting before any malware is shared [f968e8e5e4d9c0d3].
2. Explain the targeting with geopolitics. Example: SlippyNunchucks/DarkVigil hit Chinese-speaking people tied to scam compounds in Sri Lanka (and hotels in Palau), consistent with supporting Chinese law enforcement [f968e8e5e4d9c0d3].
3. Line activity up against outside events. FilthyFeline and MuddyWater went quiet during Iranian internet restrictions and came back with new malware afterwards. Gamaredon's decline was linked to attacks on its Crimea operations. When an actor goes quiet, check for a cause outside the network before assuming it has hidden itself better [f968e8e5e4d9c0d3].
4. Track shifts in what actors go after. Lazarus returned to the drone sector with recruitment lures, linked to the Ukraine war and DPRK–Russia cooperation. DeceptiveDevelopment moved from interview lures to injecting code into repos with stolen developer credentials [f968e8e5e4d9c0d3].
5. Note firsts: the first documented destructive attack by a Belarus-aligned actor (FrostyNeighbor) [f968e8e5e4d9c0d3].
6. Note infrastructure inheritance: FilthyFeline took over an Uzbek cellular provider that BladedFeline had already compromised [f968e8e5e4d9c0d3].

## Hunts worth turning into rules (reconstructed)
- MDaemon.exe spawning cmd/powershell/wscript/cscript/regsvr32/rundll32 (HELLAGE/HELLTAG campaign in Ukraine). FP: MDaemon admin scripts [f968e8e5e4d9c0d3].
- Script comments with topics unrelated to the code or that trip safety filters (e.g. nuclear-weapon text from UAC-0099) placed just before obfuscated code, meant to make LLM analysis tools refuse. Classify on behaviour. See also the anti-AI comments in windows-lure-lolbin-delivery-chains [f968e8e5e4d9c0d3].
- Repo commits from established accounts at odd times or places that introduce obfuscated code or new dependencies (DeceptiveDevelopment pivot) [f968e8e5e4d9c0d3].
- Sideloaded Android APKs impersonating Ukrainian government services that ask for SMS, microphone and location permissions (PhantomCaptcha/PrincessSpy) [f968e8e5e4d9c0d3].

## Pitfalls
- AI use by APTs looks like ordinary developer adoption (vibe coding, generated images), not autonomous operations. It doesn't change the detection approach [f968e8e5e4d9c0d3].
- Reports rarely include CVEs or IOCs (e.g. the MDaemon bug is unnamed). Write behavioural hunts and flag them as reconstructed [f968e8e5e4d9c0d3].

## Sources
- f968e8e5e4d9c0d3-hunter: https://www.welivesecurity.com/en/eset-research/eset-apt-activity-report-q2-2026-q3-2026/
