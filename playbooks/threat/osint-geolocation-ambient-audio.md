---
agent: threat
version: 1
updated: '2026-12-15'
last_confirmed: '2026-12-15'
sources: 1
claims: 29
single_source_claims: 18
uncited_claims: 11
confidence: low
from_proposal: 20261120-212913.json
---

# OSINT geolocation via ambient audio analysis: airplane Doppler shift correlation with ADS-B flight tracking

## When it applies
- Investigations of threat actor videos, ransom proof-of-compromise recordings, or leaked footage where visual geolocation cues have been removed or obscured.
- OSINT analysis of videos containing background airplane sounds.
- Incident response cases involving attacker-controlled recordings (e.g., on-camera operators, proof-of-access videos) where physical location is investigative priority.
- Verification or augmentation of existing geolocation hypotheses for video recordings.

## Triage signals
- Video or audio recordings with audible aircraft sounds in the background (jet engines, propeller noise).
- Recordings with known or estimable timestamps (metadata, contextual clues, correlated events).
- Geographic regions with moderate-to-high air traffic and good ADS-B coverage.
- Videos from threat actors that have removed visual geolocation markers (landmarks, street signs, license plates) but retained original audio.

## Investigation path
1. **When you have a video recording with background airplane sounds, establish the precise recording timestamp first.** Extract metadata timestamps from the file, correlate with contextual events in the video (news mentions, social media cross-references, weather conditions), or analyze other temporal clues. Doppler shift correlation requires accurate time to query the correct flight data window. [0ceb34353ed3f60a]

2. **Extract and analyze the audio track for Doppler shift patterns.** Use audio frequency analysis tools to identify characteristic frequency changes as aircraft pass overhead. Aircraft produce a distinct Doppler curve: frequency rises as the plane approaches, peaks at closest point, then falls as it departs. Multiple overlapping aircraft create multiple Doppler curves. [0ceb34353ed3f60a]

3. **Query public ADS-B flight tracking services for aircraft positions at the time of recording.** Services like ADS-B Exchange, FlightRadar24, or OpenSky Network provide historical position, velocity, and altitude data for most commercial aircraft. Pull all flights within a broad geographic area during the recording window (e.g., 500km radius if region is unknown, or focus on suspected area if you have a hypothesis). [0ceb34353ed3f60a]

4. **Mathematically model predicted Doppler shifts from known flight trajectories.** For each aircraft in the ADS-B data, calculate the expected Doppler shift curve from various ground positions. The Doppler shift depends on aircraft velocity, altitude, and the angle between the aircraft's flight path and the observer's location. Compute predicted curves for a grid of candidate observer positions. [0ceb34353ed3f60a]

5. **Correlate extracted audio Doppler patterns with predicted Doppler shifts.** Match the observed Doppler curves from the audio against the predicted curves from ADS-B flight paths. When multiple aircraft are present, the intersection of matching Doppler patterns from different flights pinpoints the recording location. A single aircraft may yield multiple possible locations along a curve; multiple overlapping aircraft constrain the solution to a unique point or small area. [0ceb34353ed3f60a]

6. **Validate the geolocation result against other available evidence.** Cross-reference the derived location with any visual clues in the video (architecture, vegetation, infrastructure), known threat actor operational areas, or other OSINT signals. Treat Doppler-based geolocation as a hypothesis that strengthens when corroborated by independent evidence. [0ceb34353ed3f60a]

7. **Consider defensive countermeasures when assessing reliability.** Threat actors aware of this technique may add audio masking, synthetic background sounds, or re-record audio from a different location. Look for signs of audio editing: mismatched audio/video sync, unnatural background noise, frequency spectrum anomalies. [0ceb34353ed3f60a]

## Detection ideas
N/A—this is an investigative OSINT technique, not a network/endpoint detection.

## Response checks
- When geolocation via Doppler analysis identifies a threat actor's physical location, coordinate with law enforcement or threat intelligence teams to assess operational security implications and potential for follow-on action.
- If the technique reveals an unexpected location (e.g., different country than assumed), re-evaluate attribution hypotheses and operational infrastructure assumptions.
- Document the audio quality, number of overlapping aircraft, and confidence level of the geolocation result; this contextualizes reliability for downstream consumers.

## Pitfalls
- Doppler shift analysis requires accurate timestamps. Even a few minutes of error can place the wrong aircraft in the candidate set, producing incorrect geolocation. Prioritize timestamp validation before investing in audio analysis. [0ceb34353ed3f60a]
- Audio quality and duration affect reliability. Low signal-to-noise ratio, short recordings, or audio compression artifacts may prevent accurate Doppler curve extraction. Assess audio quality before committing to this technique. [0ceb34353ed3f60a]
- ADS-B coverage is not universal. Regions with low air traffic, limited ADS-B ground stations, or regulatory gaps (military airspace, some countries) may have incomplete flight data. Check ADS-B coverage for the suspected region before attempting correlation. [0ceb34353ed3f60a]
- A single aircraft may produce multiple possible observer locations (any point along an arc at the correct distance and angle from the flight path). Unique geolocation requires multiple overlapping aircraft with distinct flight paths. One aircraft = hypothesis; multiple aircraft = pinpoint. [0ceb34353ed3f60a]
- Threat actors can defeat this technique by adding audio masking, synthetic backgrounds, or re-recording audio. Look for signs of audio manipulation: mismatched audio/video sync, unnatural ambient noise, or frequency spectrum anomalies that indicate editing. [0ceb34353ed3f60a]
- Doppler shift modeling requires aircraft velocity and altitude data, not just position. Ensure the ADS-B source you use provides full telemetry (speed, altitude, heading), not just lat/lon. [0ceb34353ed3f60a]

## Open questions
- What is the minimum audio quality (sample rate, bit depth, SNR) needed for reliable Doppler curve extraction? [0ceb34353ed3f60a]
- How many overlapping aircraft are needed to uniquely identify a location versus having multiple possible matches? [0ceb34353ed3f60a]
- Can this technique work in areas with low air traffic coverage or where ADS-B adoption is limited? [0ceb34353ed3f60a]
- What audio processing countermeasures (noise injection, spectral masking, synthetic backgrounds) would effectively prevent this geolocation technique? [0ceb34353ed3f60a]
- Are there existing open-source tools or libraries that automate Doppler curve extraction from video audio and correlation with ADS-B data? [0ceb34353ed3f60a]

## Sources
- 0ceb34353ed3f60a-threat: https://www.schneier.com/blog/archives/2026/11/pinpointing-location-of-videos-from-background-airplane-sounds.html
