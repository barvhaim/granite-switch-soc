---
agent: hunter
version: 1
updated: '2026-12-15'
last_confirmed: '2026-12-15'
sources: 1
claims: 51
single_source_claims: 42
uncited_claims: 9
confidence: low
from_proposal: 20261209-201325.json
---

# Stylometry and writing-style attribution for OPSEC assessment and cross-alias investigation

## When it applies
- Investigation of pseudonymous or anonymous forum activity where multiple accounts may belong to the same actor [b261fed802a6d409].
- Threat actor attribution across different platforms (darknet forums, GitHub, Discord, blog comments, social media) using writing patterns [b261fed802a6d409].
- OPSEC assessment for undercover operations, source protection, or insider threat investigations where writing style could compromise anonymity [b261fed802a6d409].
- Detection of AI-generated or AI-anonymized text in campaigns (astroturfing, forum manipulation, anonymized communication) [b261fed802a6d409].
- Cross-platform content correlation to link identities or uncover attribution mistakes by threat actors [b261fed802a6d409].

## Triage signals
- Cross-posting of identical or near-identical text across different aliases on GitHub, Discord, forums, comment sections, or social media [b261fed802a6d409].
- Consistent function-word patterns (the, of, and, to, while, upon, whilst) and punctuation habits across suspected-related accounts [b261fed802a6d409].
- Posting timestamp patterns showing consistent timezone, sleep schedule, and day-of-week activity across accounts [b261fed802a6d409].
- Homogenized LLM-style markers in text: elevated 'delve' frequency, tricolon structure, 'it's not just X, it's Y' cadence, uniform em-dash usage, low sentence-complexity variance [b261fed802a6d409].
- Repeated phrases, typos, inverted idioms, or unique grammatical constructions across accounts [b261fed802a6d409].
- Username pattern reuse, similar aesthetic choices (formatting, emoji use, capitalization), or overlapping interest patterns [b261fed802a6d409].

## Investigation path
1. **Corpus Aggregation (T1213 equivalent)** → Systematically collect writing samples from all platforms *(via GitHub commits, Discord messages, forum archives, blog comments, product reviews, social media posts)* → Gather >2000 words per suspected account for reliable stylometric analysis; shorter samples (few hundred words) can work but confidence drops [b261fed802a6d409].
2. **Exact-match and near-duplicate detection** → Search for identical text across aliases *(via Text hash comparison, near-duplicate detection systems)* → This is the simplest and most reliable method before stylometry is needed; normalize whitespace and generate hashes for segments >100 characters; flag cross-account matches [b261fed802a6d409].
3. **Temporal pattern analysis** → Extract posting timestamps from all accounts *(via Platform APIs, archive scraping, log files)* → Calculate mode hour-of-day, active hours range, day-of-week distribution, and sleep window (largest continuous gap); infer timezone from mode hours; compare temporal fingerprints across accounts [b261fed802a6d409].
4. **Function-word frequency analysis** → Extract and calculate function-word rates *(via JGAAP, Burrows' Delta, custom scripts)* → For target account, calculate frequency per 1000 words for the 200 most common function words; generate frequency vector; compute Burrows' Delta (standardized distance) against candidate accounts; flag matches below threshold [b261fed802a6d409].
5. **Character n-gram and punctuation analysis** → Analyze typographic fingerprints *(via N-gram analyzers, custom scripts)* → Measure spacing around punctuation, apostrophe handling (can't vs cannot), em-dash vs en-dash usage, sentence-length variance, letter-pair frequencies; these are stable micro-patterns that persist even with vocabulary changes [b261fed802a6d409].
6. **LLM homogenization detection (inverse stylometry)** → Score text for AI-generation patterns *(via Pattern matching, LLM-detection tools)* → Check for LLM tells: 'delve' frequency, tricolon rate, 'it's not just X, it's Y' construction, em-dash positioning, uniform sentence complexity; flag AI-anonymized or astroturfed content [b261fed802a6d409].
7. **Manual review for high-confidence tells** → Inspect flagged account pairs for unique markers *(via Human analysis of text samples)* → Look for inverted idioms, consistent typos, overused words/phrases, connector rotation patterns, formatting aesthetics; one-off tells can provide high-confidence links [b261fed802a6d409].
8. **Keystroke dynamics (if available)** → Analyze typing patterns from instrumented environments *(via Web application telemetry, fraud-detection logs, instrumented clients)* → Measure dwell time and flight time between keystrokes; this is biometric-grade and stable but requires client-side instrumentation [b261fed802a6d409].
9. **Cross-method triangulation** → Combine temporal, stylometric, and content signals *(via Multi-factor scoring)* → Temporal metadata (timezone, sleep schedule) narrows candidate pools; exact-text matches provide definitive links; stylometry adds confidence when combined; LLM detection flags AI masking [b261fed802a6d409].

## Detection ideas
- **Heuristic: Cross-alias exact-text matching (reconstructed from b261fed802a6d409)**: The simplest and most reliable method. Near-duplicate detection is cheap, definitive, and requires no ML. FP from legitimate quotes, copypasta, template responses, bot accounts; baseline by measuring cross-account quote patterns and checking for attribution markers [b261fed802a6d409].
```heuristic
PATTERN: Cross-alias exact-text matching

FOR each user account corpus:
  EXTRACT all post text
  NORMALIZE whitespace
  GENERATE hashes for text segments >100 characters
  
FOR each hash appearing >1 time:
  IF hash appears in posts from different account IDs
  THEN FLAG accounts as potentially linked
  
FP_NOTE: Legitimate causes include quoting, copypasta, template responses, bot accounts, official announcements. Baseline by measuring cross-account quote patterns and checking for attribution markers.
```
- **Heuristic: Function-word frequency fingerprinting (Burrows' Delta, reconstructed from b261fed802a6d409)**: Established academic method from Federalist Papers case. The 2000-word threshold comes from research review; some methods work on few hundred words but confidence drops. Requires closed-set scenario (true author in candidate pool). Genre shifts (technical vs personal) cause FPs [b261fed802a6d409].
```heuristic
PATTERN: Function word frequency fingerprinting

FOR target author corpus:
  EXTRACT 200 most common function words (the, of, and, to, a, in, that, upon, whilst, while, etc.)
  CALCULATE frequency per 1000 words for each
  GENERATE frequency vector
  
FOR each candidate comparison corpus:
  CALCULATE same frequency vector
  COMPUTE Burrows' Delta (standardized distance)
  
IF Delta < threshold AND corpus_size > 2000 words:
  FLAG as potential match
  
FP_NOTE: Requires closed-set scenario (true author in candidate pool). Genre shifts (technical vs personal writing) can cause false positives. Deliberate mimicry or AI generation degrades reliability. Confidence drops sharply in open-set attribution.
```
- **Heuristic: Temporal fingerprinting via posting schedule (reconstructed from b261fed802a6d409)**: Posting timestamps reveal timezone and sleep schedule. Timezone alone proves nothing but narrows candidate pools significantly. Combine with prose signals for multi-factor attribution [b261fed802a6d409].
```heuristic
PATTERN: Temporal fingerprinting via posting schedule

FOR each account:
  EXTRACT all post timestamps
  CALCULATE:
    - Mode hour-of-day (peak posting time)
    - Active hours range
    - Day-of-week distribution
    - Sleep window (largest continuous gap)
  INFER likely timezone from mode hours
  
FOR account pairs:
  IF timezone matches
  AND sleep_window_overlap > 80%
  AND day_distribution_correlation > 0.7
  THEN FLAG as same-author-candidate
  
COMBINE with prose signals for multi-factor attribution

FP_NOTE: Remote workers, shift workers, insomniacs, automated posting, VPN users deliberately shifting schedules. Timezone alone proves nothing but narrows candidate pools significantly.
```
- **Heuristic: LLM-generated text homogenization detection (reconstructed from b261fed802a6d409)**: This is inverse detection—not finding the human, but finding the AI mask. LLM fingerprints evolve with model updates; retrain periodically. FP from humans naturally using these patterns; signal is abnormal concentration and combination [b261fed802a6d409].
```heuristic
PATTERN: LLM-generated text homogenization detection

FOR text sample:
  SCORE for characteristic LLM patterns:
    - Word 'delve' frequency (elevated)
    - Tricolon structure rate (three-part lists)
    - 'It's not just X, it's Y' construction frequency
    - Em dash rate and positioning
    - Sentence complexity uniformity (low variance)
  
IF pattern_score > threshold:
  FLAG as likely AI-anonymized or AI-generated
  
FP_NOTE: Human writers can naturally use these patterns; some are regional or professional (legal, academic writing). The signal is abnormal concentration and combination. LLM fingerprints evolve with model updates.
```
- **KQL: Cross-platform account linking via exact-text match (reconstructed from b261fed802a6d409)**: Assumes unified log ingestion from multiple platforms. Requires text normalization and hash generation. High confidence when combined with temporal overlap [b261fed802a6d409].
```kql
// Cross-alias exact-text matching across platforms
let TextHashes = 
    UnifiedTextLogs
    | extend NormalizedText = replace(@'\\s+', ' ', trim(' ', Text))
    | where strlen(NormalizedText) > 100
    | extend TextHash = hash_sha256(NormalizedText)
    | project Timestamp, Platform, AccountID, TextHash, NormalizedText;
TextHashes
| join kind=inner (TextHashes) on TextHash
| where AccountID != AccountID1
| where Platform != Platform1 or AccountID != AccountID1
| summarize 
    FirstSeen=min(Timestamp),
    LastSeen=max(Timestamp),
    Platforms=make_set(Platform),
    Accounts=make_set(AccountID),
    MatchCount=count()
    by TextHash
| where MatchCount > 1
| order by MatchCount desc
```

## Pitfalls
- To hunt cross-alias activity, start with exact-text matching before stylometry—near-duplicate detection is cheap, definitive, and requires no ML. Baseline legitimate quote patterns, copypasta, and template responses first [b261fed802a6d409].
- Function-word frequency (Burrows' Delta) requires closed-set scenarios: the true author must be in the candidate pool. Open-set attribution (is this person X or someone else entirely?) has much higher error rates. Treat stylometry as narrowing tool, not definitive proof [b261fed802a6d409].
- Temporal metadata (posting timestamps) is a separate fingerprint layer that combines multiplicatively with prose analysis. Extract mode hour-of-day, sleep window, and day-of-week distribution to infer timezone and narrow candidate pools before running expensive stylometry [b261fed802a6d409].
- LLM-generated text creates a new detection class: look for homogenization patterns (delve, tricolons, uniform em-dash cadence) to identify AI-anonymized writing or astroturfing campaigns. The tell is concentration of platform-specific quirks, not individual features [b261fed802a6d409].
- Keystroke dynamics are biometric-grade but require instrumentation at the input layer. Not available in most log sources; only viable if you control the client, web app, or have fraud-detection logs from banking/financial systems [b261fed802a6d409].
- Stylometry defense is structural, not cosmetic: different personas need different punctuation defaults, connector sets, and sentence rhythm maintained consistently over time. Spot-check your own aliases for stable tells (em-dash rate, sentence-length variance, overused connectors) to audit separation [b261fed802a6d409].
- The practical attacker is not a three-letter agency—it's an obsessive individual with spreadsheets, archive.org, and search operators. Hunt for low-sophistication correlation: repeated phrases, crossposts, timestamp overlaps, username pattern reuse [b261fed802a6d409].
- Genre shifts cause false positives in function-word analysis: same author writing technical documentation vs casual forum posts shows different patterns. Control for genre or accept higher error rate [b261fed802a6d409].
- Historical attribution cases (Unabomber, J.K. Rowling, Satoshi Nakamoto) succeeded with as little as 2000 words or unique tells (inverted idioms like 'eat your cake and have it too'). Don't assume large corpus is always required; one unique tell can provide high-confidence link [b261fed802a6d409].
- When investigating cross-platform activity, correlate multiple signals: exact-text matches (definitive), temporal overlap (timezone, sleep), stylometric distance (Burrows' Delta), and manual review for unique tells. Single-method attribution is fragile [b261fed802a6d409].

## Seven-tell manual audit checklist for alias review
1. **Punctuation defaults**: em-dash vs en-dash vs double-hyphen; spacing around colons/semicolons; apostrophe handling (can't vs cannot) [b261fed802a6d409].
2. **Sentence-length variance**: calculate standard deviation of sentence lengths; low variance indicates AI or deliberate uniformity [b261fed802a6d409].
3. **Connector rotation**: track overuse of specific connectors (however, moreover, thus, whilst, upon); real writers have favorites [b261fed802a6d409].
4. **Consistent typos**: repeated misspellings or inverted idioms (e.g., 'eat your cake and have it too' instead of 'have your cake and eat it too') [b261fed802a6d409].
5. **Formatting aesthetics**: emoji use, capitalization patterns, paragraph structure, quote formatting [b261fed802a6d409].
6. **Posting times**: mode hour-of-day, active hours, largest continuous gap (sleep window) [b261fed802a6d409].
7. **Overused words**: frequency of rare words or phrases not common in general corpus; track per-author lexical signatures [b261fed802a6d409].

## Sources
- b261fed802a6d409-hunter: https://osintteam.blog/your-writing-style-is-a-fingerprint-stylometry-for-people-who-post-things-0e1d615ed6c3?source=rss----2983bc435765---4
