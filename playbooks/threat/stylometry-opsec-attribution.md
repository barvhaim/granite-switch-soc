---
agent: threat
version: 1
updated: '2026-12-15'
last_confirmed: '2026-12-15'
sources: 1
claims: 82
single_source_claims: 28
uncited_claims: 54
confidence: low
from_proposal: 20261122-113156.json
---

# Stylometry for pseudonymous actor attribution and OPSEC assessment

## When it applies
- Linking pseudonymous identities across forums, social media, GitHub, or underground markets when infrastructure pivots are exhausted.
- Investigating darknet forum operators, ransomware negotiators, or underground market vendors who maintain multiple aliases.
- Assessing OPSEC of your own operations or personas for stylometric leakage.
- Attributing threat actor communications (Telegram posts, forum posts, ransom notes) to known individuals or groups.

## Triage signals
- Multiple pseudonymous accounts posting in similar technical domains (cryptocurrency, hacking, malware development) with no clear infrastructure overlap. [b261fed802a6d409]
- Verbatim or near-duplicate text cross-posted between aliases (fastest link, requires no specialized tooling). [b261fed802a6d409]
- Posting timestamps clustering in specific timezones or showing consistent sleep schedules across accounts. [b261fed802a6d409]
- LLM-generated text signatures (e.g., 'delve', tricolons, specific em dash usage) appearing across multiple accounts. [b261fed802a6d409]
- Closed-set scenarios where true author is likely in a small suspect pool (e.g., insider threat, limited forum membership). [b261fed802a6d409]

## Investigation path
1. **Survey historical stylometry research and foundational literature to understand function words vs. vocabulary reliability.** Function words (the, of, and, to, etc.) are more stable identifiers than vocabulary or content. Reliable attribution possible with <2000 words, sometimes just hundreds. Mosteller & Wallace 1963 demonstrated this for Federalist Papers authorship; modern reviews confirm the pattern holds across centuries and languages. [b261fed802a6d409]

2. **Review documented stylometry successes and case studies to understand method validation and cross-domain applicability.** Key cases:
   - J.K. Rowling / Robert Galbraith: JGAAP and independent analysis matched Rowling's writing to pseudonymous crime novels
   - Unabomber: Caught via inverted idiom 'eat your cake and have it too' that his brother recognized
   - Christopher Marlowe: Credited as Shakespeare co-author via big-data analysis
   - Darknet forums: Academic work successfully linked aliases via prose alone
   Method works across time periods, languages, and writing genres when corpus is sufficient. [b261fed802a6d409]

3. **Catalog specific leakage vectors: seven high-risk tells to audit.** For any pseudonymous identity, check:
   - **Punctuation defaults:** Comma placement, semicolon use, em dash vs. en dash vs. hyphen, Oxford comma presence/absence, ellipsis spacing
   - **Sentence rhythm variance:** Coefficient of variation in sentence length (burstiness). Calculate: standard deviation / mean sentence length.
   - **Connector word patterns:** Phrases like 'that said', 'basically', 'to be fair', 'in terms of'. Rotate these consciously per persona.
   - **Consistent typos:** Repeated misspellings or autocorrect artifacts that persist across posts
   - **Formatting aesthetics:** Markdown style, header levels, list formatting, code block syntax
   - **Posting timestamps/timezone patterns:** Sleep schedule reveals geographic location and time zone
   - **Overused words:** Pet phrases or vocabulary that appears at higher frequency than population baseline
   [b261fed802a6d409]

4. **For linking aliases, start with near-duplicate detection before attempting stylometric analysis.** Exact or near-exact text matching across aliases is the fastest link and requires no specialized tooling. Check:
   - Cross-posted verbatim text (copy-paste)
   - Quotes or copypasta that might appear identical (filter these as false positives)
   - Bot-generated content that creates false matches
   Hash-normalize text with lowercasing, whitespace removal, and punctuation stripping before comparison. [b261fed802a6d409]

5. **If near-duplicate fails, collect writing samples from all public surfaces for training corpus.** Aggregate from:
   - GitHub commits and PR comments
   - Discord/Telegram/Slack messages
   - Darknet forums and underground markets
   - Comment sections (Reddit, HackerNews, blog comments)
   - Product reviews
   - Social media posts (Twitter/X, LinkedIn)
   - Blog archives
   Minimum corpus size: aim for 2000+ words per candidate, though some methods work with hundreds. [b261fed802a6d409]

6. **Apply Burrows' Delta algorithm for closed-set attribution.** Implementation:
   - Extract 200 most frequent function words from combined corpus
   - Calculate frequency per 1,000 words for each function word per author
   - Standardize frequencies: (freq - mean) / std dev
   - Compute Delta: mean absolute difference between standardized frequencies
   - Lowest Delta score = most likely author
   **Critical caveat:** Works best in closed-set scenarios where true author IS in candidate pool. Genre shifts (formal vs. informal, technical vs. casual) cause false positives. [b261fed802a6d409]

7. **Enumerate detection techniques beyond Burrows' Delta.** Other methods:
   - **Character n-grams:** Spacing and punctuation patterns (bigrams, trigrams)
   - **Burstiness:** Sentence length variance (coefficient of variation)
   - **Keystroke dynamics:** Dwell time (key hold duration) and flight time (time between keys) as biometric identifiers. Used by banks for fraud detection.
   - **Near-duplicate detection:** Already covered in step 4
   Tools: JGAAP (Java Graphical Authorship Attribution Program), Peter Millican's stylometry tools. [b261fed802a6d409]

8. **Assess modern complications: LLMs and style mimicry.** Check for:
   - **LLM fingerprints:** 'delve', tricolons (three-part lists), specific em dash usage, homogenized 'AI voice'. These are distinctive tells—author traded unique fingerprint for a common tool signature.
   - **Style mimicry attacks:** Threat actors using LLMs or paraphrasing tools to mimic other writers or evade attribution. No documented successful evasion cases in provided source, but theoretically possible.
   - **Multilingual confounds:** Writing in second language may break fingerprint, but no empirical data provided.
   [b261fed802a6d409]

9. **For temporal fingerprinting, extract posting schedule and timezone patterns.** Calculate:
   - Mode hour-of-day (most common posting hour)
   - Active hours window (continuous posting period)
   - Days-of-week distribution
   - Timezone inference from sleep schedule (assume 6-8 hour gap = sleep)
   Cross-reference these patterns across suspected aliases. Consistent timezone + sleep schedule is strong evidence for identity linkage when combined with stylometry. [b261fed802a6d409]

10. **Correlate stylometry results with infrastructure pivots for stronger attribution.** Stylometry alone is hypothesis-generating in open-set scenarios. Strengthen with:
    - Infrastructure overlap (IP addresses, certificates, domains)
    - Shared tooling or code repositories
    - Cross-references in communications
    - Consistent technical knowledge or domain expertise
    Single-source stylometry claims (one card, one blog post) are leads, not facts. Require corroboration. [b261fed802a6d409]

## Detection ideas
- **Exact-text hash matching:** Normalize text (lowercase, strip whitespace/punctuation), hash, compare across accounts. Flag duplicates as potential alias links, but filter quotes/copypasta/bots as false positives. [b261fed802a6d409]
- **Temporal pattern clustering:** Calculate mode hour-of-day and active hours per account. Flag accounts with identical timezone + sleep schedule + similar writing domains as potential aliases. [b261fed802a6d409]
- **LLM fingerprint detection:** Search for 'delve', tricolons, or other LLM-specific tells in threat actor communications. When homogenized AI voice appears, the author has a tool-class fingerprint. [b261fed802a6d409]

## Takeaways
- When investigating pseudonymous actors across platforms, collect writing samples from all public surfaces (GitHub, forums, reviews, comments) as training corpus; function words and punctuation are more stable identifiers than vocabulary or content. [b261fed802a6d409]
- Cross-posted verbatim text is the fastest link between identities—always check for exact or near-duplicate matches before attempting stylometric analysis; near-duplicate detection requires no specialized tooling. [b261fed802a6d409]
- Posting timestamps are metadata fingerprints that narrow suspect pools by timezone and sleep schedule; combine with stylometry for stronger attribution in closed-set scenarios. [b261fed802a6d409]
- LLM-anonymized text has distinctive tells (e.g., 'delve', tricolons, specific em dash usage); when you see homogenized 'AI voice' patterns, the author traded a unique fingerprint for a common one—still attributable to the tool class. [b261fed802a6d409]
- Stylometry works best in closed-set scenarios where the true author is in the candidate pool; focus investigation effort on shrinking the suspect pool through other means (infrastructure, metadata) before applying stylometric methods. [b261fed802a6d409]
- Seven high-signal behavioral tells to check when linking aliases: punctuation defaults, sentence length variance, connector phrases ('that said', 'basically'), consistent typos, formatting style, posting hours, overused words—audit your own personas against these. [b261fed802a6d409]
- The defensive countermeasure that works is structural separation at persona creation: different punctuation rules, connector sets, and sentence rhythm maintained permanently across all writing in that identity—not post-hoc obfuscation. [b261fed802a6d409]

## Pitfalls
- Stylometry attribution is strongest in closed-set scenarios (true author IS in candidate pool). Open-set attribution (author could be anyone) is much weaker and prone to false positives. Use stylometry to rank suspects, not as sole evidence. [b261fed802a6d409]
- Genre shifts (formal vs. informal, technical vs. casual writing) cause false positives in stylometric analysis. Baseline each persona's genre separately before cross-comparing. [b261fed802a6d409]
- Minimum corpus size is debated: Rowling case succeeded with <2000 words, but reliability increases with volume. When corpus is <500 words, stylometry is speculative at best. [b261fed802a6d409]
- Multilingual personas may evade stylometry if writing in a second language changes function word patterns, but no empirical data confirms this. Treat as hypothesis until tested. [b261fed802a6d409]
- LLM-anonymized text trades unique fingerprints for tool-class signatures. This does NOT make attribution impossible—it shifts from individual to tool population. [b261fed802a6d409]
- Academic research on darknet alias linking exists, but specific tool names and success rates are not disclosed in the provided source. Find primary research for reproducible methods. [b261fed802a6d409]
- Keystroke dynamics (dwell/flight time) requires raw keylogger data or specialized collection. Most investigation scenarios will not have access to this biometric signal. [b261fed802a6d409]

## Open questions
- What specific stylometric tools are currently used by threat actors vs. researchers in the wild? [b261fed802a6d409]
- How effective are modern paraphrasing tools at defeating stylometric analysis without introducing LLM fingerprints? [b261fed802a6d409]
- What is the minimum corpus size required for darknet forum alias linking in practice? [b261fed802a6d409]
- How do multilingual personas affect stylometric attribution (does writing in a second language break the fingerprint)? [b261fed802a6d409]
- Are there documented cases of threat actors successfully using style transfer to frame others or evade attribution? [b261fed802a6d409]

## Sources
- b261fed802a6d409-threat: https://osintteam.blog/your-writing-style-is-a-fingerprint-stylometry-for-people-who-post-things-0e1d615ed6c3?source=rss----2983bc435765---4