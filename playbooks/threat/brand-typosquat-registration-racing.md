---
agent: threat
version: 1
updated: '2026-12-15'
last_confirmed: '2026-12-15'
sources: 1
claims: 21
single_source_claims: 21
uncited_claims: 0
confidence: low
from_proposal: 20261129-123218.json
---

# Brand typosquat registration racing (lookalikes registered within 24h of new brand domains)

## When it applies
- A brand launches campaign microsites (patient-savings programmes, sweepstakes, rebates, claims portals, legal settlements) and one-character variants show up almost at once. [4eb36029cd4dedbb]
- Hunting typosquats that make money from PPC parking, fake search portals or scam blogs, which could switch to phishing later. [4eb36029cd4dedbb]
- Symantec saw this from August 2026 onward: 25 domains impersonating Abbott, Bayer, CarMax, McDonald's, P&G and Sanofi (one source). [4eb36029cd4dedbb]

## Triage signals
- The legitimate domain is registered through a brand-protection registrar (CSC, MarkMonitor), and a one-character variant appears via a China-based registrar the next day, often before the public launch. Example: CarMax claims domains registered 26 Aug, the singular variants on 27 Aug. [4eb36029cd4dedbb]
- Variant types: a dropped letter (claims → claim), a collapsed double letter, or one substituted letter. [4eb36029cd4dedbb]
- Content: parked pages with PPC feeds, deceptive search portals leading to scam blogs, or brand-themed blogs with ads routing to scams. [4eb36029cd4dedbb]

## Investigation path
1. **Cluster by registration timing, not content.** Pair each brand domain with candidate lookalikes and compute the time between registrations. A consistent gap of under 24h across several brands means an automated pipeline: it watches new registrations, filters on brand-protection registrars, generates variants and registers them automatically. [4eb36029cd4dedbb]
2. **Compare registrar metadata (WHOIS/RDAP) between each legitimate and lookalike pair.** In this case the legitimate side was always CSC or MarkMonitor and the lookalike side a China-based registrar. A consistent registrar pairing lets you find the rest of the operation. [4eb36029cd4dedbb]
3. **Generate variants programmatically.** Join new-registration feeds against your brand list where Levenshtein distance = 1. [4eb36029cd4dedbb]
4. **Rank by the kind of site being copied.** Campaign sites that users type by hand from printed material, and that expect personal information, matter more than corporate homepages. [4eb36029cd4dedbb]
5. **Visit and record content, then keep watching.** One DNS or content change can turn PPC parking into credential harvesting or malware. Re-check on a schedule and pivot on shared nameservers and PPC feeds. [4eb36029cd4dedbb]
6. **Look back for victims:** search proxy/DNS logs for campaign-pattern domains missing a plural (regex like `claim[^s]`, `saving[^s]`, `rebate[^s]`) that are not on your known-good list. [4eb36029cd4dedbb]

## Detection ideas
- Registration feed alert: China-based registrar, created within 24-48h of a CSC/MarkMonitor-registered brand domain, edit distance 1. [4eb36029cd4dedbb]
- Two collection points: the registration feed catches the setup, and proxy/DNS logs catch the victims. [4eb36029cd4dedbb]
- Defensive: brands should pre-register the obvious singular/plural and dropped-letter variants of campaign domains before launch. [4eb36029cd4dedbb]

## Pitfalls
- Low-value monetisation today (PPC) does not make a domain benign tomorrow. [4eb36029cd4dedbb]
- The registrar names and the full 25-domain list are not in the write-up, and attribution to a single actor is inferred from timing consistency. [4eb36029cd4dedbb]
- Racing the registration means the lookalike can exist before the real site goes live, so content-based brand monitoring will miss it. [4eb36029cd4dedbb]

## Open questions
- Which China-based registrar(s)? Are other brand-protection registrars watched too? [4eb36029cd4dedbb]
- How does the pipeline see CSC/MarkMonitor registrations so quickly (zone files, CT logs, RDAP polling)? [4eb36029cd4dedbb]
- Has any of the 25 domains switched to phishing? [4eb36029cd4dedbb]

## Sources
- 4eb36029cd4dedbb-threat: https://www.infosecurity-magazine.com/news/typosquatters-target-new-brand/
