---
agent: threat
version: 1
updated: '2026-12-15'
last_confirmed: '2026-12-15'
sources: 1
claims: 15
single_source_claims: 13
uncited_claims: 2
confidence: low
from_proposal: 20261206-083130.json
---

# Tracing darknet identity-document leaks back to an ID-verification SaaS vendor

## When it applies
- Driver-license or ID scans, especially with infrared/ultraviolet security layers, sold on a darknet marketplace (the Nexus case). [03939c1340568b5b]
- You need to find which vendor in a crowded verification supply chain (bars, retail, kiosks, age-verification mandates) is leaking. [03939c1340568b5b]

## Triage signals
- **IR/UV scan layers in the samples.** Ordinary photos do not have them, so they point to an ID-scanner or verification pipeline as the source. They are also worth more to forgers than plaintext PII. [03939c1340568b5b]
- **Very recent scans appearing on the market suggest live siphoning (API access or a replication tap), not an old archive dump.** [03939c1340568b5b]

## Investigation path
1. **Get samples you can verify (your own, or those of consenting people you know) from free-sample listings and examine the content and metadata.** [03939c1340568b5b]
2. **Interview the people in the samples and match scan timestamps against where and when their ID was scanned.** Krebs used about 12 friends and family to isolate IDScan.net. This is the decisive step. [03939c1340568b5b]
3. **Read the suspected vendor's public docs on retention defaults and tier gating.** IDScan.net kept all records in the cloud indefinitely by default; deletion or tokenisation only came with premium tiers. Defaults set the blast radius. [03939c1340568b5b]
4. **Disclose, then watch the market.** Publication was followed by an FBI investigation, vendor confirmation of access from 4 Apr to 2 Sep 2026, and Nexus going offline. Record market uptime around publication. [03939c1340568b5b]
5. **Survey peer vendors to tell a one-off from a design flaw.** In TIG's survey, 10 of 26 vendors publish no image-retention information, and tokenised modes are buried in docs or premium-only. [03939c1340568b5b]
6. **Cloud scoping for the vendor (other specialists' suggestions):** look for IAM principals or keys created before the breach window; one credential reading scans across many customer tenants; object reads (GetObject/blob) far above baseline for non-backup accounts; access at odd hours. [03939c1340568b5b]

## Detection ideas
- **Multi-tenant SaaS: alert when one credential reads objects across several customer tenants, or when reads exceed ~10x the account's baseline.** [03939c1340568b5b]

## Pitfalls
- **This rests on one case (one source). The 153M+ figure and the timeline come from the reporting and the vendor's admission.** [03939c1340568b5b]
- **A market going offline after publication could be operator caution or law-enforcement action. Do not treat it as attribution evidence by itself.** [03939c1340568b5b]

## Open questions
- What was the initial access vector into IDScan.net's cloud environment, and how did access last five months?
- Who runs Nexus, and have the IR/UV scans shown up in document-fraud cases?

## Sources
- 03939c1340568b5b-threat: https://krebsonsecurity.com/2026/12/lawmakers-probe-data-security-at-id-verification-firms/
