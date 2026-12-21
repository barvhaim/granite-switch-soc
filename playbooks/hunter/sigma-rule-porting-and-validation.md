---
agent: hunter
version: 1
updated: '2026-12-15'
last_confirmed: '2026-12-15'
sources: 1
claims: 22
single_source_claims: 12
uncited_claims: 10
confidence: low
from_proposal: 20261205-215537.json
---

# Porting Sigma rules to SIEM backends and validating them (Wazuh XML, plus general rules)

## When it applies
- You are batch-converting SigmaHQ or your own Sigma rules into a backend format (Wazuh XML here). For VirusTotal Livehunt YARA-X ports, see playbooks/virustotal-yara-x-process-lineage-detection.md [31be22e7aa81e0fa].
- You inherit converted rules and need to know whether they actually fire [31be22e7aa81e0fa].

## Workflow (one source; reconstructed from a practitioner post)
1. **Discover categories dynamically:** scan sigma/rules/windows for logsource.category/service values. The author found ~45–49 buckets and emits one XML file per bucket. process_creation and file_event were excluded by design [31be22e7aa81e0fa].
2. **Map fields and parent rules** to the backend's decoded fields and built-in parent IDs for your exact version. In Wazuh 4.14.0:
   - Sysmon EID 3 → 61605; registry 12/13/14 → 61614/61615/61616.
   - Security → 60001, System → 60002, Sysmon → 60004, Defender → 60005, Firewall → 60016.
   - Unmapped services fall back to 60000. Flag every rule that lands on the fallback for review [31be22e7aa81e0fa].
3. **Translate logic conservatively:**
   - A Sigma list (any) becomes a PCRE2 alternation; the `all` modifier becomes separate cumulative conditions.
   - Supported modifiers: contains, startswith, endswith, re.
   - Skip nested logic or unsupported modifiers (fail closed) rather than emitting weak full-event text matches [31be22e7aa81e0fa].
4. **Keep rule IDs stable:** store allocations in a state file (here, from 113000+), and include existing custom XML in each scan to avoid collisions [31be22e7aa81e0fa].
5. **Three-stage validation gate:**
   - (a) `xmllint --noout` for syntax.
   - (b) `wazuh-analysisd -t` for compilation.
   - (c) `wazuh-logtest` with one matching event AND one benign near-miss. Confirm phase-2 decoding, the parent SID match, and that phase 3 fires with the expected description, group, level and MITRE ID.
   - Passing (a)/(b) proves nothing about matching [31be22e7aa81e0fa].
6. Deploy by category file for controlled rollback and per-category tuning of FP and PCRE2 cost [31be22e7aa81e0fa].

## Pitfalls
- Field names depend on the installed decoders. Check that `Image` really decodes to the field you think it does in phase 2 output before trusting any mapping [31be22e7aa81e0fa].
- Parent SIDs are version-specific. Re-verify them after upgrades [31be22e7aa81e0fa].
- Review the converter's skipped/unsupported counts. Skipped rules are coverage gaps you must hand-port or accept [31be22e7aa81e0fa].
- Applies to every reconstructed rule in these playbooks: a rule is unfinished until it has fired on a positive sample and stayed quiet on a benign near-miss in your backend [31be22e7aa81e0fa].

## Sources
- 31be22e7aa81e0fa-hunter: https://osintteam.blog/automated-sigmahq-to-wazuh-xml-rule-conversion-a572082391f6?source=rss----2983bc435765---4
