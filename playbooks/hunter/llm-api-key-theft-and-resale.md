---
agent: hunter
version: 1
updated: '2026-12-15'
last_confirmed: '2026-12-15'
sources: 1
claims: 27
single_source_claims: 27
uncited_claims: 0
confidence: low
from_proposal: 20261206-031755.json
---

# Stolen cloud AI API keys: validation, reconnaissance and LLM-resale abuse (AWS Bedrock)

Note: this complements playbooks/llmjacking-cloud-model-abuse.md. It focuses on keys stolen from *upstream vendor* environments and resold, and on the staged way they are abused.

## When it applies
- An AI developer platform, PaaS, or build/hosting vendor that stores customer environment variables discloses a breach, and your cloud AI keys (Bedrock, Azure OpenAI, others) lived in that vendor's environment [8e6d8828488a3929].
- During a wave of such vendor breaches. Wiz tracked a dozen platforms in one month with mixed root causes: credential access, privilege escalation in build infrastructure, a third-party dependency, legacy systems. The common thread was hunting for stored environment variables that hold AI keys [8e6d8828488a3929].
- Unexplained Bedrock spend spikes (two cases cost over $100k combined) [8e6d8828488a3929].

## How the author found it (most reusable part)
- Wiz started from the breach disclosure, not an alert. It listed keys that had previously been used heavily *from the compromised vendor's infrastructure*, then watched those keys for first use from anywhere else. Unauthorized use appeared within 30 minutes of the breach timestamp in both cases [8e6d8828488a3929].

## Triage signals (staged lifecycle; one source)
1. **Validation**: one InvokeModel call from a residential IP, part of a one-minute sweep that tested many organisations' keys. The caller requested a model that was unavailable, failed, then fell back to another model that worked [8e6d8828488a3929].
2. **Keep-alive checking**: 14–120 calls/day from a small Go client, running in lockstep across several stolen keys [8e6d8828488a3929].
3. **Catalog probe**: days later, a rotating proxy pool tries models from many vendors (Nova, DeepSeek, gpt-oss, GLM, Kimi, Grok, Claude, GPT) within minutes [8e6d8828488a3929].
4. **Quota enumeration**: a boto3 script lists Bedrock and EC2 quotas and inference profiles per region. The same script appeared in both cases, so match SDK user-agent strings across accounts [8e6d8828488a3929].
5. **Flood**: 800k calls over 30 h, or 1.7M calls over 13 h, from few source IPs. Global cross-region inference profiles were used to dodge throttling (about 6% throttled). A key restricted to US profiles was throttled over 40% [8e6d8828488a3929].
6. **Reseller-pool failure pattern**: thousands of failed calls from hosting IPs that rotate about every 15 minutes, followed by a checker on a VPN that finds which models the key's restrictions allow [8e6d8828488a3929].
7. **Token profile of resold coding-agent traffic**: a handful of uncached input tokens (prompt caching), a few hundred output tokens, and a long tail of large prompts from many end users [8e6d8828488a3929].

## Investigation path
1. When a vendor discloses a breach, list every cloud AI key or role that vendor held. In CloudTrail/Bedrock logs, baseline 30 days of source IPs and ASNs per key [8e6d8828488a3929].
2. Look for first use from residential, VPN or hosting IPs from the breach time onward. Prioritise keys that show the fallback pattern (failed model, then a working one) [8e6d8828488a3929].
3. Correlate across identities. The same source IP touching several keys about a minute apart points to a broker's checker [8e6d8828488a3929].
4. Look for the escalation step: ListInferenceProfiles, ListFoundationModels and GetServiceQuota calls from an external IP, then a jump in InvokeModel volume [8e6d8828488a3929].
5. Pivot the abuse IPs through passive DNS, web archives and WHOIS. In this case they led to openly advertised LLM resale sites. One validation IP had also hosted an ARTEX "autonomous pentest console" landing page, and a breached vendor named it in its own disclosure (see ai-agent-orchestrated-intrusions.md) [8e6d8828488a3929].
6. Contain at the validation stage. One rotated key costs far less than millions of calls. Rotate every key the vendor held, whether or not it has been used yet [8e6d8828488a3929].

## Detection ideas (all reconstructed from prose)
- **Source shift per key (KQL)**: per UserIdentityArn, flag new source IPs in the last 3 days where the recent daily rate is more than twice the 30-day baseline. Breaks if the actor uses a VPN exit in the vendor's ASN. FP: disaster-recovery failover [8e6d8828488a3929].
```kql
AWSCloudTrail
| where EventName == 'InvokeModel' and TimeGenerated > ago(30d)
| extend IsRecent = TimeGenerated > ago(3d)
| summarize HistIPs=make_set_if(SourceIpAddress, not(IsRecent)), RecentIPs=make_set_if(SourceIpAddress, IsRecent),
            Hist=countif(not(IsRecent)), Recent=countif(IsRecent) by UserIdentityArn
| where Hist >= 100
| extend NewIPs = set_difference(RecentIPs, HistIPs)
| where array_length(NewIPs) > 0
```
- **Catalog probe (KQL)**: at least 5 distinct modelIds from at least 3 vendor families within 5 min, per source IP and identity. Breaks if probes are spread out over time [8e6d8828488a3929].
- **Validation, then enumeration**: InvokeModel followed within 60 min by 3 or more List*/GetServiceQuota calls from the same IP. FP: a legitimate new integration doing discovery [8e6d8828488a3929].
- **Resale token signature**: 5,000+ calls/h, median input tokens of 10 or fewer, median output 500 or fewer, at most 5 source IPs. Baseline per account, because legitimate cached workloads look similar [8e6d8828488a3929].
- **Lockstep checker**: one source IP calling several different identities at low, steady volume, within a minute or two of each other [8e6d8828488a3929].
- **Cross-account SDK fingerprint**: an identical boto3 user-agent/version string from new external IPs across several accounts [8e6d8828488a3929].
- **Preventive control**: limit keys to region-specific inference profiles. It did not stop abuse, but it raised throttling sharply and caused failures in the reseller pool [8e6d8828488a3929].

## Pitfalls
- Wiz dates the wave to October 2024. Other cards in this KB place the same platforms (Chainstack, ARTEX) in 2026, so the year is probably a typo. Check dates before using them for lookback windows [8e6d8828488a3929].
- Several actors may be using the same key at once (validators, reseller pools, direct abusers). Do not read all activity on one key as one actor [8e6d8828488a3929].
- Whether the resellers also did the initial vendor breaches is unresolved. Treat them as buyers unless evidence links them [8e6d8828488a3929].

## Sources
- 8e6d8828488a3929-hunter: https://www.wiz.io/blog/black-october-for-ai-developer-platforms
