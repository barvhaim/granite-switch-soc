---
agent: vuln
version: 3
updated: '2026-12-15'
last_confirmed: '2026-12-15'
sources: 5
claims: 78
single_source_claims: 66
uncited_claims: 9
confidence: medium
from_proposal: 20261206-033049.json
---

# Fuzzing vs. LLM-Based Auditing: Comparative Bug Discovery in JavaScript Engines and Kernels

## When it applies
- Planning vulnerability research strategy for large C/C++ codebases (browser engines, runtimes, compilers, kernels)
- Deciding resource allocation between fuzzing infrastructure and LLM-based code auditing
- Hunting for variants of known bugs using either fuzzing or code review
- Understanding the complementary strengths of coverage-guided fuzzing vs. LLM agents
- Judging how capable frontier models are at offensive work end to end, and what that implies for patch-race timelines [5db06554fb6511d5]

## Comparative findings from Project Zero V8 study
Over six months (April–September 2026) on Chrome's V8 JavaScript engine:
- **Bug counts**: BigSleep (LLM) found 45 actionable vulnerabilities, Fuzzilli (fuzzer) found 37 [4b134cedffabe49d-vuln]
- **Production overlap**: ~25% of bugs found by both systems (20 out of 81 unique vulnerabilities). Majority found first by Fuzzilli, later by BigSleep. [4b134cedffabe49d-vuln]
- **Experimental overlap**: In controlled rediscovery of 132 historic Fuzzilli bugs, BigSleep rediscovered 62% of original bugs, found different bugs in 12% of commits, failed on 26%. With prompt variations: 70% correct bugs, 84% found *some* bug. [4b134cedffabe49d-vuln]
- **Correlation**: Bugs hard for fuzzers are also hard for LLMs (statistically significant). [4b134cedffabe49d-vuln]
- **Component breakdown**: Lower overlap for compiler bugs (Fuzzilli's specialty) vs. runtime bugs. [4b134cedffabe49d-vuln]

## OpenAI Linux kernel AI pipeline results
A five-stage agentic pipeline using an upcoming cyber-focused AI model:
- **Discovery scale**: Identified 2,308 candidate vulnerabilities, dynamically reproduced 1,724 (75% reproduction rate), generated 948 working local privilege escalation exploits and 291 information leak PoCs in 30 hours [c7e59b0d46842b63-vuln]
- **Cost economics**: $1,279 per working LPE exploit ($1,213,430 total in API credits over 30 hours) [c7e59b0d46842b63-vuln]
- **Novel techniques**: Discovered at least 10 novel exploitation techniques including new persistent elastic objects for kernel cache spraying, page grooming methods, and data-only privilege escalation techniques [c7e59b0d46842b63-vuln]
- **Disclosure velocity**: Monthly vulnerability disclosure rate more than doubled from 5,045 to 10,740 per month (January to August 2026 per Google Threat Intelligence Group) [c7e59b0d46842b63-vuln]. Another dataset (AI Science Tracker, 21 merged sources) agrees: 107,193 CVE records in 2026 vs 49,882 in 2025, with TLS/crypto-library CVEs going from 36 to 273. The card treats AI causation as unproven [fd94eacd5b3098d1].

## AI offensive capability evaluations (AISI/NCSC)
- The evaluation design was a three-tier ladder. Reuse it when judging any model or harness [5db06554fb6511d5]:
  1. Easy challenges with an initial foothold provided. Early-2026 models failed even these.
  2. Challenges with planted, known-vulnerable paths. Claude Mythos-generation models completed them, but inconsistently.
  3. A simulated hardened corporate network with no planted path. GPT Astra-generation models found and executed complex chains on their own.
- Behaviours seen at tier 3: combining information across the network, forming and testing hypotheses, and building or adapting their own tools [5db06554fb6511d5].
- Caveat: the models were tested without public guardrails, under evaluation conditions. Don't read it as a real-world attack rate [5db06554fb6511d5].
- Planning signal (one source): there is a 4-6 month lag from frontier to open-weight models, so expect tier-3 capability in open models during 2027 [5db06554fb6511d5]. Push internet-facing patch-diffing and variant work up the queue, because reconnaissance-to-exploit time is what's shrinking [5db06554fb6511d5].
- For your own hunting: deliberately look for chains built from several weak findings across components. AI agents now automate that correlation [5db06554fb6511d5].

## AI involvement signals in real findings
- Kernel patches may carry AI trailers (e.g. `Codex:gpt-5` on the netfilter CVE-2026-139281 fix). The role isn't stated, so record it as AI-assisted with an unknown stage, not AI-discovered [dcfb10888b4cb3bf].
- AI cryptanalysis: see playbooks/cryptanalysis-claim-verification.md (HAWK-256 2^64→2^38; reported by one secondary source) [fd94eacd5b3098d1].

## LLM advantages (where BigSleep and AI pipelines excel)
1. **Complex logic chains requiring reasoning**: Bugs that involve nested control flow, multiple conditions, and non-obvious preconditions. Example: TDZ (temporal dead zone) bypass involving labeled breaks in nested loop+switch constructs (crbug.com/449760249). [4b134cedffabe49d-vuln]
2. **Magic values and edge-case constants**: Bugs triggered by specific numeric values or sizes that are hard for fuzzers to hit. Example: 256MB bytecode triggering 28-bit offset field truncation in handler table (crbug.com/443765373). [4b134cedffabe49d-vuln]
3. **Unsupported or rare language features**: Constructs that fuzzers don't generate (complex destructuring, obscure syntax) but that LLMs understand from language specs. [4b134cedffabe49d-vuln]
4. **Variant analysis from fixes**: Given a bug fix commit, LLMs can reason about where similar mistakes exist by examining conditions guarding the fix and hypothesizing scenarios where the condition gives wrong answers. [4b134cedffabe49d-vuln]
5. **Security-relevant code paths**: AI pipelines can identify code paths that are both security-relevant AND reachable by low-privileged users, targeting the intersection where privilege escalation vulnerabilities concentrate. [c7e59b0d46842b63-vuln]
6. **Novel exploitation primitive discovery**: AI models discover new classes of exploitation techniques (cache spray objects, page grooming, data-only escalation paths) during exploit generation. [c7e59b0d46842b63-vuln]

## Fuzzer advantages (where Fuzzilli excels)
1. **Non-local multi-stage bugs**: Bugs requiring state built across distant code locations (graph builder + representation selector conflict in Maglev compiler, crbug.com/40076141). [4b134cedffabe49d-vuln]
2. **Compiler optimization bugs**: Interactions between multiple compiler passes, especially dead-code elimination, constant folding, and representation inference. [4b134cedffabe49d-vuln]
3. **Immunity to prompt biases**: Fuzzers don't have prompt-induced blind spots; they explore code paths regardless of developer documentation or comments. [4b134cedffabe49d-vuln]
4. **Continuous coverage expansion**: Fuzzers naturally discover new code paths over time without needing to know where to look. [4b134cedffabe49d-vuln]

## LLM-resistant bug classes
- C++ undefined behavior and compiler optimization subtleties [4b134cedffabe49d-vuln]
- Dead-code handling edge cases [4b134cedffabe49d-vuln]
- Bugs requiring simultaneous reasoning about distant code fragments (non-local bugs) [4b134cedffabe49d-vuln]
- Interactions between optimizer passes where each pass is correct in isolation but the combination is unsound [4b134cedffabe49d-vuln]

## Investigation path

### Using LLMs for code auditing
1. **Start from modified files/functions**: When rediscovering bugs from commits, focus on the modified files/functions rather than full commits. This yields higher success rates. [4b134cedffabe49d-vuln]
2. **Allow assertion failures as crashes**: Explicitly prompt the LLM to treat assertion failures as valid vulnerabilities. Many bugs manifest as failed asserts before memory corruption. [4b134cedffabe49d-vuln]
3. **Iterate with prompt variations**: Try multiple phrasings and focus areas (e.g., "find memory-safety issues," "check integer overflows," "look for type confusion"). Different prompts yield different bugs. [4b134cedffabe49d-vuln]
4. **Run multiple attempts per target**: The Project Zero experiment used 25 attempts per commit. LLM-based discovery is probabilistic; repeated queries increase yield. [4b134cedffabe49d-vuln]
5. **Check model knowledge cutoff**: For validation, compare rediscovery rates before/after the model's training cutoff to detect memorization. Gemini 3.6 flash showed no statistically significant memorization for pre-March 2026 bugs. [4b134cedffabe49d-vuln]
6. **Target security-relevant code paths reachable by low-privileged users**: This intersection is where LPE vulnerabilities concentrate and where AI models show strongest discovery rates. [c7e59b0d46842b63-vuln]
7. **Implement dynamic reproduction**: Static analysis alone has ~75% reproduction rate; validate candidates in sandboxed runtime environments with runtime evidence preserved. [c7e59b0d46842b63-vuln]

### Using fuzzers effectively
1. **Prioritize coverage-guided fuzzing for compilers**: Fuzzers excel at finding bugs in multi-pass compilers where test cases trigger interactions between optimization stages. [4b134cedffabe49d-vuln]
2. **Combine with crash clustering**: Use tools like Clusterfuzz to deduplicate and prioritize fuzzer findings. [4b134cedffabe49d-vuln]
3. **Focus fuzzer corpus on language features**: Ensure the fuzzer's grammar covers rare language constructs (async/await, proxies, decorators) to complement LLM's advantage on those features. [4b134cedffabe49d-vuln]

### Hybrid strategy
1. **Measure overlap in your target**: Production overlap (25%) is lower than experimental overlap (62%+) due to fix windows, pipeline issues, and tool evolution. Don't assume theoretical maximum overlap in practice. [4b134cedffabe49d-vuln]
2. **Allocate based on bug characteristics**: Use LLMs for logic-heavy, small-scale variant hunting (given a fix, find similar bugs). Use fuzzers for broad attack-surface coverage and compiler optimization bugs. [4b134cedffabe49d-vuln]
3. **Consider economics**: At $1,279 per working kernel LPE exploit, automated discovery is cost-effective at scale. Factor API costs and infrastructure costs into allocation decisions. [c7e59b0d46842b63-vuln]
4. **Rediscovery experiments**: To validate LLM effectiveness on your codebase, run controlled experiments: select historic bugs, attempt rediscovery with the LLM, measure success rate. [4b134cedffabe49d-vuln]
5. **Pair automated patch generation with discovery**: AI pipelines can generate patches aligned with coding styles, though human expert iteration is required for functional correctness. This narrows exploitation windows. [c7e59b0d46842b63-vuln]
6. **Benchmark your harness on the AISI ladder**: foothold-given → planted path → hardened network with nothing planted. Report which tier it clears, and how consistently. [5db06554fb6511d5]

## Variant hunting strategies

### Finding TDZ/hole-check bugs in JS engines
Look for control flow that bypasses variable initialization in conditions (labeled breaks, exceptions, early returns) combined with merge points that assume initialization across all paths (switch defaults, phi nodes). [4b134cedffabe49d-vuln]

### Finding integer truncation in offset fields
Grep for field encoding patterns with bit-width constraints (e.g., `HandlerOffsetField::encode`) and check whether maximum input sizes exceed the field capacity. In V8: handler table offsets had 28 bits (256MB max) but bytecode could reach 512MB. [4b134cedffabe49d-vuln] The same pattern shows up in kernel packet parsers (a u8 header position in netfilter IPv6 reassembly); see playbooks/kernel-netstack-preauth-lifetime-bugs.md. [dcfb10888b4cb3bf]

### Finding multi-stage compiler bugs
If stage A assumes a check exists and stage B removes it, the combination is unsound. Audit transitions like `CheckedSmiUntag` → `UnsafeSmiUntag` and representation selector optimizations. Track invariants across compiler pipeline stages. [4b134cedffabe49d-vuln]

### Finding kernel privilege escalation primitives
When auditing kernel code for privilege escalation bugs, prioritize code paths that are both security-relevant AND reachable by low-privileged users. To find novel exploitation primitives:
- Examine elastic objects suitable for cache spraying
- Analyze physical page allocation patterns for grooming opportunities
- Identify data-only paths to privilege escalation that avoid code execution [c7e59b0d46842b63-vuln]

### Variant analysis from fixes
Examine the conditions guarding a fix (e.g., `loop_builder.break_labels()->empty()`) and hypothesize scenarios where the condition gives wrong answers (labeled breaks in nested constructs, exceptions, multiple loop exits). [4b134cedffabe49d-vuln]

## Exploitation technique discovery
AI models now discover novel exploitation techniques during exploit generation. When hunting for privilege escalation variants, check for:
1. **New objects suitable for persistent kernel cache spraying**: Models discovered two new persistent elastic objects [c7e59b0d46842b63-vuln]
2. **Page allocation patterns that enable grooming**: Two new page grooming techniques were discovered [c7e59b0d46842b63-vuln]
3. **Data-only corruption paths**: Five new data-only techniques to obtain privilege escalation directly or via arbitrary write primitive, avoiding code execution detection [c7e59b0d46842b63-vuln]
4. **Type confusion opportunities**: One technique involving arbitrary type confusion was used for privilege escalation [c7e59b0d46842b63-vuln]

## Pitfalls
- **Assuming LLMs replace fuzzers**: The approaches are complementary, not substitutes. Each has distinct strengths. [4b134cedffabe49d-vuln]
- **Ignoring cost-per-bug**: The V8 study didn't compare cost efficiency (compute cost, researcher time, infrastructure). Optimize based on your resource constraints. The Linux kernel pipeline shows $1,279 per exploit is achievable at scale. [4b134cedffabe49d-vuln, c7e59b0d46842b63-vuln]
- **Model evolution**: Newer LLM generations (post-Gemini 3.6 flash) may shift overlap percentages and discovery rates. Reevaluate periodically. [4b134cedffabe49d-vuln]
- **Generalization limits**: V8 findings may not fully generalize to other targets (kernels, parsers, web apps). The Linux kernel pipeline shows similar patterns apply to kernel code but with different technique discoveries. Run your own experiments. [4b134cedffabe49d-vuln, c7e59b0d46842b63-vuln]
- **Reproduction rate expectations**: Static analysis alone achieves ~75% reproduction rate; expect 25% of candidates to fail in dynamic testing. [c7e59b0d46842b63-vuln]
- **Threat model shift**: At $1,279 per working LPE exploit, well-resourced attackers can now generate hundreds of exploits in days. Adjust patching SLA and detection window assumptions accordingly. [c7e59b0d46842b63-vuln]
- **Evaluation vs reality**: AISI ran its tests without guardrails, with an undisclosed compute budget and an unnamed target architecture. Don't infer which bug classes were exploited [5db06554fb6511d5].
- **Volume ≠ causation**: CVE-count doubling may partly reflect wider source coverage [fd94eacd5b3098d1].

## Open questions
- What is the cost-per-bug ratio between fuzzing and LLM approaches when both are optimized for efficiency? [4b134cedffabe49d-vuln]
- How will newer model generations affect overlap percentage and LLM discovery rates? [4b134cedffabe49d-vuln]
- Can LLMs be given more flexible harnesses (e.g., ability to build and run their own fuzzers) to find bugs in the hypothesized 'hard for both' category? [4b134cedffabe49d-vuln]
- Would the reverse experiment (Fuzzilli rediscovering BigSleep bugs) show similar or different overlap patterns? [4b134cedffabe49d-vuln]
- How do these findings generalize to targets beyond V8 and systems beyond Fuzzilli/BigSleep? [4b134cedffabe49d-vuln]
- What specific C++ compiler optimization bugs are inherently difficult for code-reading LLMs to spot? [4b134cedffabe49d-vuln]
- What are the specific details of the 10 novel Linux exploitation techniques discovered by the OpenAI pipeline? [c7e59b0d46842b63-vuln]
- What was the patch acceptance rate for the 948 LPE exploits reported to Linux kernel maintainers? [c7e59b0d46842b63-vuln]
- Which vulnerability classes did GPT Astra exploit in the hardened network, and how does it perform with skilled human direction? [5db06554fb6511d5]

## Sources
- 4b134cedffabe49d-vuln: https://projectzero.google/2026/10/fuzzing-v-AI.html (Project Zero comparative study of Fuzzilli vs. BigSleep on V8, April–September 2026)
- c7e59b0d46842b63-vuln: https://thehackernews.com/2026/11/openai-ai-pipeline-generates-948-linux.html (OpenAI five-stage agentic pipeline on Linux kernel: 2,308 candidates, 1,724 validated, 948 working LPE exploits, 10+ novel techniques, $1,279 per exploit, 30 hours)
- 5db06554fb6511d5: https://www.ncsc.gov.uk/blogs/major-step-change-in-ais-offensive-cyber-capability-demands-response (AISI/NCSC evaluation: GPT Astra compromising hardened network with no planted path)
- fd94eacd5b3098d1: https://hackernoon.com/ai-is-coming-for-cryptographys-hardest-problems?source=rss (CVE volume dataset, AI cryptanalysis claims)
- dcfb10888b4cb3bf: https://thehackernews.com/2026/12/critical-21-year-old-linux-kernel-flaw.html (Codex trailer on netfilter fix)
