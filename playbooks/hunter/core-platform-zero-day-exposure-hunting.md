---
agent: hunter
version: 1
updated: '2026-12-15'
last_confirmed: '2026-12-15'
sources: 1
claims: 13
single_source_claims: 13
uncited_claims: 0
confidence: low
from_proposal: 20261129-125421.json
---

# Mass-exploited zero-days in core platforms (PHP-class): exposure first, then post-exploitation

## When it applies
- Critical RCE in a component embedded almost everywhere (here PHP ≥5.4: CVE-2026-109618/109619), exploited in the wild on disclosure day, with exploit details withheld [5d15c045388ec8ec].

## How the case unfolded (reusable pivots)
1. Discovery: frontier AI models analysing source code found decade-old bugs whose exploitation chains were too complex for practical manual research. Assume old parsing code is no longer "probably fine" [5d15c045388ec8ec].
2. Coordinated disclosure and patch verification across researchers, the AI lab and the PHP team (Wiz, Calif, OpenAI, PHP). Fixed versions came out with the advisory [5d15c045388ec8ec].
3. Size the exposure with internet-wide scanning: about 2.58M hosts in Censys data. Run the same query against your own external ranges [5d15c045388ec8ec].
4. Watch for exploitation in CDN/WAF telemetry. Cloudflare deployed blocking rules at 03:02 UTC. Use that timestamp as the start of your hunt window and check your WAF block logs from then on [5d15c045388ec8ec].

## Investigation path
1. Inventory: hosts below the fixed builds (8.5.12 / 8.4.27 / 8.3.36 / 8.2.35; all unpatched 5.4+ including end-of-life branches). Include containers and bundled runtimes [5d15c045388ec8ec].
2. Only on those hosts: look for new .php files in upload, media and tmp directories created after disclosure, with eval/base64_decode/system/exec patterns [5d15c045388ec8ec].
3. WAF/proxy: blocked or failed attempts in the hours after the first vendor rule [5d15c045388ec8ec].
4. Expect a long tail like Log4Shell. Keep the detections in place for months [5d15c045388ec8ec].

## Detection ideas (reconstructed)
- New PHP file in a web-writable directory + vulnerable version + created after the disclosure time = high fidelity. The PHP-FPM or web server process spawning a shell is the behaviour that lasts [5d15c045388ec8ec].

## Pitfalls
- No exploit signatures have been published. Don't invent them [5d15c045388ec8ec].
- The vulnerability specialist's notes say there is at least one bug per version, so there may be several exploit paths [5d15c045388ec8ec].
- One source (Krebs). Confirm version boundaries against php.net [5d15c045388ec8ec].

## Sources
- 5d15c045388ec8ec-hunter: https://krebsonsecurity.com/2026/10/widespread-php-flaw-may-cause-many-site-outages-today/
