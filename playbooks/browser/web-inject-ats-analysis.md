---
agent: browser
version: 1
updated: '2026-12-15'
last_confirmed: '2026-12-15'
sources: 3
claims: 14
single_source_claims: 9
uncited_claims: 0
confidence: medium
from_proposal: 20261205-171355.json
---

# Banking / e-commerce web-inject and ATS script analysis

## When this applies
- You have raw inject JS (from a bot config, a sample folder or proxy capture) that targets a bank or a checkout page, and you need the targets, the gate protocol and any automated-transfer (IBAN/beneficiary swap) logic. [8c6fe82ced948a1c, d6035be32196fe62, d566c567361b9524]

## Investigation path (ordered)
1. **Static host and string sweep first.** Grep every bank or brand hostname. Hosts with no reason to be in this target set (an ANZ host inside an Italian Poste inject) are leftovers from another inject and show that the kit is reused across regions. Also grep header comments: recovered samples often state region and target. [8c6fe82ced948a1c, d6035be32196fe62]
2. **Enumerate the gate protocol from the transport calls.** In Gozi-style jQuery injects, list every `jQuery.getScript` URL and parameter: `step` values (LOGIN, PIN, TEL, GET_DROP, GOOD_TRF, ADD_INFO), `bot_id`, `login`, `bank_name`, `data`, `amount`, `templ` and a SEPA flag. Collect all `bank_name` values because one gate serves several banks, so those values give you campaign scope. The gate answers with JavaScript that sets globals (`window.dr_data`, `window.temp_st`), so the backend decides live whether to show an overlay or let the victim through. [8c6fe82ced948a1c]
3. **Map the hook functions.** Look for `hookLogin()` / `hookPay()` and send helpers (sendLogin / sendCC / sendPIN / sendEntered). For each, record the fields captured and which step it triggers. [8c6fe82ced948a1c]
4. **Trace the ATS swap** in `makeChange()` / `replaceData()`-style functions. The real beneficiary inputs are cloned, the originals hidden and filled with mule data from GET_DROP (the threat specialist reports the order name::IBAN::BIC::city), and the victim types into the visible clones. Captured values go into `his*` variables (hisacc, hisname, hisbic, hiscity) and are reported with GOOD_TRF. A clustered `his[a-z]+` variable set is the grep anchor in obfuscated injects. [8c6fe82ced948a1c]
5. **Regional lure fingerprints.** Italian injects ask for CODICE FISCALE, a certified phone number, BancoPosta/Postepay card data and use "security measures" profile-update pretexts. Collect these strings for hunting older kits. [8c6fe82ced948a1c]
6. **Anti-conflict guard:** a `typeof X == "function"` check followed by remove/throw at the top of the file means the kit avoids double injection. [8c6fe82ced948a1c]
7. **Heavily obfuscated injects (JP banks, e-commerce overlays):** diff sibling files that share a packer (the SMBC and Seven Bank samples differed by about 200 bytes) to isolate per-target logic. Find the string-array decoder and run it instead of reading strings by hand. Check obfuscator.io output for homoglyph identifiers (a Cyrillic `е` in `indexOf`). [d6035be32196fe62, d566c567361b9524]
8. **Truncated or partial samples:** list exactly what is missing (exfiltration URL, selectors, trigger) and ask for the packed original and the analyst's deobfuscation script. [d566c567361b9524]

## Detection ideas
- Proxy: GETs to non-bank hosts carrying `step=` + `bot_id=` + `bank_name=`, responses with `Content-Type` JS that assign globals. Pivot on a bot_id across gates and bank_name values to rebuild one victim's session. [8c6fe82ced948a1c]
- YARA: hookLogin/hookPay/makeChange together with dr_data plus regional field labels. An inline base64 GIF spinner (`data:image/gif;base64,R0lGOD`) is a weak supporting string. [8c6fe82ced948a1c]
- YARA on packer fingerprints (array variable name, mangled-name shape, homoglyphs) rather than bank names, so new targets still match. Sweep proxy and sandbox captures for 90–100 KB array-then-decoder JS as well as disk. [d6035be32196fe62, d566c567361b9524]

## Pitfalls
- Delivery is usually unknown from an inject alone (extension, local banker, proxy). Record it as an open question rather than guessing. [8c6fe82ced948a1c, d566c567361b9524]
- Advice to look for MUFG and Mizuho whenever SMBC is targeted is a threat-specialist heuristic, not observed in these samples. [d6035be32196fe62]

## Sources
- 8c6fe82ced948a1c: case:Web-Injects/Gozi
- d6035be32196fe62: case:Web-Injects/Other/smbc_03_2023
- d566c567361b9524: case:Web-Injects/Other/ebay_04_2023
