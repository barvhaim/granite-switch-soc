---
agent: vuln
version: 1
updated: '2026-12-15'
last_confirmed: '2026-12-15'
sources: 1
claims: 64
single_source_claims: 39
uncited_claims: 25
confidence: low
from_proposal: 20261130-092806.json
---

# Hardware TPM Physical Attacks: RPMC Bypass and Key Extraction

## When it applies
- Auditing firmware TPM implementations on AMD and Intel systems
- Investigating physical attacks against TPM lockout counters and anti-rollback protection
- Reviewing RPMC (Replay Protected Memory Command) implementations in SPI flash chips
- Assessing BitLocker, Windows Hello, and other TPM-backed authentication mechanisms
- Analyzing secure boot and measured boot implementations that rely on TPM state

## Root cause pattern
Firmware TPMs lack internal secure storage and must persist state (lockout counters, anti-rollback data) on external flash chips. RPMC counters are intended to provide monotonic, replay-protected counters, but implementations have two classes of vulnerabilities:

1. **Firmware validation gap (AMD)**: Firmware accepts successful return codes from RPMC update operations without verifying the counter actually incremented. A hardware interposer can block updates while reporting false success, allowing unlimited TPM lockout resets. [90f84e48047fe43a-vuln]

2. **Flash chip key extraction (Winbond)**: RPMC flash chips sign counter values with HMAC keys stored internally. Voltage glitching during cryptographic operations causes key leakage in ~1 second, allowing attackers to forge arbitrary counter values. [90f84e48047fe43a-vuln]

Both vulnerabilities reduce brute-force attacks from years to hours by resetting lockout counters after every N failed attempts.

## Investigation path

### Understanding firmware TPM architecture
1. **Map TPM state storage locations**: Identify where firmware TPM stores persistent state including lockout counters, authorization data, and anti-rollback values. Firmware TPMs typically encrypt state and write to external SPI flash. [90f84e48047fe43a-vuln]
2. **Enumerate anti-rollback mechanisms**: Check if system uses RPMC, eFuses, or other monotonic counter schemes. On Linux, check `/sys/bus/pci/drivers/ccp/*/rpmc_*` for AMD systems with RPMC. [90f84e48047fe43a-vuln]
3. **Trace RPMC update code paths**: For firmware implementing RPMC, follow the code from TPM counter increment through SPI flash command construction to response handling. [90f84e48047fe43a-vuln]

### Testing firmware validation (AMD pattern)
4. **Check post-update verification**: After calling RPMC increment operation, verify whether firmware:
   - Only checks the return code (vulnerable)
   - Reads back and verifies the counter actually incremented (secure) [90f84e48047fe43a-vuln]
5. **Test with hardware interposer**: Insert custom board between processor and flash chip that intercepts RPMC_INCREMENT commands, blocks them from reaching the chip, but returns success to the processor. Check if firmware accepts the false success. [90f84e48047fe43a-vuln]
6. **Automate PIN brute-force with state rollback**: Script PIN entry attempts with KVM switch and screen OCR. After every N lockout attempts, reset TPM state via interposer. Measure time to find 4-digit or 6-digit PINs. [90f84e48047fe43a-vuln]

### Testing flash chip key extraction (Winbond pattern)
7. **Identify Winbond RPMC flash chips**: Check for Winbond 25R or 74M series chips. These store HMAC keys used to sign counter values. [90f84e48047fe43a-vuln]
8. **Apply voltage glitching**: Use voltage fault injection equipment to drop power supply voltage briefly during RPMC sign operations. Monitor for HMAC key leakage. [90f84e48047fe43a-vuln]
9. **Extract and validate key**: Captured key should allow signing arbitrary counter values. Forge RPMC_READ responses with any desired counter value and verify firmware accepts them. [90f84e48047fe43a-vuln]
10. **Test nonce reuse**: Check if firmware reuses nonce values across reboots. If yes, single key extraction persists across system restarts. [90f84e48047fe43a-vuln]

### Testing systems without RPMC
11. **Attempt simple state rollback**: On systems without RPMC, use standard SPI flash programmer to write back previously captured TPM state. Check if system detects and rejects the rollback. [90f84e48047fe43a-vuln]
12. **Compare AMD vs Intel behavior**: Intel systems without RPMC successfully detected and rejected state write-back, indicating additional anti-rollback mechanisms. AMD systems without RPMC accepted rollback. [90f84e48047fe43a-vuln]

## Variant hypotheses
- **Other Winbond secure flash families**: If 25R and 74M series are vulnerable to voltage glitch key extraction, check other Winbond RPMC-capable chips and secure flash products for similar issues. [90f84e48047fe43a-vuln]
- **Microsoft Pluton**: Researchers expect AMD firmware validation flaw affects Pluton implementations. Test Pluton-equipped systems with same interposer attack. [90f84e48047fe43a-vuln]
- **Other firmware TPM implementations**: Check ARM TrustZone-based firmware TPMs, Qualcomm systems, and other non-discrete TPM implementations for similar RPMC validation gaps. [90f84e48047fe43a-vuln]
- **Other flash chip vendors**: Test whether Macronix, Micron, Cypress/Infineon, or other vendors' RPMC implementations are vulnerable to voltage glitch key extraction. [90f84e48047fe43a-vuln]
- **Other cryptographic operations in flash chips**: If HMAC signing leaks keys during voltage glitch, test whether encryption, authentication, or other cryptographic operations in secure flash chips have similar vulnerabilities. [90f84e48047fe43a-vuln]

## Exploitation primitives
- **AMD systems with RPMC (interposer attack)**: 4-digit Windows Hello PIN brute-force reduced from 69 days (with 5-min exponential backoff) to 40 hours (5-attempt restart only, no time lockout) [90f84e48047fe43a-vuln]
- **Intel systems with Winbond RPMC (glitch attack)**: 6-digit BitLocker PIN brute-force reduced from 19 years (with 32-attempt lockout + exponential backoff) to 20 days (unlimited attempts via key forgery) [90f84e48047fe43a-vuln]
- **AMD systems without RPMC**: TPM lockout counters can be reset via simple flash write-back without any interposer or glitching [90f84e48047fe43a-vuln]

## Detection ideas
- **Physical tamper detection**: Monitor for evidence of case opening, chip desoldering, or unusual wiring on motherboards. Document baseline photos of critical systems. [90f84e48047fe43a-vuln]
- **Anomalous PIN attempt patterns**: Alert on rapid sequences of failed PIN attempts followed by successful auth without expected lockout delays. [90f84e48047fe43a-vuln]
- **TPM state rollback detection**: Log TPM counter values and PCR measurements at boot. Alert if counters decrease or PCRs unexpectedly match old values. [90f84e48047fe43a-vuln]
- **Firmware downgrade monitoring**: Track firmware versions. Alert on rollback to older vulnerable versions after AMD issues fix. [90f84e48047fe43a-vuln]
- **Boot anomalies**: Monitor for unusual boot times, failed integrity checks, or unexpected TPM initialization errors that may indicate physical tampering. [90f84e48047fe43a-vuln]

## Pitfalls
- **Physical access scope**: Vendor threat models often exclude physical attacks requiring case opening and hardware modification. Document clearly when reporting whether fixes prevent hardware downgrades or only patch the firmware validation flaw. [90f84e48047fe43a-vuln]
- **Intel vs AMD differences**: Intel systems without RPMC successfully reject state rollback via additional mechanisms. AMD systems without RPMC accept simple write-back. Don't assume both platforms behave identically. [90f84e48047fe43a-vuln]
- **Nonce reuse matters**: Intel firmware reusing the same nonce across boots turned a one-time key leak into persistent compromise. Check if challenge/nonce values are freshly generated or if compromise persists. [90f84e48047fe43a-vuln]
- **Return code is not verification**: Checking that an operation returned success is not the same as verifying it had the intended side effect (counter increment, fuse blow). The gap between these is the vulnerability. [90f84e48047fe43a-vuln]
- **Downgrade protection is critical**: If firmware update fixes validation but allows rollback to vulnerable versions, the fix is incomplete. Verify downgrade prevention. [90f84e48047fe43a-vuln]

## Code review checklist
When auditing firmware TPM or RPMC implementations:
1. Identify all persistent state storage locations (flash chips, eFuses)
2. Trace code paths for lockout counter and anti-rollback counter updates
3. Check if updates verify side effects (read-back, state transition) or only check return codes
4. Review SPI flash command construction and response parsing
5. Verify nonce/challenge generation is fresh per session, not reused
6. Check if cryptographic operations (HMAC, signing) could leak keys during glitches
7. Test state write-back with captured old state to verify rollback protection
8. Verify firmware downgrade protection prevents rollback to vulnerable versions
9. Check if interposer between processor and flash could block updates while reporting success
10. Test with voltage glitching equipment if secure flash chips perform cryptographic operations

## Real-world examples

### AMD Ryzen systems RPMC validation gap
HP OmniBook 3 with AMD Ryzen AI 5 330 processor stored firmware TPM state on RPMC-protected flash. AMD firmware accepted successful return codes from RPMC_INCREMENT commands without verifying the counter actually incremented. Hardware interposer blocked updates while reporting false success. 4-digit Windows Hello PIN 1235 found in 236 tries over 57 minutes (vs 69 days with proper lockout). [90f84e48047fe43a-vuln]

**Attack surface**: Requires physical access to open case, desolder flash chip, wire in custom interposer board. [90f84e48047fe43a-vuln]

**Exploitation**: Unlimited PIN guesses with 5-attempt restart but no time-based lockout. Script automates PIN entry via KVM switch + OCR, resets TPM state after every 5 attempts. [90f84e48047fe43a-vuln]

### Intel systems Winbond RPMC key extraction
Framework Laptop 13 with Intel Core Ultra 5 125H processor and Winbond RPMC flash. Voltage glitching during HMAC signing operations leaked the secret key in ~1 second. Forged RPMC counter values allowed unlimited BitLocker PIN guesses. Intel firmware reused same nonce at every boot, so extracted key remained valid. 6-digit PIN 123457 found in 236 tries over 6 minutes 55 seconds (vs 19 years with proper lockout). [90f84e48047fe43a-vuln]

**Attack surface**: Requires physical access, desoldering flash chip optional but easier with direct access. Voltage glitch equipment needed. [90f84e48047fe43a-vuln]

**Exploitation**: One-time key extraction enables persistent attack. Nonce reuse means key works across reboots. Forge arbitrary counter values to bypass lockout entirely. [90f84e48047fe43a-vuln]

### AMD desktop systems without RPMC
Two AMD desktop systems lacking RPMC protection accepted simple TPM state write-back via standard SPI flash programmer, resetting lockout counters without any interposer or glitching. [90f84e48047fe43a-vuln]

## Takeaways
- When auditing anti-rollback schemes with monotonic counters (RPMC, eFuses, replay-protected memory), verify that firmware checks the counter actually incremented after the update operation, not just that the operation returned success—a TOCTOU gap exists if only the return code is trusted. [90f84e48047fe43a-vuln]
- Firmware TPM implementations store persistent state externally because they lack secure storage; always trace where lockout counters and anti-rollback state live and what verifies their integrity across the trust boundary. [90f84e48047fe43a-vuln]
- Voltage glitching can extract cryptographic keys from secure flash chips during operations; look for key material in chips that must perform cryptographic operations (signing, HMAC) in response to external commands—single-glitch extraction in ~1 second indicates the key is exposed during computation. [90f84e48047fe43a-vuln]
- When reviewing anti-replay schemes, check if challenge/nonce values are freshly generated per session or if compromise persists across reboots; Intel reusing the same nonce across boots turned a one-time key leak into persistent compromise. [90f84e48047fe43a-vuln]
- When a security property depends on external hardware (flash chip counters), the interface becomes a trust boundary: validate both that the operation succeeded AND that it had the intended side effect (counter increment, fuse blow, etc.). [90f84e48047fe43a-vuln]
- To find variants: search firmware for RPMC/monotonic counter update calls, check if return value is the only verification, grep for state restore operations without integrity checks beyond cryptographic auth (which doesn't prevent replays of old authenticated states). [90f84e48047fe43a-vuln]
- Physical attacks that require case opening, chip desoldering, and custom boards are still in-scope for high-value targets despite vendor threat models excluding them; document whether fixes prevent hardware downgrades. [90f84e48047fe43a-vuln]

## Open questions
- Does the AMD firmware validation flaw affect Microsoft Pluton security core implementations?
- Will AMD's firmware update prevent downgrade attacks to vulnerable versions?
- Can the Winbond voltage glitch key extraction be performed without desoldering the chip?
- What additional anti-rollback protections do Intel systems without RPMC use that successfully detected write-back attacks?
- Are there other flash chip vendors besides Winbond vulnerable to similar voltage glitch key extraction?
- Has this technique been used in the wild; how would tamper evidence present on affected systems?
- What other cryptographic operations in secure flash chips might leak keys during voltage glitches?
- Do ARM TrustZone-based firmware TPMs have similar RPMC validation gaps?

## Sources
- 90f84e48047fe43a-vuln: https://thehackernews.com/2026/11/flash-chip-attack-bypasses-tpm-lockout.html (Technische Universität Berlin: RPMC bypass via AMD firmware validation gap and Winbond voltage glitch key extraction, TPM lockout bypass for Windows Hello and BitLocker PIN brute-force)