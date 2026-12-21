---
agent: webapp
version: 1
updated: '2026-12-15'
last_confirmed: '2026-12-15'
sources: 1
claims: 67
single_source_claims: 35
uncited_claims: 32
confidence: low
from_proposal: 20261130-022622.json
---

# Phone-Based Authentication PIN Bruteforce

Conference calling, remote control, and VOIP authentication systems that use short numeric PINs without rate limiting can be bruteforced via parallel API-driven phone calls. Call duration serves as an authentication oracle (immediate hangup = wrong PIN, continued call = correct PIN), enabling automated discovery of valid credentials.

## When this applies

- Conference calling systems with dial-in phone numbers + PIN authentication
- Smart home and IoT remote control via phone (TV remotes, device pairing)
- VOIP services with numeric password/PIN authentication
- Two-factor authentication via phone call with PIN entry
- Any phone-based authentication using short numeric codes

## Triage signals

- Phone numbers provided for remote access with numeric PIN/password
- Authentication happens via DTMF tone entry (phone keypad input)
- No explicit rate limiting mentioned in documentation
- Ability to make parallel calls to same destination
- Call-in features that work "anytime" rather than only during scheduled events
- Short PIN length (4-5 digits = 10,000-100,000 combinations)
- International variants with different PIN lengths

## Investigation path

### Map phone number allocation patterns

1. **Service provides dial-in phone numbers** → Create multiple accounts/meetings and collect assigned numbers *(via service's web interface or API)* → Check if numbers are reused, sequential, or predictably allocated [6895101fc135d393-webapp]
2. **Identify carrier and ownership** → Query carrier information for discovered numbers *(via Twilio Lookup API, NumVerify, or HLR lookup services)* → Identify carrier-specific strings or ownership patterns that distinguish service numbers from generic VOIP [6895101fc135d393-webapp]
3. **Search for existing numbers** → Use carrier identifier to find more numbers *(via Google Search on carrier name, spam tracking sites, phone number databases)* → Discover numbers not directly assigned to you [6895101fc135d393-webapp]
4. **Test international variants** → If service operates globally, test number allocation in different countries *(via changing account country settings and creating meetings)* → Some regions may assign sequential ranges rather than random numbers [6895101fc135d393-webapp]
5. **Enumerate sequential ranges** → If sequential allocation found, increment/decrement discovered numbers *(via carrier lookup or test calls)* → One valid number may reveal hundreds more [6895101fc135d393-webapp]

### Test PIN authentication strength

1. **Determine PIN length** → Review documentation or test authentication flow *(via manual phone call)* → Count digits required, check if length varies by region [6895101fc135d393-webapp]
2. **Calculate bruteforce feasibility** → Estimate total combinations and time required *(via mathematical calculation)* → 4 digits = 10,000 combinations; 5 digits = 100,000 combinations [6895101fc135d393-webapp]
3. **Test multiple PIN entry** → During single call, attempt to enter multiple PINs rapidly *(via DTMF tone generation)* → Check if system accepts multiple attempts without disconnecting [6895101fc135d393-webapp]
4. **Identify authentication oracle** → Measure call duration for wrong vs correct PIN *(via manual testing with known valid and invalid PINs)* → Wrong PIN typically causes immediate hangup; correct PIN continues call [6895101fc135d393-webapp]

### Implement parallel bruteforce

1. **Select VOIP API for automation** → Choose service supporting programmable calls *(via Twilio Voice API, Bandwidth.com API, or similar)* → Ensure API supports DTMF tone generation and call status webhooks [6895101fc135d393-webapp]
2. **Script parallel call generation** → Create script to initiate multiple simultaneous calls *(via API client in Python/Node.js)* → Distribute PIN attempts across parallel calls to bypass per-connection limits [6895101fc135d393-webapp]
3. **Optimize PIN entry per call** → Send multiple PINs per call without waiting for rejection *(via DTMF tone sequence)* → If system accepts 3 PINs before hangup, reduce total calls needed by 66% [6895101fc135d393-webapp]
4. **Monitor call duration as oracle** → Set up webhook to capture call completion events *(via API webhook configuration)* → Flag calls lasting longer than wrong-PIN baseline (e.g., >25s when wrong PINs disconnect at ~17s) [6895101fc135d393-webapp]
5. **Execute bruteforce** → Run parallel calls covering PIN space *(via automated script execution)* → Monitor for calls that don't disconnect immediately, indicating correct PIN [6895101fc135d393-webapp]

### Exploit discovered credentials

1. **Join meeting/session early** → If service allows joining before scheduled time, bruteforce can run hours in advance *(via phone call at any time)* → This avoids disrupting live events and extends attack window [6895101fc135d393-webapp]
2. **Demonstrate unauthorized access** → Use discovered number+PIN to join actual meeting *(via phone call or web interface if PIN works there too)* → Document ability to listen to confidential discussions [6895101fc135d393-webapp]
3. **Test credential persistence** → Check if same PIN works across multiple sessions *(via repeated calls over time)* → Recurring meetings often keep same credentials indefinitely [6895101fc135d393-webapp]

### Test caller ID spoofing for impersonation

1. **Identify phone number masking behavior** → Join meeting and observe how caller ID is displayed *(via legitimate participation)* → Note format like "555-XXXX-XX55" where only some digits are masked [6895101fc135d393-webapp]
2. **Search for matching numbers** → Find purchasable numbers matching the masked pattern *(via VOIP provider marketplaces using regex)* → Numbers costing $0.35-$5 may appear identical when masked [6895101fc135d393-webapp]
3. **Test impersonation** → Use spoofed number to join and check participant list display *(via call with purchased number)* → If masking makes numbers indistinguishable, impersonate legitimate users [6895101fc135d393-webapp]

## Common vulnerable patterns

- **4-digit PINs**: Only 10,000 combinations, feasible to bruteforce in 25 minutes with parallel calls [6895101fc135d393-webapp]
- **No rate limiting on parallel calls**: Each call attempt is independent, allowing hundreds of simultaneous attempts
- **Call duration oracle**: Wrong credentials cause immediate disconnect; correct credentials continue call [6895101fc135d393-webapp]
- **Multiple PIN entry per call**: System accepts 3+ PIN attempts in one call without disconnecting, reducing total calls needed [6895101fc135d393-webapp]
- **Persistent credentials**: Recurring meetings use same PIN indefinitely, so discovered credentials remain valid [6895101fc135d393-webapp]
- **Anytime access**: Can bruteforce at any time, not just during scheduled events [6895101fc135d393-webapp]

## Proof of impact

- **Credential discovery**: Document successful PIN bruteforce with time taken and cost
- **Unauthorized meeting access**: Join actual confidential meeting without invitation
- **Privacy violation**: Demonstrate ability to listen to sensitive discussions (corporate, government, healthcare)
- **Persistence**: Show credentials work across multiple sessions over time
- **Impersonation**: If caller ID spoofing tested, show indistinguishable appearance in participant list
- **Scale**: Prove technique works against entire phone number range, not just one meeting

## Detection ideas

```heuristic
Alert on multiple failed authentication attempts (wrong PIN entries) from the same phone number or to the same meeting phone number within a short time window (e.g., >10 failed PIN attempts in 5 minutes).
```

```heuristic
Alert on unusual call patterns: multiple simultaneous calls to the same meeting phone number from different caller IDs, especially if calls are short-duration (~10-20 seconds indicating wrong PIN hangups).
```

```heuristic
Alert on attendees joining meetings significantly before scheduled start time (>1 hour early) via phone, especially for recurring meetings where bruteforce can occur undetected.
```

```heuristic
Monitor for sequential phone number probing: calls to sequential numbers in known service ranges within short timeframes.
```

## Pitfalls

- Parallel calling at scale may be expensive; calculate costs before full execution (Twilio ~$0.013/min US)
- Testing on production meetings may disrupt legitimate users; use test accounts or off-hours
- Some programs consider phone-based testing out of scope; verify rules allow VOIP/phone testing
- Call audio processing is unnecessary; duration oracle is simpler and more reliable
- International number testing may incur higher costs; check rates before execution
- Some carriers may flag/block high-volume calling patterns as abuse
- Testing may require specific network positions or caller ID capabilities; use authorized VOIP providers

## Related techniques

- SMS OTP bruteforce
- Two-factor authentication bypass via phone
- Caller ID spoofing for social engineering
- VOIP enumeration and fingerprinting

## Real-world cases

- Google Meet PSTN dial-in (Google VRP): US dial-in numbers used weak 4-digit PINs without rate limiting. Researcher bruteforced PINs in 25 minutes for $16 by making parallel Twilio API calls, trying 3 PINs per call, using call duration as oracle (17s = wrong, 27s+ = success). Discovered ~15 active meetings per bruteforce run. International variants (Australia, Spain) used 5-digit PINs but allocated numbers sequentially in batches. Phone number impersonation possible by purchasing numbers matching masked display format (555-XXXX-XX55) for $0.35. Could join recurring meetings hours early to bruteforce without detection. Google increased US to 13-digit global PIN post-disclosure. [6895101fc135d393-webapp]

## Open questions

- How many parallel calls could the global 13-digit PIN number support before DoS? [6895101fc135d393-webapp]
- Do other video conferencing platforms (Teams, Webex, Zoom) have similar phone dial-in weaknesses?
- What specific fixes were reverted due to customer complaints? [6895101fc135d393-webapp]
- Are there other Google services using phone-based authentication with similar patterns?

## Takeaways

- When testing phone-based authentication, check call duration as an authentication oracle instead of processing audio - wrong credentials often result in immediate hangup while correct ones continue the call [6895101fc135d393-webapp]
- For services with international variants, compare authentication strength across regions - weaker implementations in specific countries can be exploited globally (US had 4 digits, Australia/Spain had 5) [6895101fc135d393-webapp]
- Test if sequential number ranges exist by incrementing/decrementing discovered identifiers - batch allocation by telecoms creates predictable patterns in VOIP services [6895101fc135d393-webapp]
- When rate-limiting blocks single attempts, check if parallel requests from different sources bypass the limit - VOIP APIs enable hundreds of simultaneous calls [6895101fc135d393-webapp]
- For authentication bypass, look for time-based access: if you can join 'anytime' after creation rather than only during the scheduled event, bruteforce becomes feasible over hours/days [6895101fc135d393-webapp]
- Check HLR/carrier lookup APIs (Twilio Lookup, NumVerify) to fingerprint phone number ownership patterns and find more targets of the same type [6895101fc135d393-webapp]
- Test if you can input multiple authentication attempts in one session without waiting for rejection - sending 3 PINs at once reduced bruteforce time by 60% [6895101fc135d393-webapp]

## Sources

- [6895101fc135d393-webapp](https://www.martinvigo.com/googlemeetroulette/)