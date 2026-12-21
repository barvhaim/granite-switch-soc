---
agent: vuln
version: 1
updated: '2026-12-15'
last_confirmed: '2026-12-15'
sources: 1
claims: 56
single_source_claims: 25
uncited_claims: 31
confidence: low
from_proposal: 20261121-082910.json
---

# Android Telephony Framework: SMS/WAP Push/MMS Parsing Integer Overflows

## When it applies
- Auditing Android telephony framework code (com.android.phone, com.android.internal.telephony) that processes SMS, MMS, WAP Push, or cell broadcast messages
- Investigating denial-of-service vulnerabilities in mobile platforms that affect cellular connectivity
- Hunting for integer overflow bugs in binary message parsers before user-level message handlers
- Assessing impact of pre-authentication message processing vulnerabilities

## Root cause pattern
Android's telephony framework processes SMS, WAP Push, MMS, and cell broadcast messages at the OS level before delivering them to user-facing messaging apps. These handlers parse variable-length binary protocols (PDU formats) and perform arithmetic on attacker-controlled length/size fields to allocate buffers or index into arrays. Integer overflows in these calculations produce negative sizes or out-of-bounds indexes, causing crashes that disrupt all cellular functions including active calls. [a96f819816a8ce51-vuln]

**Trust boundary violated**: Cellular network → Android OS telephony stack. Messages from the carrier network are processed before authentication, user interaction, or app-level filtering. [a96f819816a8ce51-vuln]

## Investigation path

### Finding the bug in code
1. **Map telephony message processing entry points**: Identify all code paths in com.android.phone and com.android.internal.telephony that receive binary message data from the radio interface layer (RIL). Key classes: WapPushOverSms.java, SmsMessage.java, MmsMessage.java, CellBroadcastHandler.java. [a96f819816a8ce51-vuln]
2. **Trace PDU parsing for integer arithmetic**: For each message parser, follow the decode/parse functions that extract length/size/offset fields from the binary PDU. Look for arithmetic operations on these values before:
   - Array allocations (`new byte[size]`)
   - Buffer indexing (`buffer[offset]`, `System.arraycopy(..., length)`)
   - Loop bounds (`for (int i = 0; i < count; i++)`)
   Check whether values are validated against maximum sizes or checked for overflow before use. [a96f819816a8ce51-vuln]
3. **Check for signed/unsigned mismatches**: Android uses Java, which has only signed integers. PDU formats often use unsigned byte/short fields. Verify whether conversions from unsigned to signed are correct—e.g., reading an unsigned byte as `0xFF` should be `255`, not `-1`. Arithmetic on incorrectly-converted values can produce negative results. [a96f819816a8ce51-vuln]
4. **Test with malformed PDUs**: Craft test messages with:
   - Maximum-value length fields (`0xFF`, `0xFFFF`)
   - Length fields that cause integer overflow when added/multiplied (e.g., two `0x80000000` values summed)
   - Negative values in fields expected to be unsigned
   Monitor for NegativeArraySizeException, ArrayIndexOutOfBoundsException, or crashes in com.android.phone process. [a96f819816a8ce51-vuln]
5. **Assess impact beyond the crash**: When a telephony framework crash is confirmed, test whether:
   - Active voice calls are dropped
   - Emergency calls can be interrupted
   - Cellular data/SMS service is lost
   - The device enters a crash-reboot loop (message persists in carrier queue and re-triggers crash)
   These impacts elevate a simple DoS to critical severity. [a96f819816a8ce51-vuln]

### Reproducing on real devices
1. **Set up test devices**: Use physical Android devices (Pixel, Samsung Galaxy, etc.) running vulnerable Android versions. Emulators may not accurately reproduce telephony stack behavior. [a96f819816a8ce51-vuln]
2. **Deliver malformed message via cellular network**: Send the crafted SMS/WAP Push from a test SIM or via carrier test interface. Confirm the message reaches the telephony stack (check logcat for parsing activity). [a96f819816a8ce51-vuln]
3. **Observe system behavior**: Monitor for:
   - com.android.phone process crash (check `dumpsys` and logcat)
   - Dropped active calls
   - Loss of cellular service indicators
   - Repeated crash-reboot if message persists in queue [a96f819816a8ce51-vuln]
4. **Verify message is processed pre-app**: Confirm the vulnerability triggers before messages appear in user messaging apps (Messages, Hangouts, etc.). This demonstrates the OS-level trust boundary. [a96f819816a8ce51-vuln]

## Variant hypotheses
- **Other message types in Android telephony**: When a WAP Push parser has an integer overflow, check SMS concatenation (multi-part messages), MMS parsing (MIME multipart), and cell broadcast handlers for similar arithmetic bugs. All share the pattern of parsing variable-length binary formats from the network. [a96f819816a8ce51-vuln]
- **Sibling functions in the same parser**: If decodeWapPdu() is vulnerable, audit other functions in WapPushOverSms.java and related classes (ContentType parsing, header extraction, charset conversion). [a96f819816a8ce51-vuln]
- **iOS and other mobile OS telephony stacks**: The same PDU formats (3GPP specifications for SMS/MMS/WAP Push) are parsed on iOS, KaiOS, and feature phone platforms. Similar integer overflow patterns may exist in their implementations. [a96f819816a8ce51-vuln]
- **Carrier message queue interactions**: When a crash vulnerability exists, check whether carrier message retention/redelivery logic can repeatedly trigger it, turning a single-shot DoS into persistent unavailability. [a96f819816a8ce51-vuln]

## Exploitation details: CVE-2026-58882
**Root cause**: Integer overflow in WapPushOverSms.java's decodeWapPdu function when processing a malformed WAP Push SMS message. Arithmetic on attacker-controlled length field produces negative array size. [a96f819816a8ce51-vuln]

**Trigger**: Remote attacker sends specially-crafted WAP Push SMS to victim's phone number. No user interaction required. [a96f819816a8ce51-vuln]

**Impact**:
- com.android.phone process crashes with NegativeArraySizeException
- Drops active voice calls, including emergency calls in progress
- Temporary loss of cellular voice/data/SMS service
- Message may persist in carrier queue, causing repeated crashes on device restart or network reconnection
- Some devices enter crash-reboot loop requiring recovery mode [a96f819816a8ce51-vuln]

**Affected versions**: Android 12, 13, 14, 15, 16, 17 (before November 2026 security update). [a96f819816a8ce51-vuln]

**Patch status**: Fixed in Android 14, 15, 16, 16 QPR2, and 17 as of November 2026 bulletin. Android 12-13 have no listed fix. [a96f819816a8ce51-vuln]

**Discovery method**: Code audit by Mark Blaszczyk, reported May 2026. [a96f819816a8ce51-vuln]

## Detection ideas
- **Monitor for com.android.phone crashes with NegativeArraySizeException during message parsing**: Query Android bug reports and logcat for crashes in decodeWapPdu, dispatchWapPdu, or similar telephony stack parsing functions. Repeated crashes correlated with cellular service loss indicate potential exploitation. [a96f819816a8ce51-vuln]
- **Alert on cellular service interruptions without network-level cause**: If devices lose service while cellular towers show normal operation, check for telephony stack crashes. [a96f819816a8ce51-vuln]
- **Forensic artifact**: Malicious messages may be visible in carrier message logs (if accessible) or device telephony database before crash. Check for WAP Push messages with unusual PDU structure or length fields. [a96f819816a8ce51-vuln]

## Pitfalls
- **Detection is forensic, not preventive**: The vulnerability is exploited at the OS telephony stack level before messages reach user-visible apps. Traditional message filtering (SMS blocklists, spam detection) cannot prevent it. [a96f819816a8ce51-vuln]
- **Crash-reboot loops are high severity**: Don't dismiss telephony DoS bugs as low-impact. When carrier message queues repeatedly deliver the malicious message, devices become persistently unusable, and emergency call capability is lost. [a96f819816a8ce51-vuln]
- **Android version fragmentation**: Security updates for telephony stack vulnerabilities may not reach older Android versions (12-13 in this case) or devices with slow vendor patching. Assume extended exposure window. [a96f819816a8ce51-vuln]
- **Emulators are insufficient for telephony testing**: Real device testing with SIM cards and actual cellular network message delivery is required to reproduce telephony stack vulnerabilities accurately. [a96f819816a8ce51-vuln]

## Takeaways
- When auditing SMS/MMS/WAP Push handlers in mobile OS code, prioritize integer arithmetic in length/size calculations before array allocations—check for overflows that produce negative sizes or out-of-bounds accesses. [a96f819816a8ce51-vuln]
- Critical mobile platform code that processes messages before user interaction (telephony stack, baseband interfaces) has severe impact even for DoS bugs—interrupting emergency calls elevates severity to critical. [a96f819816a8ce51-vuln]
- To find variants of CVE-2026-58882, audit all PDU/binary message parsing in Android telephony framework (com.android.phone, com.android.internal.telephony) for integer conversions from untrusted input to array sizes, especially signed/unsigned mismatches in Java's all-signed integer type system. [a96f819816a8ce51-vuln]
- WAP Push messages are processed at the OS telephony level, not the messaging app level—trust boundary is cellular network to OS, and app-level filtering is bypassed. [a96f819816a8ce51-vuln]
- Check for crash-loop exploitation scenarios where carrier message queues or redelivery mechanisms can repeatedly trigger a crash vulnerability, turning a single-shot DoS into persistent unavailability. [a96f819816a8ce51-vuln]
- When a vulnerability affects a critical system process that auto-restarts (like com.android.phone), verify whether malicious input persists in message queues across process restarts—this amplifies DoS impact. [a96f819816a8ce51-vuln]
- For patch diffing mobile platforms, focus on changes to size/length validation in message parsers, especially conversions from network byte order or variable-length encoding to native integer types used for allocation. [a96f819816a8ce51-vuln]

## Open questions
- What is the exact integer overflow condition in decodeWapPdu—which field in the WAP Push PDU format triggers the overflow?
- Are there variants in other message-parsing functions within Android telephony (MMS, SMS concatenation, cell broadcast)?
- How does carrier message retention/redelivery interact with the crash—can attackers force persistent DoS by exploiting carrier retry logic?
- What is Google's patch for Android 12-13 devices, or are those versions permanently vulnerable?
- Is the same parsing code (or similar integer overflow patterns) present in other mobile OS telephony stacks (iOS, KaiOS)?
- Can the vulnerability be chained with other exploits to achieve code execution, or is it strictly limited to DoS?

## Sources
- a96f819816a8ce51-vuln: https://www.techrepublic.com/article/news-android-sms-of-death-cve-2026-58882-patch/ (CVE-2026-58882: Android WAP Push integer overflow in decodeWapPdu, NegativeArraySizeException, com.android.phone crash, emergency call disruption, Android 12-17, November 2026 patch, discovered by Mark Blaszczyk)