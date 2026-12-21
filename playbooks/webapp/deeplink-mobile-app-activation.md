---
agent: webapp
version: 1
updated: '2026-12-15'
last_confirmed: '2026-12-15'
sources: 1
claims: 49
single_source_claims: 20
uncited_claims: 29
confidence: low
from_proposal: 20261113-092037.json
---

# Deeplink Mobile App Activation and Browser API Command Injection

Mobile apps launched via deeplinks from web pages may auto-activate sensitive features (microphone, camera, location) when opened through specific intent schemes, bypassing intended user interaction requirements. When combined with browser APIs like Web Speech API, attackers can inject commands into voice assistants or other voice-activated features without user consent beyond an initial click.

## When this applies

- Voice assistant mobile apps (Google Assistant, Siri Shortcuts, Alexa)
- Apps with voice control or speech recognition features
- Mobile apps with BROWSABLE intents that can be triggered from web browsers
- Apps previously patched for deeplink vulnerabilities (test alternative schemes)
- Any mobile app that auto-activates sensitive permissions when launched

## Triage signals

- App supports deeplink launching via custom schemes (assistant://, myapp://, etc.)
- App has voice or microphone features that should require manual activation
- Previous vulnerability disclosures about deeplink bypasses in the same app
- BROWSABLE intent filters in AndroidManifest.xml
- Web-to-app bridging features for seamless user experience
- Apps that can be opened via market:// launcher intents

## Investigation path

1. **Review prior deeplink vulnerabilities** → Search for previous reports about the target app's deeplink handling *(via bug bounty reports, security advisories, CVE databases)* → Understand expected security design and what protections were added [264db5986230fe29-webapp]
2. **Enumerate deeplink schemes** → Test alternative ways to launch the app from a web page *(via browser JavaScript window.open() with different schemes)* → Try custom scheme (assistant://), market://launch?id=, intent://, android-app:// [264db5986230fe29-webapp]
3. **Test market:// BROWSABLE launcher** → Open the app via market://launch?id=com.target.app from a web page *(via HTML link or JavaScript)* → Check if this bypasses security controls that direct custom-scheme deeplinks enforce [264db5986230fe29-webapp]
4. **Observe auto-activation behavior** → After app launches, check if sensitive features activate without user interaction *(via app behavior observation)* → Look for microphone indicator, camera preview, location access, or other permission-gated features activating automatically [264db5986230fe29-webapp]
5. **Test Web Speech API injection** → If microphone auto-activates, use SpeechSynthesisUtterance to speak commands *(via browser JavaScript on the malicious page)* → Commands spoken by the browser may be processed by the auto-listening app [264db5986230fe29-webapp]
6. **Create persistent command channel** → Use setInterval to repeatedly issue commands *(via JavaScript loop calling speechSynthesis.speak())* → A single click can enable ongoing command injection while the app remains listening [264db5986230fe29-webapp]
7. **Test with permission states** → Repeat tests with different app permission states *(via toggling microphone permissions, voice activation settings)* → Document which configurations are vulnerable

## Common vulnerable patterns

- **market:// launcher bypass**: Apps launched via market://launch?id= may hit different code paths than custom scheme deeplinks, bypassing protections [264db5986230fe29-webapp]
- **BROWSABLE intent confusion**: Different intent launch methods may have inconsistent security checks
- **Auto-activation on app open**: Microphone, camera, or other sensitive features activating without explicit user tap when launched via certain intents
- **Voice setting inheritance**: OK Google or always-listening settings being ignored when app is deeplink-launched

## Proof of impact

- **Single-click command execution**: Show that one click on a malicious link enables command injection without further interaction [264db5986230fe29-webapp]
- **Sensitive actions**: Demonstrate high-impact commands (airplane mode toggle, settings changes, data access, payment actions)
- **Persistent exploitation**: Show commands can be issued repeatedly via setInterval, not just once [264db5986230fe29-webapp]
- **No special permissions**: Prove the attack works without special app permissions or settings
- **Real device testing**: Test on actual Android devices with current app versions, not emulators

## Detection ideas

**For defenders:**

```heuristic
Monitor for apps launched via market:// intents immediately followed by sensitive permission usage (RECORD_AUDIO, CAMERA) without corresponding UI interactions that would indicate user initiation. Alert when permission usage occurs within 2 seconds of app launch via BROWSABLE intent.
```

```heuristic
Detect browser pages that call window.open() with market:// scheme targeting voice assistant package IDs and also use speechSynthesis.speak() API within the same event handler or within 5 seconds. This pattern indicates potential deeplink-based command injection.
```

**For testing:**

```javascript
// Test harness for deeplink + speech injection
const schemes = [
  'assistant://open',
  'market://launch?id=com.google.android.apps.googleassistant',
  'intent://open#Intent;package=com.google.android.apps.googleassistant;end',
  'android-app://com.google.android.apps.googleassistant'
];

schemes.forEach(scheme => {
  window.open(scheme);
  setTimeout(() => {
    const utterance = new SpeechSynthesisUtterance('test command');
    speechSynthesis.speak(utterance);
  }, 1000);
});
```

## Pitfalls

- Not all deeplink schemes work on all Android versions; test on target's supported OS range
- Browser restrictions on window.open() may require user gesture; the attack still needs initial click [264db5986230fe29-webapp]
- Different launchers (Chrome, Firefox, Samsung Internet) may handle intents differently
- Voice assistant settings like OK Google on/off may affect behavior; test multiple configurations
- Some apps may show transient UI that closes quickly, making auto-activation hard to observe visually
- Initial bounty amounts may not reflect final severity; document similarity to higher-paid reports if reassessment is needed [264db5986230fe29-webapp]

## Related techniques

- Intent scheme URI attacks
- Universal link/App Link bypasses
- Mobile permission abuse via confused deputy
- Voice command injection via ultrasonic or hidden audio

## Real-world cases

- Google Assistant Android: market://launch?id=com.google.android.apps.googleassistant deeplink auto-activated microphone, bypassing manual press requirement. Combined with Web Speech API to inject voice commands via setInterval loop. Initial $500 bounty increased to $3,133.70 after re-evaluation. [264db5986230fe29-webapp]

## Takeaways

- When a mobile app fixes a deeplink-based vulnerability, test alternative deeplink schemes (market://, intent://, android-app://) that might launch the same app through different code paths with different security checks [264db5986230fe29-webapp]
- On Android targets, check if BROWSABLE intents to launch an app behave differently from direct deeplink opens—the market:// launcher may bypass protections that regular deeplinks have [264db5986230fe29-webapp]
- Combine browser APIs like Web Speech API with mobile app behaviors—speech synthesis can feed commands to voice assistants if microphone auto-activation is present [264db5986230fe29-webapp]
- After one click, use setInterval to repeatedly exploit a persistent condition like an auto-listening microphone, amplifying impact beyond a single command [264db5986230fe29-webapp]
- When a program initially gives a low bounty for a bypass, document the similarity to higher-paid reports in the same class to justify re-evaluation [264db5986230fe29-webapp]
- Test permission/interaction requirements on mobile apps specifically after BROWSABLE intent launches, not just direct app opens [264db5986230fe29-webapp]
- Voice assistant apps are high-value targets when accessible from web context—any auto-activation of listening is likely a security boundary violation [264db5986230fe29-webapp]

## Open questions

- What other Android apps might have similar deeplink auto-activation issues when launched via market:// intents? [264db5986230fe29-webapp]
- Are there other deeplink schemes (intent://, android-app://) that trigger the same bypass on different apps?
- What is the full scope of commands that can be executed via speech injection across different voice assistant platforms?
- How do iOS Universal Links and Custom URL Schemes compare in terms of similar auto-activation vulnerabilities?

## Sources

- [264db5986230fe29-webapp](https://ndevtk.github.io/writeups/2025/08/30/assistant/)
