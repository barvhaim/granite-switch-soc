---
agent: browser
version: 1
updated: '2026-12-15'
last_confirmed: '2026-12-15'
sources: 1
claims: 9
single_source_claims: 9
uncited_claims: 0
confidence: low
from_proposal: 20261205-171355.json
---

# Reversing packed Android apps with native crypto (stalkerware / companion apps)

This sits just outside browser scope, but such samples reach this queue. All claims rest on one research-sample card. [0969a8be9a5d9e68]

## When this applies
- An APK whose main DEX is encrypted at rest by a packer (libshell-super, Jiagu, Qihoo) and whose API traffic is encrypted by a native library (e.g. `libnative-lib.so` exposing JNI `NativeUtils.encrypt/decrypt`). [0969a8be9a5d9e68]

## Investigation path (ordered)
1. **Recognise the packer** from its shell library in `lib/` and a near-empty DEX. Skip static Java analysis until you have unpacked. [0969a8be9a5d9e68]
2. **Dump the DEX dynamically.** Hook `InMemoryDexClassLoader` and `DexClassLoader` with Frida. Once they fire, scan readable memory for the DEX magic `64 65 78 0a` (the threat specialist filters r-- ranges of 64 KB–32 MB). Dump the hits to `/data/local/tmp` and open them in jadx. [0969a8be9a5d9e68]
3. **Get keys statically from the native library.** Disassemble the native lib and inspect `.rodata` near the encrypt/decrypt functions for 16/32-byte runs. KidiWatch kept the AES-128-CBC key and IV at fixed offsets, with separate per-platform (Android vs iOS) keys. [0969a8be9a5d9e68]
4. **Confirm dynamically.** Hook the JNI encrypt function (plaintext in, ciphertext out) and the underlying `AES_init_ctx_iv` / EVP calls (key/IV). Hook `OkHttpClient.newCall` for full URLs. Write the captures to a JSON log. [0969a8be9a5d9e68]
5. **Capability inference:** third-party RTC SDKs (RongCloud, Agora, Twilio) point to live audio or call monitoring. Check the supporting infrastructure for transcription or LLM pipelines. [0969a8be9a5d9e68]

## Detection ideas
- Composite heuristic: packer shell lib + InMemoryDexClassLoader + JNI encrypt/decrypt symbols with an AES export + RTC SDK references. [0969a8be9a5d9e68]
- Proxy: POSTs with encrypted JSON-looking bodies to the vendor backend from OkHttp user agents. [0969a8be9a5d9e68]

## Pitfalls
- The research repo contains the analyst's own monitoring tooling (Whisper, LLM, Telegram). Do not attribute those components to the app itself. [0969a8be9a5d9e68]

## Sources
- 0969a8be9a5d9e68: case:Web-Injects/Kidiwatch/kidiwatch-monitor
