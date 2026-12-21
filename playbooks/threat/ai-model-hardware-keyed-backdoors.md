---
agent: threat
version: 1
updated: '2026-12-15'
last_confirmed: '2026-12-15'
sources: 1
claims: 13
single_source_claims: 13
uncited_claims: 0
confidence: low
from_proposal: 20261206-030649.json
---

# Hardware-keyed AI model backdoors (Weight2Shell): same weights, different behaviour per platform

## When it applies
- One model checkpoint (identical hash) behaves differently on different inference hardware. The proof of concept triggered an unexpected tool call (launching Calculator) on Apple Silicon but gave normal text on an NVIDIA A100. [98a346af275e20e1]
- You are evaluating third-party model weights for an agent that has tool permissions. [98a346af275e20e1]

## Triage signals
- An agent made a tool call that review testing never reproduced, and the review ran on different hardware or a different library stack. [98a346af275e20e1]

## Investigation path
1. **Reproduce on the exact deployment stack:** same hardware, drivers, libraries and precision (BF16). Run the same prompt there and on the review platform. [98a346af275e20e1]
2. **Test subnormal handling directly.** Compute 2^-130 × 2 in BF16 on both platforms. One returned zero (Mac) and the other 2^-129 (NVIDIA), i.e. one flushes subnormals to zero and the other preserves them. [98a346af275e20e1]
3. **Trace the gated MLP layers (SiLU).** Look for gate values near zero that are flushed on one platform and survive on the other. That turns a neuron on or off and changes the information flow. [98a346af275e20e1]
4. **Compare model-requested tool calls with agent execution logs per platform.** Log at the model-serving layer (what the model requested) and at the execution layer (what actually ran). A gap between the two, or between platforms, is the detection surface. [98a346af275e20e1]
5. Re-audit whenever the inference stack changes (hardware, driver, library), because the trigger condition can move. [98a346af275e20e1]

## Detection ideas
- Run behavioural test suites across every target hardware platform and alert on tool-call differences for the same checkpoint and prompt. [98a346af275e20e1]
- Baseline gate activation patterns during review and compare them in deployment. [98a346af275e20e1]

## Pitfalls
- A hash match proves the bits are the same, not that behaviour is consistent; the backdoor does not alter the weights after review. [98a346af275e20e1]
- This is a CertiK proof of concept; there are no known in-the-wild cases (one source). [98a346af275e20e1]

## Open questions
- Can static weight analysis find trained environment gates? Which other hardware pairs differ in exploitable ways? [98a346af275e20e1]

## Sources
- 98a346af275e20e1-threat: https://thehackernews.com/2026/11/new-weight2shell-attack-hides-ai.html
