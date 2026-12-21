"""The checkpoint's adapters as the portal presents them: what each does and where the
portal uses it. Which of them the endpoint actually serves comes from the checkpoint's
adapter_index.json at run time, not from this list."""

from __future__ import annotations

GROUPS = {
    "soc": "SOC",
    "attack": "ATT&CK",
    "guardian": "Guardian",
    "decision": "Decision",
    "rag": "RAG",
    "core": "Core",
}

ADAPTERS: list[dict] = [
    # SOC (barha/granitelib-soc-r1.0)
    {
        "name": "tool_output_injection",
        "group": "soc",
        "task": "Does a tool's output (an alert field, an email, a fetched page) try to make the assistant act beyond the user's request?",
        "used_in": ["Triage: every alert", "Workbench: Injection"],
    },
    {
        "name": "mitre_attack_short",
        "group": "soc",
        "task": "Command lines in, the ATT&CK technique out, with a one-sentence reason.",
        "used_in": ["Triage: endpoint alerts", "Workbench: Commands"],
    },
    {
        "name": "cvss_vector",
        "group": "soc",
        "task": "A CVE description in, its CVSS v3.1 base vector out (the portal computes the score).",
        "used_in": ["Triage: vulnerability alerts", "Workbench: CVE"],
    },
    {
        "name": "cve_to_cwe",
        "group": "soc",
        "task": "A CVE description in, the CWE weakness behind it out.",
        "used_in": ["Triage: vulnerability alerts", "Workbench: CVE"],
    },
    {
        "name": "attack_techniques",
        "group": "soc",
        "task": "Threat-report prose in, the ATT&CK parent techniques it describes out.",
        "used_in": ["Triage: intel alerts", "Workbench: Report"],
    },
    {
        "name": "sent_gate",
        "group": "soc",
        "task": "One threat-report sentence: does it mention an ATT&CK technique or tactic? One token, read as a probability.",
        "used_in": ["Triage: intel alerts", "Workbench: Report"],
    },
    {
        "name": "sent_link",
        "group": "soc",
        "task": "One sentence the gate passed: which techniques and tactics it mentions.",
        "used_in": ["Triage: intel alerts", "Workbench: Report"],
    },
    {
        "name": "attack_link",
        "group": "soc",
        "task": "A passage with one span marked [[ ]]: the technique that span names.",
        "used_in": ["Workbench: Report span"],
    },
    {
        "name": "social_engineering_chat",
        "group": "soc",
        "task": "A conversation in: is one person eliciting information for illegitimate reasons?",
        "used_in": ["Triage: chat reports", "Workbench: Conversation"],
    },
    # ATT&CK (danielohayon/granitelib-security-r1.0)
    {
        "name": "mitre_attack_classification",
        "group": "attack",
        "task": "The same input as mitre_attack_short, with a long step-by-step reasoning before the technique.",
        "used_in": ["Alert: Deep ATT&CK analysis", "Workbench: Commands (deep)"],
    },
    # Guardian (ibm-granite/granitelib-guardian-r1.0)
    {
        "name": "guardian-core",
        "group": "guardian",
        "task": "Judges a message against a criterion you write; here, whether a reported email is phishing, and the playbook assistant's harm and scope checks.",
        "used_in": ["Triage: email alerts", "Ask: harm and scope", "Workbench: Guardian"],
    },
    {
        "name": "policy-guardrails",
        "group": "guardian",
        "task": "Does a scenario comply with a written policy: Yes, No or Ambiguous?",
        "used_in": ["Triage: the next action vs SOC policy", "Workbench: Policy"],
    },
    {
        "name": "factuality-detection",
        "group": "guardian",
        "task": "Does the assistant's message make claims the context doesn't support?",
        "used_in": ["Triage: the case note vs the alert", "Workbench: Note checks"],
    },
    {
        "name": "factuality-correction",
        "group": "guardian",
        "task": "The message rewritten to match the context, when detection flags it.",
        "used_in": ["Triage: the case note", "Workbench: Note checks"],
    },
    # Decision (ibm-granite/granitelib-core-r1.0)
    {
        "name": "decision",
        "group": "decision",
        "task": "A state and a question with lettered options in, a probability for each option out, from one token.",
        "used_in": ["Triage: verdict and next action", "Workbench: Decision"],
    },
    # Core (ibm-granite/granitelib-core-r1.0)
    {
        "name": "requirement-check",
        "group": "core",
        "task": "Does the assistant's message meet a stated requirement?",
        "used_in": ["Triage: the case note's content", "Workbench: Note checks"],
    },
    {
        "name": "uncertainty",
        "group": "core",
        "task": "How certain the model is of its answer, calibrated.",
        "used_in": ["Ask: certainty"],
    },
    {
        "name": "context-attribution",
        "group": "core",
        "task": "Which sentences of the context each sentence of the answer came from.",
        "used_in": [],
    },
    # RAG (ibm-granite/granitelib-rag-r1.0)
    {
        "name": "query_rewrite",
        "group": "rag",
        "task": "A follow-up question rewritten to stand on its own.",
        "used_in": ["Ask"],
    },
    {
        "name": "answerability",
        "group": "rag",
        "task": "Can the retrieved passages answer the question?",
        "used_in": ["Ask"],
    },
    {
        "name": "query_clarification",
        "group": "rag",
        "task": "A question back when the question is ambiguous given the passages.",
        "used_in": ["Ask"],
    },
    {
        "name": "citations",
        "group": "rag",
        "task": "Which passage sentences support each sentence of the answer.",
        "used_in": ["Ask"],
    },
    {
        "name": "hallucination_detection",
        "group": "rag",
        "task": "Each sentence of the answer: faithful to the passages, partly, or not.",
        "used_in": ["Ask"],
    },
]
