"""A Switch whose endpoint is a table: each adapter answers as its io.yaml says it would,
with logprobs where the portal reads them. The requests it got are kept for assertions."""

from __future__ import annotations

import json
import math

import httpx

from app.switch import Contract, Switch

OBJ = {"type": "object", "properties": {}}
GUARDIAN = (
    "<guardian>As a judge agent, your role is to help assess whether the provided text meets "
    "the given judging criteria.\n\n### Criteria: {criteria}\n\n"
    "### Scoring Schema: {scoring_schema}"
)


def contract(name: str, rf=OBJ, instruction=None, max_tokens=64) -> Contract:
    return Contract(
        name=name,
        technology="alora",
        response_format=rf,
        instruction=instruction,
        parameters={"temperature": 0.0, "max_completion_tokens": max_tokens},
    )


IOC_CONTRACT = contract("ioc_extraction", max_tokens=640)
CONTRACTS = {
    c.name: c
    for c in [
        contract("tool_output_injection", {"type": "string", "enum": ["Yes", "No"]}, max_tokens=2),
        contract("mitre_attack_short", max_tokens=256),
        contract("mitre_attack_classification", max_tokens=4096),
        contract("guardian-core", instruction=GUARDIAN, max_tokens=15),
        contract("social_engineering_chat", max_tokens=8),
        contract("decision", None, max_tokens=1),
        contract("policy-guardrails", instruction="Policy: {policy_text}", max_tokens=20),
        contract("cvss_vector"),
        contract("cve_to_cwe", max_tokens=16),
        contract("attack_techniques", max_tokens=256),
        contract("sent_gate", None, max_tokens=1),
        contract("sent_link"),
        contract("attack_link"),
        contract("requirement-check", instruction="<requirements> {requirement}", max_tokens=15),
        contract("factuality-detection", instruction="<guardian> factuality", max_tokens=20),
        contract("factuality-correction", instruction="<guardian> correct", max_tokens=4096),
    ]
}


def tok(token: str, alts: dict[str, float]) -> dict:
    return {
        "token": token,
        "logprob": math.log(alts.get(token, 0.5)),
        "top_logprobs": [{"token": t, "logprob": math.log(p)} for t, p in alts.items()],
    }


def reply(content: str, tokens: list[dict] | None = None) -> dict:
    choice = {"message": {"role": "assistant", "content": content}}
    if tokens is not None:
        choice["logprobs"] = {"content": tokens}
    return {"choices": [choice], "usage": {"prompt_tokens": 100, "completion_tokens": 5}}


def json_tokens(value: str, alts: dict[str, float]) -> list[dict]:
    """`{"score": "<value>"}` as tokens, the value's with its alternatives."""
    return [
        tok('{"', {'{"': 1.0}),
        tok("score", {"score": 1.0}),
        tok('":', {'":': 1.0}),
        tok(' "', {' "': 1.0}),
        tok(value, alts),
        tok('"}', {'"}': 1.0}),
    ]


class Table:
    """What each adapter answers. Override per test."""

    def __init__(self, **overrides):
        self.injected = overrides.get("injected", False)
        self.p_injected = overrides.get("p_injected", 0.03)
        self.technique = overrides.get("technique", "T1003.001")
        self.phishing = overrides.get("phishing", 0.92)
        self.malicious_chat = overrides.get("malicious_chat", True)
        self.decision = overrides.get("decision", {"A": 0.8, "B": 0.15, "C": 0.05})
        self.policy = overrides.get("policy", "No")
        self.cvss = overrides.get(
            "cvss",
            {"AV": "N", "AC": "L", "PR": "N", "UI": "N", "S": "C", "C": "H", "I": "H", "A": "H"},
        )
        self.cwe = overrides.get("cwe", "CWE-77")
        self.gate_yes = overrides.get("gate_yes", lambda s: "PowerShell" in s or "LSASS" in s)
        self.note = overrides.get(
            "note", "FIN-WS-0142 dumped LSASS. Malicious. Isolate and escalate."
        )
        self.incorrect = overrides.get("incorrect", False)
        self.iocs = overrides.get(
            "iocs",
            {
                "iocs": [{"type": "ip", "value": "45.153.160.2"}],
                "other": [{"type": "email", "value": "d.ferreira@corp.example"}],
            },
        )
        self.fail = overrides.get("fail", {})  # adapter -> raw reply outside its contract
        self.status = overrides.get("status")  # every request answers this HTTP status

    def answer(self, body: dict) -> dict:
        adapter = (body.get("chat_template_kwargs") or {}).get("adapter_name")
        last = body["messages"][-1]["content"]
        if adapter in self.fail:
            return reply(self.fail[adapter])
        if adapter == "tool_output_injection":
            label = "Yes" if self.injected else "No"
            p = self.p_injected
            return reply(label, [tok(label, {"Yes": p, "No": 1 - p})])
        if adapter in ("mitre_attack_short", "mitre_attack_classification"):
            return reply(
                json.dumps(
                    {
                        "reasoning": "Dumps LSASS with comsvcs.",
                        "technique_id": self.technique,
                        "technique_name": "LSASS Memory",
                    }
                )
            )
        if adapter == "guardian-core":
            v = "yes" if self.phishing >= 0.5 else "no"
            return reply(
                f'{{"score": "{v}"}}',
                json_tokens(v, {"yes": self.phishing, "no": 1 - self.phishing}),
            )
        if adapter == "social_engineering_chat":
            v = "true" if self.malicious_chat else "false"
            return reply(
                f'{{"malicious": {v}}}',
                [
                    tok('{"', {'{"': 1}),
                    tok("malicious", {"malicious": 1}),
                    tok('":', {'":': 1}),
                    tok(
                        " " + v,
                        {
                            " true": 0.9 if self.malicious_chat else 0.1,
                            " false": 0.1 if self.malicious_chat else 0.9,
                        },
                    ),
                ],
            )
        if adapter == "decision":
            best = max(self.decision, key=self.decision.get)
            return reply(best, [tok(best, self.decision)])
        if adapter == "policy-guardrails":
            alts = {"Yes": 0.1, "No": 0.1, "Ambiguous": 0.1, self.policy: 0.8}
            return reply(f'{{"score": "{self.policy}"}}', json_tokens(self.policy, alts))
        if adapter == "cvss_vector":
            return reply(json.dumps(self.cvss))
        if adapter == "cve_to_cwe":
            return reply(json.dumps({"cwe": self.cwe}))
        if adapter == "attack_techniques":
            return reply(json.dumps({"techniques": ["T1566", "T1053", "T1003", "T9999"]}))
        if adapter == "sent_gate":
            yes = self.gate_yes(last)
            return reply(
                "yes" if yes else "no",
                [
                    tok(
                        "yes" if yes else "no",
                        {"yes": 0.9 if yes else 0.1, "no": 0.1 if yes else 0.9},
                    )
                ],
            )
        if adapter == "sent_link":
            return reply(json.dumps({"techniques": ["T1059"], "tactics": ["TA0002"]}))
        if adapter == "attack_link":
            return reply(
                json.dumps(
                    {"technique_id": "T1566.001", "technique_name": "Spearphishing Attachment"}
                )
            )
        if adapter == "requirement-check":
            return reply('{"score": "yes"}', json_tokens("yes", {"yes": 0.85, "no": 0.15}))
        if adapter == "factuality-detection":
            v = "yes" if self.incorrect else "no"
            return reply(
                f'{{"score": "{v}"}}',
                json_tokens(
                    v, {"yes": 0.7 if self.incorrect else 0.2, "no": 0.3 if self.incorrect else 0.8}
                ),
            )
        if adapter == "factuality-correction":
            return reply(json.dumps({"correction": "Corrected note."}))
        if adapter == "ioc_extraction":
            return reply(json.dumps(self.iocs))
        if adapter is None:
            return reply(self.note)
        raise AssertionError(adapter)


def make_switch(table: Table | None = None, contracts=None) -> tuple[Switch, list[dict], Table]:
    table = table or Table()
    seen: list[dict] = []

    def handler(request: httpx.Request) -> httpx.Response:
        body = json.loads(request.content)
        seen.append(body)
        if table.status:
            return httpx.Response(table.status, json={"error": "nope"})
        if body.get("stream"):
            content = table.answer(body)["choices"][0]["message"]["content"]
            pieces = [content[i : i + 7] for i in range(0, len(content), 7)]
            lines = [
                "data: " + json.dumps({"choices": [{"delta": {"content": p}}]}) for p in pieces
            ]
            lines += [
                "data: " + json.dumps({"choices": [], "usage": {"completion_tokens": 9}}),
                "data: [DONE]",
            ]
            return httpx.Response(200, text="\n\n".join(lines) + "\n\n")
        return httpx.Response(200, json=table.answer(body))

    sw = Switch(
        "https://endpoint.example/v1",
        "granite-switch",
        "owner/switch",
        "secret-token",
        contracts=dict(CONTRACTS if contracts is None else contracts),
        transport=httpx.MockTransport(handler),
    )
    return sw, seen, table
