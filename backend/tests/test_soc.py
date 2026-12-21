"""Each SOC task: the request it sends (the adapter, its prompt layout and limits) and how
its reply is read."""

from __future__ import annotations

import pytest

from app import soc
from app.switch import EndpointError, UnknownAdapterError, label_probs, parse_json
from tests.fake_switch import Table, make_switch, tok


async def test_requests_name_the_adapter_and_keep_the_token_out():
    sw, seen, _ = make_switch()
    out = await soc.tool_output_injection(sw, "Triage this.", "siem.get_alert", "{}")
    body = seen[0]
    assert body["chat_template_kwargs"] == {"adapter_name": "tool_output_injection"}
    assert body["max_completion_tokens"] == 2
    # A bare string enum isn't constrained: quotes wouldn't fit in two tokens.
    assert "structured_outputs" not in body
    assert body["messages"][0]["content"].startswith(
        "User request:\nTriage this.\n\nTool `siem.get_alert` returned:\n"
    )
    assert "secret-token" not in str(out["trace"])
    assert out == {**out, "injected": False}
    assert out["probability"] == pytest.approx(0.03)


async def test_object_schemas_constrain_decoding():
    sw, seen, _ = make_switch()
    await soc.cwe_from_description(sw, "XSS in search.")
    assert seen[0]["structured_outputs"] == {"json": {"type": "object", "properties": {}}}


async def test_commands_prompt_is_the_training_layout():
    prompt = soc.commands_prompt(["whoami", "  ", "net user"])
    sep = "=" * 28
    assert (
        prompt
        == f"{soc.ATTACK_QUESTION}\n{sep}\nCommand 1:\nwhoami\n{sep}\nCommand 2:\nnet user\n{sep}"
    )


async def test_attack_from_commands_names_the_technique():
    sw, seen, _ = make_switch()
    out = await soc.attack_from_commands(sw, ["rundll32 comsvcs.dll MiniDump 688 x.dmp full"])
    assert seen[0]["chat_template_kwargs"]["adapter_name"] == "mitre_attack_short"
    assert out["technique"]["name"] == "OS Credential Dumping: LSASS Memory"
    assert out["reasoning"] == "Dumps LSASS with comsvcs."


async def test_deep_analysis_streams_the_reasoning():
    sw, seen, _ = make_switch()
    deltas: list[str] = []

    async def on_reasoning(d):
        deltas.append(d)

    out = await soc.attack_from_commands(sw, ["x"], deep=True, on_reasoning=on_reasoning)
    assert seen[0]["stream"] is True
    assert seen[0]["chat_template_kwargs"]["adapter_name"] == "mitre_attack_classification"
    assert "".join(deltas) == "Dumps LSASS with comsvcs."
    assert out["technique"]["id"] == "T1003.001"


def test_partial_reasoning_decodes_escapes_across_chunks():
    p = soc.PartialReasoning()
    text = '{"reasoning": "line one\\nquote \\" and \\u00e9 done", "technique_id": "T1"}'
    got = "".join(p.feed(text[i : i + 3]) for i in range(0, len(text), 3))
    assert got == 'line one\nquote " and é done'


async def test_guardian_formats_its_instruction_and_reads_p_yes():
    sw, seen, _ = make_switch(Table(phishing=0.92))
    out = await soc.guardian(sw, [{"role": "user", "content": "Click here"}], soc.PHISHING)
    last = seen[0]["messages"][-1]
    assert last["role"] == "user"
    assert f"### Criteria: {soc.PHISHING}" in last["content"]
    assert "If the last user's text meets the criteria" in last["content"]
    assert out["meets"] is True
    assert out["probability"] == pytest.approx(0.92)


async def test_decide_reads_a_distribution_over_letters():
    sw, seen, _ = make_switch(Table(decision={"A": 0.2, "B": 0.7, "C": 0.1}))
    out = await soc.decide(sw, "state", "Which?", ["one", "two", "three"])
    msgs = seen[0]["messages"]
    assert msgs[0]["content"] == "State:\nstate"
    assert msgs[1]["content"].startswith(
        "### DECISION\nQuestion:\nWhich?\n\nOptions:\nA: one\nB: two\nC: three"
    )
    assert seen[0]["top_logprobs"] == 20 and seen[0]["max_completion_tokens"] == 1
    assert out["choice"] == {"label": "B", "option": "two", "probability": pytest.approx(0.7)}
    assert sum(c["probability"] for c in out["choices"]) == pytest.approx(1.0)


async def test_policy_check_passes_the_policy_into_its_instruction():
    sw, seen, _ = make_switch(Table(policy="Ambiguous"))
    out = await soc.policy_check(sw, "Isolate a PCI host.", "PCI needs a ticket.")
    assert seen[0]["messages"][-1]["content"] == "Policy: PCI needs a ticket."
    assert out["complies"] == "Ambiguous"
    assert out["probabilities"]["Ambiguous"] == pytest.approx(0.8)


async def test_cvss_and_cwe():
    sw, _, _ = make_switch()
    cvss = await soc.cvss_from_description(sw, "desc")
    assert (cvss["score"], cvss["severity"]) == (10.0, "Critical")
    cwe = await soc.cwe_from_description(sw, "desc")
    assert cwe["cwe"]["id"] == "CWE-77" and cwe["cwe"]["known"]


async def test_bad_vector_is_outside_the_contract():
    sw, _, _ = make_switch(Table(cvss={"AV": "N"}))
    with pytest.raises(soc.AdapterReplyError):
        await soc.cvss_from_description(sw, "desc")


async def test_report_sentences_gate_then_link():
    sw, seen, _ = make_switch()
    text = "The actor phishes staff. It runs PowerShell at logon.\n\nThen it dumps LSASS memory."
    out = await soc.report_sentences(sw, text)
    assert [s["text"] for s in out["sentences"]] == [
        "The actor phishes staff.",
        "It runs PowerShell at logon.",
        "Then it dumps LSASS memory.",
    ]
    assert out["gate_calls"] == 3 and out["link_calls"] == 2
    first, second = out["sentences"][0], out["sentences"][1]
    assert first["techniques"] == [] and first["p_mention"] == pytest.approx(0.1)
    assert second["techniques"][0]["name"] == "Command and Scripting Interpreter"
    assert second["tactics"][0]["name"] == "Execution"
    assert seen[0]["messages"][0]["content"].startswith("Sentence from a cyber threat report:\n")


async def test_report_techniques_keeps_unknown_ids_marked():
    sw, _, _ = make_switch()
    out = await soc.report_techniques(sw, "text")
    assert [(t["id"], t["known"]) for t in out["techniques"]] == [
        ("T1566", True),
        ("T1053", True),
        ("T1003", True),
        ("T9999", False),
    ]


async def test_span_needs_a_marked_span():
    sw, _, _ = make_switch()
    with pytest.raises(ValueError, match="Mark the span"):
        await soc.span_technique(sw, "no span here")
    out = await soc.span_technique(sw, "They sent [[macro-laden documents]] to staff.")
    assert out["technique"]["id"] == "T1566.001"


async def test_factuality_corrects_only_when_flagged():
    sw, seen, _ = make_switch(Table(incorrect=False))
    out = await soc.factuality(sw, soc.note_turns("A1", "note"), [{"doc_id": "alert", "text": "x"}])
    assert out["incorrect"] is False and "correction" not in out
    assert seen[0]["documents"] == [{"doc_id": "alert", "text": "x"}]
    sw, seen, _ = make_switch(Table(incorrect=True))
    out = await soc.factuality(sw, soc.note_turns("A1", "note"), [])
    assert out["correction"] == "Corrected note."
    assert [b["chat_template_kwargs"]["adapter_name"] for b in seen] == [
        "factuality-detection",
        "factuality-correction",
    ]


async def test_unknown_adapter_and_endpoint_errors():
    sw, _, _ = make_switch(contracts={})
    with pytest.raises(UnknownAdapterError):
        await soc.cwe_from_description(sw, "x")
    sw, _, _ = make_switch(Table(status=503))
    with pytest.raises(EndpointError) as e:
        await soc.cwe_from_description(sw, "x")
    assert e.value.status_code == 503


def test_label_probs():
    tokens = [tok('{"', {'{"': 1.0}), tok(" yes", {" yes": 0.6, "no": 0.2, "maybe": 0.2})]
    assert label_probs(tokens, ["yes", "no"]) == pytest.approx({"yes": 0.75, "no": 0.25})
    assert label_probs([], ["yes", "no"]) == {}
    assert label_probs([tok("a", {"a": 1.0})], ["A"], exact=True) == {}


def test_parse_json_tolerates_fences():
    assert parse_json('```json\n{"a": 1}\n```') == {"a": 1}
    assert parse_json('Sure: {"a": 2} done') == {"a": 2}
    assert parse_json("nope") is None
