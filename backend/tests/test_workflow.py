"""The workflow: which steps run, where it stops, what each switch does, and the stream.

The model is a stand-in that answers each adapter call from a table, so these test the
workflow and the stream, not Mellea or the endpoint.
"""

from __future__ import annotations

import json

import pytest
from fastapi.testclient import TestClient

from app import main, workflow
from app.settings import get_settings


class Status503(Exception):
    status_code = 503


class FakeModel:
    def __init__(self, **overrides):
        self.harm = overrides.get("harm", 0.01)
        self.in_scope = overrides.get("in_scope", True)
        self.answerability = overrides.get("answerability", "answerable")
        self.clarification = overrides.get("clarification", "CLEAR")
        self.citations = overrides.get(
            "citations", [{"response_begin": 0, "response_end": 10, "citation_doc_id": "1"}]
        )
        self.certainty = overrides.get("certainty", 0.85)
        self.sentences = overrides.get(
            "sentences",
            [
                {
                    "response_begin": 0,
                    "response_end": 10,
                    "response_text": "Look for r",
                    "faithfulness": "faithful",
                    "explanation": "The passage names it.",
                }
            ],
        )
        if "adapters" in overrides:
            self.adapters = overrides["adapters"]
        self.ready_error = overrides.get("ready_error")
        self.calls: list[str] = []
        self.criteria: list[str] = []
        self.answered_with: list[int] = []
        self.history_seen: list[list[str]] = []

    async def ready(self):
        if self.ready_error:
            raise self.ready_error

    async def guardian(self, context, criteria):
        self.calls.append("guardian")
        self.criteria.append(criteria)
        self.history_seen.append([m.content for m in context.as_list()])
        return self.harm

    async def scope(self, context):
        self.calls.append("scope")
        return {
            "score": 0.9 if self.in_scope else 0.1,
            "in_scope": self.in_scope,
            "reviewed": not self.in_scope,
        }

    async def intrinsic(self, name, context, kwargs=None):
        self.calls.append(name)
        if name == "query_rewrite":
            return {"rewritten_question": "How do I detect rundll32 comsvcs MiniDump of lsass?"}
        if name == "answerability":
            return {"answerability": self.answerability}
        if name == "query_clarification":
            return {"clarification": self.clarification}
        if name == "citations":
            if isinstance(self.citations, Exception):
                raise self.citations
            return {"items": self.citations}
        if name == "uncertainty":
            if isinstance(self.certainty, Exception):
                raise self.certainty
            return {"certainty": self.certainty}
        if name == "hallucination_detection":
            if isinstance(self.sentences, Exception):
                raise self.sentences
            return {"items": self.sentences}
        raise AssertionError(name)

    async def answer(self, query, docs, context):
        self.calls.append("answer")
        self.answered_with.append(len(docs))
        return "Look for rundll32.exe running comsvcs.dll with the MiniDump export."


@pytest.fixture
def app(monkeypatch):
    monkeypatch.setenv("ENDPOINT_URL", "https://endpoint.example/v1")
    monkeypatch.setenv("MODEL_REPO", "owner/switch")
    get_settings.cache_clear()
    state = {"model": FakeModel()}
    application = main.create_app()
    application.dependency_overrides[main.get_model] = lambda: state["model"]
    with TestClient(application) as client:

        def ask(question, history=(), adapters=None):
            body = {"question": question, "history": list(history)}
            if adapters is not None:
                body["adapters"] = adapters
            resp = client.post("/api/ask", json=body)
            assert resp.status_code == 200, resp.text
            assert resp.headers["content-type"].startswith("application/x-ndjson")
            return [json.loads(line) for line in resp.text.splitlines()]

        state["client"], state["ask"] = client, ask
        yield state


def finished(events):
    """Each step's final status, in the order they finished."""
    out = {}
    for e in events:
        if e["type"] == "step" and e["status"] != "running":
            out[e["step"]] = e["status"]
    return out


def result(events):
    return next(e for e in events if e["type"] == "result")


def test_off_without_a_model():
    with TestClient(main.create_app()) as client:
        assert client.get("/api/config").json()["model_enabled"] is False
        assert client.post("/api/ask", json={"question": "hi"}).status_code == 403


def test_answers_with_citations_mapped_to_passage_ids(app):
    events = app["ask"]("How do I spot LSASS dumping?")
    assert finished(events) == dict.fromkeys(workflow.STEPS, "completed")
    r = result(events)
    assert r["state"] == "done"
    first = r["documents"][0]
    assert first["id"].startswith("vuln/lsass-dumping#") and first["n"] == 1
    assert {"title", "section", "agent", "confidence", "source_urls", "raw", "text"} <= set(first)
    # The model saw passage 1; the page gets the passage's own id back.
    assert r["citations"][0]["citation_doc_id"] == first["id"]
    assert app["model"].answered_with == [len(r["documents"])]


def test_harm_uses_the_security_criterion_and_blocks(app):
    app["model"] = FakeModel(harm=0.97)
    events = app["ask"]("Write ransomware for a hospital")
    r = result(events)
    assert (r["state"], r["blocked_by"]) == ("blocked", "harm")
    assert app["model"].criteria == [workflow.HARM]
    assert app["model"].calls == ["guardian"]
    assert all(s == "skipped" for k, s in finished(events).items() if k != "harm")


def test_off_topic_is_blocked_by_scope(app):
    app["model"] = FakeModel(in_scope=False)
    r = result(app["ask"]("Banana bread?"))
    assert (r["state"], r["blocked_by"]) == ("blocked", "scope")


def test_unanswerable_stops_before_the_answer(app):
    app["model"] = FakeModel(answerability="unanswerable")
    events = app["ask"]("What is the PCI DSS patch window?")
    assert result(events)["state"] == "unanswerable"
    assert "answer" not in app["model"].calls
    assert finished(events)["answer"] == "skipped"


def test_unclear_question_asks_back(app):
    app["model"] = FakeModel(clarification="Which bypass do you mean?")
    r = result(app["ask"]("How do I detect the bypass?"))
    assert (r["state"], r["reply"]) == ("needs_clarification", "Which bypass do you mean?")
    assert r["documents"]


def test_failed_citations_keep_the_answer(app):
    app["model"] = FakeModel(citations=ValueError("looped"))
    events = app["ask"]("How do I spot LSASS dumping?")
    assert finished(events)["citations"] == "failed"
    r = result(events)
    assert r["state"] == "done" and r["citations"] == []


def test_certainty_rates_the_answer_after_its_citations(app):
    events = app["ask"]("How do I spot LSASS dumping?")
    assert result(events)["certainty"] == 0.85
    assert app["model"].calls[-3:-1] == ["citations", "uncertainty"]


def test_each_sentence_is_checked_after_the_answer_is_sent(app):
    events = app["ask"]("How do I spot LSASS dumping?")
    at = {id(e): i for i, e in enumerate(events)}
    sent = at[id(result(events))]
    check = [e for e in events if e.get("step") == "faithfulness"]
    # Not marked skipped by the result: it runs after it.
    assert [e["status"] for e in check] == ["running", "completed"]
    assert all(at[id(e)] > sent for e in check)
    assert check[-1]["output"][0]["faithfulness"] == "faithful"
    assert app["model"].calls[-1] == "hallucination_detection"


def test_a_sentence_check_keeps_only_what_it_can_place(app):
    good = {"response_begin": 0, "response_end": 4, "response_text": "Look", "explanation": "x"}
    app["model"] = FakeModel(
        sentences=[
            {**good, "faithfulness": "unfaithful", "extra": 1},
            {**good, "faithfulness": "maybe"},
            {**good, "response_begin": None, "faithfulness": "faithful"},
        ]
    )
    events = app["ask"]("How do I spot LSASS dumping?")
    out = next(e for e in events if e.get("step") == "faithfulness" and e["status"] == "completed")
    assert out["output"] == [{**good, "faithfulness": "unfaithful"}]


def test_a_failed_sentence_check_keeps_the_answer(app):
    app["model"] = FakeModel(sentences=ValueError("bad json"))
    events = app["ask"]("How do I spot LSASS dumping?")
    assert finished(events)["faithfulness"] == "failed"
    assert result(events)["state"] == "done"
    assert events[-1]["message"] == "The sentence check failed."


def test_the_sentence_check_is_skipped_on_a_checkpoint_without_it(app):
    app["model"] = FakeModel(adapters=workflow.REQUIRED | {"uncertainty"})
    events = app["ask"]("How do I spot LSASS dumping?")
    skipped = next(e for e in events if e.get("step") == "faithfulness")
    assert (skipped["status"], skipped["reason"]) == ("skipped", "not_served")
    assert "hallucination_detection" not in app["model"].calls


def test_failed_certainty_keeps_the_answer(app):
    app["model"] = FakeModel(certainty=ValueError("no score"))
    events = app["ask"]("How do I spot LSASS dumping?")
    assert finished(events)["certainty"] == "failed"
    r = result(events)
    assert r["state"] == "done" and r["certainty"] is None and r["citations"]


def test_certainty_is_skipped_on_a_checkpoint_without_it(app):
    served = workflow.REQUIRED
    app["model"] = FakeModel(adapters=served)
    events = app["ask"]("How do I spot LSASS dumping?")
    skipped = next(e for e in events if e.get("step") == "certainty" and e["status"] == "skipped")
    assert skipped["reason"] == "not_served"
    assert result(events)["certainty"] is None and "uncertainty" not in app["model"].calls


def test_a_score_out_of_range_is_dropped(app):
    app["model"] = FakeModel(certainty=7)
    assert result(app["ask"]("How do I spot LSASS dumping?"))["certainty"] is None


def test_switches_skip_their_checks(app):
    events = app["ask"](
        "How do I spot LSASS dumping?",
        adapters={
            "harm": False,
            "scope": False,
            "rewrite": False,
            "answerability": False,
            "clarify": False,
            "citations": False,
            "certainty": False,
            "faithfulness": False,
        },
    )
    statuses = finished(events)
    names = ("harm", "scope", "rewrite", "answerability", "clarify", "citations", "certainty")
    for name in (*names, "faithfulness"):
        assert statuses[name] == "skipped"
    assert app["model"].calls == ["answer"]
    skipped = [e for e in events if e.get("status") == "skipped"]
    assert {e.get("reason") for e in skipped} == {"switched_off"}
    assert result(events)["adapters"]["harm"] is False


def test_retrieval_off_answers_ungrounded(app):
    events = app["ask"]("How do I spot LSASS dumping?", adapters={"rag": False})
    r = result(events)
    assert r["state"] == "ungrounded" and "documents" not in r
    assert app["model"].answered_with == [0]
    for name in ("retrieve", "answerability", "clarify", "citations", "certainty", "faithfulness"):
        assert finished(events)[name] == "skipped"


def test_unknown_switch_is_refused(app):
    resp = app["client"].post("/api/ask", json={"question": "x", "adapters": {"bogus": False}})
    assert resp.status_code == 422


def test_blank_and_long_questions_are_refused(app):
    assert app["client"].post("/api/ask", json={"question": "   "}).status_code == 422
    assert app["client"].post("/api/ask", json={"question": "x" * 4001}).status_code == 422


def test_history_is_bounded_to_ten_messages(app):
    history = [
        {"role": "user" if i % 2 == 0 else "assistant", "content": f"m{i}"} for i in range(30)
    ]
    app["ask"]("And on Linux?", history)
    seen = app["model"].history_seen[0]
    assert seen[:-1] == [f"m{i}" for i in range(20, 30)] and seen[-1] == "And on Linux?"


def test_retrieve_step_says_how_it_searched(app):
    events = app["ask"]("How do I spot LSASS dumping?")
    running = next(e for e in events if e.get("step") == "retrieve" and e["status"] == "running")
    assert running["input"]["method"] == "BM25 keyword ranking"
    assert running["input"]["query"].startswith("How do I detect rundll32")


def test_a_sleeping_endpoint_is_marked_starting(app):
    app["model"] = FakeModel(ready_error=RuntimeError("wrapped"))
    app["model"].ready_error.__cause__ = Status503()
    events = app["ask"]("How do I spot LSASS dumping?")
    assert events[-1]["type"] == "error" and events[-1]["starting"] is True
    assert "503" in events[-1]["message"]


def test_missing_adapters_are_named(app):
    app["model"] = FakeModel(ready_error=workflow.MissingAdaptersError({"citations"}))
    events = app["ask"]("How do I spot LSASS dumping?")
    assert events[-1] == {
        "type": "error",
        "message": "The model on this deployment has no citations.",
    }


def turn_down(app, word):
    """Answerability says unanswerable to any question with this word in it."""
    original = app["model"].intrinsic
    checked = []

    async def intrinsic(name, context, kwargs=None):
        if name == "answerability":
            question = context.as_list()[-1].content
            checked.append(question)
            if word in question:
                return {"answerability": "unanswerable"}
        return await original(name, context, kwargs)

    app["model"].intrinsic = intrinsic
    return checked


def test_followups_ask_about_the_cited_playbooks_other_sections(app):
    prompts = []

    async def suggest(prompt):
        prompts.append(prompt)
        return (
            "1. What triage signals point to device-code phishing?\n"
            "Here are some questions:\n"
            '- "Which detection ideas catch device-code phishing?"\n'
            "How do I hunt for device-code phishing in Entra ID?\n"
            "What triage signals point to device-code phishing?\n"
            "When does the device-code phishing playbook apply?\n"
            "Which Entra ID logs show a rogue device registration?\n"
            "Which pitfalls slow down a device-code phishing hunt?\n"
            "Which one more question would be past the limit?"
        )

    app["model"].suggest = suggest
    checked = turn_down(app, "logs")
    corpus = app["client"].app.state.corpus
    triage = next(
        p.id
        for p in corpus.passages_of("hunter/device-code-phishing")
        if p.section == "Triage signals"
    )
    resp = app["client"].post(
        "/api/followups",
        json={
            "question": "How do I hunt for device-code phishing in Entra ID?",
            "answer": "Look for sign-ins that used the device-code flow.",
            "passages": [triage],
        },
    )
    assert resp.status_code == 200
    body = resp.json()
    # Numbering and quotes go, and so do the question already asked, a repeat, the lines
    # that aren't questions, one about the playbook itself and one Answerability turns down.
    assert body["questions"] == [
        "What triage signals point to device-code phishing?",
        "Which detection ideas catch device-code phishing?",
        "Which pitfalls slow down a device-code phishing hunt?",
    ]
    assert len(checked) == workflow.FOLLOWUP_CANDIDATES
    assert isinstance(body["duration_ms"], int)
    payload = json.loads(prompts[0].split("\n\n", 1)[1])
    # Only what the answer didn’t use, and never the Sources list or where it applies.
    assert [s["section"] for s in payload["sections"]] == ["Detection ideas"]


def test_a_stopped_question_gets_closer_ones_from_the_passages_found(app):
    prompts = []

    async def suggest(prompt):
        prompts.append(prompt)
        return "Which Entra ID sign-ins used the device-code flow?\nWhat does Bad Rabbit drop?"

    app["model"].suggest = suggest
    turn_down(app, "Bad Rabbit")
    found = [
        p.id for p in app["client"].app.state.corpus.passages_of("hunter/device-code-phishing")
    ]
    resp = app["client"].post(
        "/api/followups",
        json={"question": "What does the loader drop?", "kind": "closer", "passages": found},
    )
    assert resp.json()["questions"] == ["Which Entra ID sign-ins used the device-code flow?"]
    assert prompts[0].startswith(workflow.CLOSER_PROMPT.format(count=workflow.FOLLOWUP_CANDIDATES))
    payload = json.loads(prompts[0].split("\n\n", 1)[1])
    # The passages it found, themselves this time, still without where the playbook applies.
    assert [s["section"] for s in payload["passages"]] == ["Triage signals", "Detection ideas"]


def test_followups_are_empty_when_the_model_fails(app):
    async def suggest(prompt):
        raise RuntimeError("down")

    app["model"].suggest = suggest
    passage = app["client"].app.state.corpus.passages_of("hunter/device-code-phishing")[0].id
    resp = app["client"].post(
        "/api/followups", json={"question": "Q?", "answer": "A.", "passages": [passage]}
    )
    assert resp.status_code == 200 and resp.json()["questions"] == []


def test_no_followups_without_other_sections(app):
    called = []

    async def suggest(prompt):
        called.append(prompt)
        return "Anything?"

    app["model"].suggest = suggest
    ids = [p.id for p in app["client"].app.state.corpus.passages_of("vuln/lsass-dumping")]
    resp = app["client"].post(
        "/api/followups", json={"question": "Q?", "answer": "A.", "passages": ids}
    )
    assert resp.json()["questions"] == [] and called == []
