"""What a playbook becomes: the passages the search ranks, and what the page shows."""

from __future__ import annotations

import pytest

from app import corpus
from tests.conftest import FIXTURES, REAL


@pytest.fixture
def loaded():
    return corpus.load(FIXTURES / "playbooks")


def test_reads_playbooks_and_skips_readme_and_stubs(loaded):
    assert sorted(p.id for p in loaded.playbooks) == [
        "hunter/device-code-phishing",
        "vuln/lsass-dumping",
    ]
    assert loaded.skipped == ["vuln/stub"]


def test_front_matter(loaded):
    p = loaded.playbook("hunter/device-code-phishing")
    assert (p.title, p.agent, p.confidence, p.updated) == (
        "Device-code OAuth phishing",
        "hunter",
        "medium",
        "2026-12-15",
    )
    assert (p.version, p.sources, p.claims, p.single_source_claims) == (3, 2, 6, 4)


def test_sources_map_card_ids_to_urls_in_every_format(loaded):
    p = loaded.playbook("hunter/device-code-phishing")
    assert p.urls == {
        "aaaaaaaaaaaaaaaa": "https://example.com/device-code-report",
        "bbbbbbbbbbbbbbbb": "https://example.org/blog/token-theft",
    }  # the case: reference is no URL


def test_one_passage_per_section_without_sources(loaded):
    ids = [p.id for p in loaded.passages if p.playbook.id == "hunter/device-code-phishing"]
    assert ids == [
        "hunter/device-code-phishing#when-it-applies",
        "hunter/device-code-phishing#triage-signals",
        "hunter/device-code-phishing#detection-ideas",
    ]


def test_text_before_the_first_section_is_an_overview(loaded):
    first = next(p for p in loaded.passages if p.playbook.id == "vuln/lsass-dumping")
    assert first.section == "Overview"
    assert first.text.startswith("LSASS credential dumping: Overview\nAttackers read lsass.exe")


def test_model_text_drops_card_ids_emphasis_and_fences_but_raw_keeps_them(loaded):
    p = next(p for p in loaded.passages if p.id.endswith("#detection-ideas"))
    assert "aaaaaaaaaaaaaaaa" not in p.text and "**" not in p.text and "```" not in p.text
    assert 'AuthenticationProtocol == "deviceCode"' in p.text
    assert "[aaaaaaaaaaaaaaaa]" in p.raw and "```kql" in p.raw


def test_passage_keeps_its_cited_urls(loaded):
    p = next(p for p in loaded.passages if p.id.endswith("#when-it-applies"))
    assert p.cards == ("aaaaaaaaaaaaaaaa", "bbbbbbbbbbbbbbbb")
    assert p.source_urls == [
        "https://example.com/device-code-report",
        "https://example.org/blog/token-theft",
    ]
    assert p.meta()["source_urls"] == p.source_urls
    assert p.meta()["card_urls"] == {
        "aaaaaaaaaaaaaaaa": "https://example.com/device-code-report",
        "bbbbbbbbbbbbbbbb": "https://example.org/blog/token-theft",
    }


def test_long_sections_split_at_items_never_inside_a_fence():
    items = "\n".join(f"- item {i} " + "word " * 40 for i in range(12))
    fence = "```kql\n" + "\n".join(f"| where x{i} == 1" for i in range(30)) + "\n```"
    pieces = corpus.chunks(items + "\n" + fence, max_words=150)
    assert len(pieces) > 1
    assert all(p.count("```") % 2 == 0 for p in pieces)
    assert all(len(p.split()) <= 200 for p in pieces[:-1])


def test_split_sections_get_numbered_ids():
    body = "# T\n\n## Long\n" + "\n".join(f"- point {i} " + "w " * 60 for i in range(10))
    p = corpus.parse(body, "hunter", "t", "hunter/t.md")
    passages = corpus.passages_of(p)
    ids = [x.id for x in passages]
    assert ids[0] == "hunter/t#long" and ids[1] == "hunter/t#long-2"
    assert len(set(ids)) == len(ids)
    # Each piece says which part of its section it is, so two can be told apart.
    total = len(passages)
    assert [(x.part, x.parts) for x in passages] == [(n, total) for n in range(1, total + 1)]
    assert passages[1].meta()["part"] == 2


def test_a_section_in_one_passage_is_its_only_part():
    p = corpus.parse("# T\n\n## Short\n- one point\n", "hunter", "t", "hunter/t.md")
    assert [(x.part, x.parts) for x in corpus.passages_of(p)] == [(1, 1)]


def test_bring_your_own_markdown_needs_no_front_matter():
    loaded = corpus.load(FIXTURES / "playbooks", FIXTURES / "extra")
    p = loaded.playbook("custom/team/our-runbook")
    assert (p.title, p.agent, p.confidence) == ("Our ransomware runbook", "custom", "unrated")
    sections = [x.section for x in loaded.passages if x.playbook is p]
    assert sections == ["Overview", "Escalation"]


def test_missing_extra_folder_is_an_error():
    with pytest.raises(ValueError, match="EXTRA_PLAYBOOKS_DIR"):
        corpus.load(FIXTURES / "playbooks", FIXTURES / "nowhere")


def test_digest_changes_with_the_text(loaded):
    again = corpus.load(FIXTURES / "playbooks")
    assert loaded.digest() == again.digest()
    loaded.passages.pop()
    assert loaded.digest() != again.digest()


@pytest.mark.skipif(not REAL.is_dir(), reason="the shipped playbooks aren't here")
def test_shipped_playbooks_parse():
    loaded = corpus.load(REAL)
    assert len(loaded.playbooks) > 600
    assert len({p.id for p in loaded.passages}) == len(loaded.passages)
    assert {p.agent for p in loaded.playbooks} == {
        "browser",
        "cloud",
        "hunter",
        "threat",
        "vuln",
        "webapp",
    }
    # No passage is so long the citations adapter can't number it in its window.
    assert max(len(p.text.split()) for p in loaded.passages) < 500
    assert not any(corpus.CARD_REF.search(p.text) for p in loaded.passages)
