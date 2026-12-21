"""The search: BM25's tokens and ranking, rank fusion, and when dense vectors are used."""

from __future__ import annotations

import json

import pytest

from app import corpus, index
from app.settings import get_settings
from tests.conftest import FIXTURES


@pytest.fixture
def loaded():
    return corpus.load(FIXTURES / "playbooks")


def test_tokens_keep_dotted_and_dashed_terms_and_their_parts():
    t = index.tokens("Is CVE-2026-16232 like T1059.001 in lsass.exe?")
    assert {"cve-2026-16232", "cve", "16232", "t1059.001", "t1059", "lsass.exe", "lsass"} <= set(t)
    assert "is" not in t


def test_bm25_ranks_the_passage_with_the_terms(loaded):
    r = index.Retriever(loaded)
    hits = r.search("rundll32 comsvcs MiniDump", 2)
    assert hits[0].passage.id == "vuln/lsass-dumping#investigation-path"
    assert hits[0].rank == 1


def test_bm25_finds_nothing_for_no_shared_terms(loaded):
    assert index.Retriever(loaded).search("banana bread", 4) == []


def test_fuse_rewards_agreement():
    a = [(1, 9.0), (2, 8.0), (3, 7.0)]
    b = [(3, 0.9), (1, 0.8), (4, 0.7)]
    order = [i for i, _ in index.fuse(a, b, k=4)]
    assert order[0] == 1 and order[1] == 3 and set(order) == {1, 2, 3, 4}


def test_no_manifest_means_bm25_with_the_reason(loaded):
    r = index.open_retriever(loaded, get_settings())
    assert r.mode == "bm25"
    assert "build_index" in r.note
    assert r.summary()["passages"] == len(loaded.passages)


def test_bm25_setting_skips_the_embedder(monkeypatch, loaded):
    monkeypatch.setenv("RETRIEVAL", "bm25")
    get_settings.cache_clear()
    assert index.open_retriever(loaded, get_settings()).note.startswith("dense retrieval is off")


def test_hybrid_setting_fails_loudly_without_vectors(monkeypatch, loaded):
    monkeypatch.setenv("RETRIEVAL", "hybrid")
    get_settings.cache_clear()
    with pytest.raises(RuntimeError, match="RETRIEVAL=hybrid"):
        index.open_retriever(loaded, get_settings())


def test_stale_index_is_not_served(tmp_path, loaded):
    pytest.importorskip("chromadb")
    pytest.importorskip("sentence_transformers")
    manifest = index.manifest_for(loaded, len(loaded.passages), 4)
    (tmp_path / "manifest.json").write_text(json.dumps(manifest))
    # A manifest with no collection behind it is an unfinished build.
    dense, why = index.load_dense(loaded, tmp_path, "cpu")
    assert dense is None and "collection is missing" in why

    collection = index.chroma_client(tmp_path).create_collection(
        index.COLLECTION, metadata={"hnsw:space": "cosine"}, embedding_function=None
    )
    collection.upsert(
        ids=[p.id for p in loaded.passages],
        embeddings=[[1.0, 0.0, 0.0, float(i)] for i, _ in enumerate(loaded.passages)],
    )
    (tmp_path / "manifest.json").write_text(json.dumps({**manifest, "corpus_digest": "old"}))
    dense, why = index.load_dense(loaded, tmp_path, "cpu")
    assert dense is None and "corpus_digest" in why

    (tmp_path / "manifest.json").write_text(json.dumps(manifest))
    dense, why = index.load_dense(loaded, tmp_path, "cpu")
    assert dense is not None and why == ""


def test_dense_search_maps_chroma_ids_to_passages(tmp_path, loaded):
    pytest.importorskip("chromadb")
    collection = index.chroma_client(tmp_path).create_collection(
        index.COLLECTION, metadata={"hnsw:space": "cosine"}, embedding_function=None
    )
    target = loaded.passages[2]
    collection.upsert(
        ids=[p.id for p in loaded.passages],
        embeddings=[[1.0, 0.0] if p is target else [0.0, 1.0] for p in loaded.passages],
    )
    dense = index.Dense(collection, loaded)
    dense.embed = lambda texts: [[1.0, 0.0] for _ in texts]
    (i, score), *_ = dense.search("anything", 3)
    assert loaded.passages[i] is target and score == pytest.approx(1.0)
