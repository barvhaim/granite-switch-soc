"""Retrieval over the playbook passages: BM25 always, Granite Embedding in ChromaDB beside it.

BM25 is built in-process at startup, in well under a second over a few thousand passages,
and needs no model. Security questions lean on exact terms (CVE ids, ATT&CK ids, tool and
binary names), which keyword ranking rewards, so the tokenizer keeps a dotted or dashed
term whole ("cve-2026-16232", "t1059.001", "lsass.exe") as well as its parts.

Dense retrieval adds what keywords miss ("stolen session token" for "cookie theft"). The
passages are embedded ahead by `python -m app.build_index` (Granite Embedding small r2, on a
GPU or Apple silicon in under a minute) into a persistent ChromaDB collection in INDEX_DIR,
cosine space, the speech demo's and granite-switch's tutorial stack, with a manifest of what
it was built from. It's used only when the manifest matches the corpus as loaded, so a stale
index is never served as current; otherwise retrieval is BM25 alone and says why. The two
rankings merge by reciprocal rank fusion, which needs no score calibration between them.
"""

from __future__ import annotations

import json
import logging
import math
import re
from collections import Counter, defaultdict
from dataclasses import dataclass
from pathlib import Path

from app.corpus import FILTER_VERSION, Corpus, Passage

logger = logging.getLogger(__name__)

EMBEDDING_MODEL = "ibm-granite/granite-embedding-small-english-r2"
CHROMA_DIR = "chroma"
COLLECTION = "playbook_passages"
# Pinned, so a vector built today and a query embedded next year come from one model.
EMBEDDING_REVISION = "2ab6fa8ea2d674564defd37171ae19079b864b33"
MAX_SEQ_LENGTH = 512
# Each ranking contributes its top this-many to the fusion.
FUSE_DEPTH = 50
RRF_K = 60

STOP = set(
    """a an the is are was were be been to of in on for and or it its i my me we our you your
    does do did how what which who when where why can could should would will this that these
    those with from by as at about into than then there their them they he she his her if
    not no so any all some more most other such only also just one tell give show explain""".split()
)
TOKEN = re.compile(r"[a-z0-9]+(?:[._\-][a-z0-9]+)*")


def tokens(text: str) -> list[str]:
    out = []
    for term in TOKEN.findall(text.lower()):
        if term in STOP:
            continue
        out.append(term)
        if any(c in term for c in "._-"):
            out.extend(p for p in re.split(r"[._\-]", term) if p and p not in STOP)
    return out


class BM25:
    def __init__(self, texts: list[str], k1: float = 1.5, b: float = 0.75):
        self.k1, self.b = k1, b
        self.postings: dict[str, list[tuple[int, int]]] = defaultdict(list)
        self.lengths = []
        for i, text in enumerate(texts):
            counts = Counter(tokens(text))
            self.lengths.append(sum(counts.values()))
            for term, tf in counts.items():
                self.postings[term].append((i, tf))
        self.n = len(texts)
        self.average = (sum(self.lengths) / self.n) if self.n else 1.0

    def search(self, query: str, k: int) -> list[tuple[int, float]]:
        scores: dict[int, float] = defaultdict(float)
        for term in set(tokens(query)):
            posting = self.postings.get(term)
            if not posting:
                continue
            idf = math.log(1 + (self.n - len(posting) + 0.5) / (len(posting) + 0.5))
            for i, tf in posting:
                norm = self.k1 * (1 - self.b + self.b * self.lengths[i] / self.average)
                scores[i] += idf * tf * (self.k1 + 1) / (tf + norm)
        ranked = sorted(scores.items(), key=lambda kv: (-kv[1], kv[0]))
        return ranked[:k]


def embedder(device: str):
    """Granite Embedding at its pinned revision, in float32 everywhere: the checkpoint loads
    as bfloat16 by default, and vectors built on one device should match queries on another."""
    import torch
    from sentence_transformers import SentenceTransformer

    model = SentenceTransformer(
        EMBEDDING_MODEL,
        revision=EMBEDDING_REVISION,
        device=device,
        model_kwargs={"dtype": torch.float32},
    )
    model.max_seq_length = MAX_SEQ_LENGTH
    return model


def chroma_client(index_dir: Path):
    import chromadb

    return chromadb.PersistentClient(
        path=str(Path(index_dir) / CHROMA_DIR),
        settings=chromadb.Settings(anonymized_telemetry=False),
    )


class Dense:
    """Nearest passages from the ChromaDB collection; the embedder loads on first query.

    Chroma stores the vectors, the passage text and its metadata under the passage id, and
    returns ids, which map back to the corpus as loaded."""

    def __init__(self, collection, corpus: Corpus, device: str = "cpu"):
        self.collection = collection
        self.position = {p.id: i for i, p in enumerate(corpus.passages)}
        self.device = device
        self._model = None

    def _embedder(self):
        if self._model is None:
            self._model = embedder(self.device)
        return self._model

    def embed(self, texts: list[str]) -> list[list[float]]:
        return self._embedder().encode(texts, normalize_embeddings=True).tolist()

    def warm(self) -> None:
        self.embed(["warm up"])

    def search(self, query: str, k: int) -> list[tuple[int, float]]:
        res = self.collection.query(
            query_embeddings=self.embed([query]), n_results=k, include=["distances"]
        )
        # Cosine distance; similarity is one minus it.
        return [
            (self.position[pid], round(1 - dist, 4))
            for pid, dist in zip(res["ids"][0], res["distances"][0], strict=True)
            if pid in self.position
        ]


def fuse(*rankings: list[tuple[int, float]], k: int, rrf_k: int = RRF_K) -> list[tuple[int, float]]:
    scores: dict[int, float] = defaultdict(float)
    for ranking in rankings:
        for rank, (i, _) in enumerate(ranking):
            scores[i] += 1 / (rrf_k + rank + 1)
    return sorted(scores.items(), key=lambda kv: (-kv[1], kv[0]))[:k]


def manifest_for(corpus: Corpus, count: int, dim: int) -> dict:
    return {
        "corpus_digest": corpus.digest(),
        "filter_version": FILTER_VERSION,
        "embedding_model": EMBEDDING_MODEL,
        "embedding_revision": EMBEDDING_REVISION,
        "store": "chromadb",
        "collection": COLLECTION,
        "passages": count,
        "dim": dim,
    }


def load_dense(corpus: Corpus, index_dir: Path, device: str) -> tuple[Dense | None, str]:
    """The ChromaDB collection if it was built from this corpus, else None and the reason."""
    manifest_path = Path(index_dir) / "manifest.json"
    if not manifest_path.is_file():
        return None, "no prebuilt index (run python -m app.build_index)"
    try:
        import chromadb  # noqa: F401
        import sentence_transformers  # noqa: F401
    except ImportError:
        return None, "the dense extra isn't installed (uv sync --extra dense)"
    manifest = json.loads(manifest_path.read_text("utf-8"))
    expected = manifest_for(corpus, len(corpus.passages), manifest.get("dim", 0))
    stale = [key for key, value in expected.items() if manifest.get(key) != value]
    if stale:
        return None, "the prebuilt index is stale (" + ", ".join(stale) + "); rebuild it"
    try:
        collection = chroma_client(index_dir).get_collection(COLLECTION)
    except Exception:  # Chroma raises its own NotFound, which moved between versions.
        return None, "the ChromaDB collection is missing; rebuild the index"
    if collection.count() != len(corpus.passages):
        return None, "the ChromaDB collection doesn't match its manifest; rebuild the index"
    return Dense(collection, corpus, device), ""


@dataclass
class Hit:
    passage: Passage
    score: float
    rank: int


class Retriever:
    def __init__(self, corpus: Corpus, dense: Dense | None = None, note: str = ""):
        self.corpus = corpus
        self.bm25 = BM25([p.text for p in corpus.passages])
        self.dense = dense
        self.note = note

    @property
    def method(self) -> str:
        if self.dense:
            return "Hybrid: BM25 and Granite Embedding in ChromaDB, fused by rank"
        return "BM25 keyword ranking"

    @property
    def mode(self) -> str:
        return "hybrid" if self.dense else "bm25"

    def search(self, query: str, k: int) -> list[Hit]:
        keyword = self.bm25.search(query, FUSE_DEPTH if self.dense else k)
        if self.dense:
            ranked = fuse(keyword, self.dense.search(query, FUSE_DEPTH), k=k)
        else:
            ranked = keyword
        return [
            Hit(self.corpus.passages[i], round(score, 4), rank)
            for rank, (i, score) in enumerate(ranked, start=1)
        ]

    def summary(self) -> dict:
        return {
            "mode": self.mode,
            "method": self.method,
            "note": self.note,
            "passages": len(self.corpus.passages),
            "playbooks": len(self.corpus.playbooks),
            "embedding_model": EMBEDDING_MODEL if self.dense else None,
            "vector_store": "chromadb" if self.dense else None,
        }


def open_retriever(corpus: Corpus, settings) -> Retriever:
    if settings.retrieval == "bm25":
        return Retriever(corpus, None, "dense retrieval is off (RETRIEVAL=bm25)")
    dense, why = load_dense(corpus, settings.index_dir, settings.embed_device)
    if dense is None:
        if settings.retrieval == "hybrid":
            raise RuntimeError(f"RETRIEVAL=hybrid, but {why}")
        logger.warning("Retrieval is BM25 alone: %s", why)
    return Retriever(corpus, dense, why)
