"""Build the ChromaDB index for hybrid retrieval: `python -m app.build_index [--device mps]`.

Embeds every passage with Granite Embedding small r2 and writes it, with its text and
metadata, to a ChromaDB collection under INDEX_DIR, then writes manifest.json last, so an
interrupted build is never read as finished. The server only embeds queries, about 15 ms
each on CPU, so build where there is a GPU or Apple silicon and copy the folder; the server
checks the manifest against the corpus it loads.
"""

from __future__ import annotations

import argparse
import json
import os
import time
from pathlib import Path

from app import corpus as corpus_module
from app.index import COLLECTION, chroma_client, embedder, manifest_for
from app.settings import get_settings

# Chroma takes a few thousand records a call; this keeps each upsert well under its limit.
UPSERT = 512


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--device", default=os.environ.get("EMBED_DEVICE", "cpu"))
    parser.add_argument("--batch", type=int, default=32)
    parser.add_argument("--out", type=Path, default=None, help="defaults to INDEX_DIR")
    args = parser.parse_args()

    settings = get_settings()
    out = args.out or settings.index_dir
    corpus = corpus_module.load(settings.playbooks_dir, settings.extra_playbooks_dir)
    passages = corpus.passages
    print(
        f"Embedding {len(passages):,} passages from {len(corpus.playbooks)} playbooks "
        f"on {args.device}"
    )
    model = embedder(args.device)
    started = time.monotonic()
    vectors = model.encode(
        [p.text for p in passages],
        batch_size=args.batch,
        normalize_embeddings=True,
        show_progress_bar=True,
    )

    out.mkdir(parents=True, exist_ok=True)
    manifest_path = out / "manifest.json"
    manifest_path.unlink(missing_ok=True)
    (out / "vectors.npy").unlink(missing_ok=True)  # the index before ChromaDB
    client = chroma_client(out)
    try:
        client.delete_collection(COLLECTION)
    except Exception:  # none yet; Chroma's NotFound moved between versions
        pass
    collection = client.create_collection(
        COLLECTION, metadata={"hnsw:space": "cosine"}, embedding_function=None
    )
    for start in range(0, len(passages), UPSERT):
        batch = passages[start : start + UPSERT]
        collection.upsert(
            ids=[p.id for p in batch],
            embeddings=vectors[start : start + UPSERT].tolist(),
            documents=[p.text for p in batch],
            metadatas=[
                {
                    "playbook": p.playbook.id,
                    "section": p.section,
                    "agent": p.playbook.agent,
                    "confidence": p.playbook.confidence,
                }
                for p in batch
            ],
        )
    if collection.count() != len(passages):
        raise RuntimeError(f"the collection holds {collection.count()}, expected {len(passages)}")
    manifest = manifest_for(corpus, len(passages), int(vectors.shape[1]))
    manifest_path.write_text(json.dumps(manifest, indent=2) + "\n", "utf-8")
    print(
        f"Wrote {collection.count():,} passages to ChromaDB at {out / 'chroma'} "
        f"({vectors.shape[1]} dims) in {time.monotonic() - started:.0f} s"
    )


if __name__ == "__main__":
    main()
