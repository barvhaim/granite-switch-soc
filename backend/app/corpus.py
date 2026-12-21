"""The playbooks, parsed into what the search ranks and what the page shows.

A shipped playbook is Markdown with YAML front matter (agent, confidence, updated, claim
counts), an H1 title, `##` sections, and claims that cite card ids in brackets, such as
`[3b556bd6407e7cf5]`, which `## Sources` maps to the URLs they came from.

A passage is one `##` section, or a piece of a long one cut at its list items, so a
retrieved passage is a part of a playbook a reader recognizes ("Triage signals"). The
text the model reads drops the card ids: they cost tokens, and the citations adapter
numbers a passage's sentences, which a run of hex splits unpredictably. Each passage keeps
its card ids' URLs for the page, and its section verbatim, card ids and detection queries
included, because that is what an analyst copies.

Your own Markdown goes in EXTRA_PLAYBOOKS_DIR. It needs no front matter: the title comes
from its H1 (or its file name) and it is split at `##` like the rest.
"""

from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass, field
from pathlib import Path

import yaml

# Bump when what goes into a passage changes; a mismatch makes build_index's vectors stale.
FILTER_VERSION = 1
# A long section is cut at its list items into passages of about this many words.
MAX_WORDS = 300
# A body this short is a placeholder ("[Full playbook content for ...]"), not a playbook.
MIN_WORDS = 60

CARD = r"[0-9a-f]{16}"
CARD_TAG = rf"{CARD}(?:-[a-z]+)?"
# One bracketed citation: [id], [id-agent], [id, id-agent].
CARD_REF = re.compile(rf"[ \t]*\[{CARD_TAG}(?:\s*[,;]\s*{CARD_TAG})*\]")
CARD_ID = re.compile(CARD)
# A Sources line: "- id-agent: url", "- id: url (primary)", "- [id-agent](url)".
SOURCE_LINE = re.compile(rf"^\s*[-*]\s*\[?({CARD})(?:-[a-z]+)?\]?\s*(?:\(|:\s*)(\S+?)\)?(?:\s|$)")
FENCE = re.compile(r"^\s*(```|~~~)")
ITEM = re.compile(r"^\s{0,3}(?:[-*+]|\d+[.)])\s|^###\s")
LINK = re.compile(r"\[([^\]]+)\]\((?:[^)\s]+)\)")
BOLD = re.compile(r"\*\*(.+?)\*\*")


@dataclass(frozen=True)
class Playbook:
    id: str  # "<folder>/<stem>", stable across rebuilds
    folder: str
    title: str
    agent: str
    confidence: str
    updated: str
    version: int | None
    sources: int | None
    claims: int | None
    single_source_claims: int | None
    urls: dict[str, str]  # card id -> source URL
    body: str  # the Markdown without its front matter
    path: str  # relative to the folder it was read from


@dataclass(frozen=True)
class Passage:
    id: str  # "<playbook id>#<section slug>[-n]"
    playbook: Playbook
    section: str
    text: str  # what the model reads
    raw: str  # the section's Markdown, verbatim
    cards: tuple[str, ...] = field(default=())
    # A section too long for one passage is split; each piece knows which it is, so two
    # passages of one section can be told apart.
    part: int = 1
    parts: int = 1

    @property
    def source_urls(self) -> list[str]:
        seen: dict[str, None] = {}
        for card in self.cards:
            url = self.playbook.urls.get(card)
            if url:
                seen.setdefault(url)
        return list(seen)

    def meta(self) -> dict:
        p = self.playbook
        return {
            "id": self.id,
            "playbook": p.id,
            "title": p.title,
            "section": self.section,
            "part": self.part,
            "parts": self.parts,
            "agent": p.agent,
            "confidence": p.confidence,
            "updated": p.updated,
            "source_urls": self.source_urls,
            # Each card id the section cites, to its URL, so the page can link the claim.
            "card_urls": {c: p.urls[c] for c in self.cards if c in p.urls},
            "path": p.path,
        }


@dataclass
class Corpus:
    playbooks: list[Playbook]
    passages: list[Passage]
    # Files read but left out, and why: placeholders with no body.
    skipped: list[str] = field(default_factory=list)

    def playbook(self, playbook_id: str) -> Playbook | None:
        return self._by_id().get(playbook_id)

    def _by_id(self) -> dict[str, Playbook]:
        if not hasattr(self, "_index"):
            self._index = {p.id: p for p in self.playbooks}
        return self._index

    def passage(self, passage_id: str) -> Passage | None:
        if not hasattr(self, "_passage_index"):
            self._passage_index = {p.id: p for p in self.passages}
        return self._passage_index.get(passage_id)

    def passages_of(self, playbook_id: str) -> list[Passage]:
        """A playbook's passages, in the order its sections come."""
        if not hasattr(self, "_passages_by_playbook"):
            grouped: dict[str, list[Passage]] = {}
            for passage in self.passages:
                grouped.setdefault(passage.playbook.id, []).append(passage)
            self._passages_by_playbook = grouped
        return self._passages_by_playbook.get(playbook_id, [])

    def digest(self) -> str:
        """What the dense vectors were built from; any change to a passage changes it."""
        h = hashlib.sha256(f"filter={FILTER_VERSION}\n".encode())
        for passage in self.passages:
            h.update(passage.id.encode() + b"\0" + passage.text.encode() + b"\0")
        return h.hexdigest()


def _int(value) -> int | None:
    return value if isinstance(value, int) and not isinstance(value, bool) else None


def split_front_matter(text: str) -> tuple[dict, str]:
    if not text.startswith("---\n"):
        return {}, text
    end = text.find("\n---", 4)
    if end < 0:
        return {}, text
    try:
        meta = yaml.safe_load(text[4:end]) or {}
    except yaml.YAMLError:
        meta = {}
    rest = text[end + 4 :]
    return (meta if isinstance(meta, dict) else {}), rest.lstrip("\n")


def title_from(stem: str) -> str:
    words = stem.replace("_", "-").split("-")
    return " ".join(words).strip().capitalize() or stem


def sections(body: str) -> list[tuple[str, str]]:
    """The body's `##` sections as (heading, Markdown), fences respected.

    Text between the H1 and the first `##` is an "Overview" section when there is any.
    """
    out: list[tuple[str, list[str]]] = [("Overview", [])]
    fenced = False
    for line in body.splitlines():
        if FENCE.match(line):
            fenced = not fenced
        if not fenced and line.startswith("## "):
            # A heading can carry a citation too; it belongs to the claim, not the name.
            out.append((CARD_REF.sub("", line[3:]).strip(), []))
        elif not fenced and line.startswith("# ") and not out[0][1] and len(out) == 1:
            continue  # the title
        else:
            out[-1][1].append(line)
    return [(h, "\n".join(lines).strip()) for h, lines in out if "\n".join(lines).strip()]


def blocks(markdown: str) -> list[str]:
    """Pieces a long section can be cut between: list items, `###` heads, paragraphs and
    fenced blocks, never inside a fence.
    """
    out: list[list[str]] = []
    fenced = False
    for line in markdown.splitlines():
        opens = FENCE.match(line) and not fenced
        starts = not fenced and (
            ITEM.match(line) or opens or (not line.strip() and out and out[-1])
        )
        if FENCE.match(line):
            fenced = not fenced
        if starts or not out:
            out.append([])
        out[-1].append(line)
    return ["\n".join(b).strip() for b in out if "\n".join(b).strip()]


def chunks(markdown: str, max_words: int = MAX_WORDS) -> list[str]:
    if len(markdown.split()) <= max_words:
        return [markdown]
    out: list[str] = []
    current: list[str] = []
    words = 0
    for block in blocks(markdown):
        n = len(block.split())
        if current and words + n > max_words:
            out.append("\n\n".join(current))
            current, words = [], 0
        current.append(block)
        words += n
    if current:
        out.append("\n\n".join(current))
    return out


def model_text(markdown: str) -> str:
    """The section as the model reads it: no card ids, link text only, no emphasis or fences."""
    text = CARD_REF.sub("", markdown)
    text = LINK.sub(r"\1", text)
    text = BOLD.sub(r"\1", text)
    text = "\n".join(line for line in text.splitlines() if not FENCE.match(line))
    return re.sub(r"\n{3,}", "\n\n", text).strip()


def slug(text: str) -> str:
    return re.sub(r"[^a-z0-9]+", "-", text.lower()).strip("-") or "section"


def source_urls(markdown: str) -> dict[str, str]:
    urls = {}
    for line in markdown.splitlines():
        m = SOURCE_LINE.match(line)
        if m and m.group(2).startswith(("http://", "https://")):
            urls.setdefault(m.group(1), m.group(2).rstrip(".,;"))
    return urls


def parse(text: str, folder: str, stem: str, path: str, custom: bool = False) -> Playbook:
    meta, body = split_front_matter(text)
    title = next(
        (line[2:].strip() for line in body.splitlines() if line.startswith("# ")), ""
    ) or title_from(stem)
    sources_md = "\n".join(md for h, md in sections(body) if h.lower() == "sources")
    return Playbook(
        id=f"{folder}/{stem}",
        folder=folder,
        title=title,
        agent=str(meta.get("agent") or ("custom" if custom else folder)),
        confidence=str(meta.get("confidence") or "unrated"),
        updated=str(meta.get("updated") or ""),
        version=_int(meta.get("version")),
        sources=_int(meta.get("sources")),
        claims=_int(meta.get("claims")),
        single_source_claims=_int(meta.get("single_source_claims")),
        urls=source_urls(sources_md),
        body=body.strip(),
        path=path,
    )


def passages_of(playbook: Playbook) -> list[Passage]:
    out = []
    used: set[str] = set()
    for heading, markdown in sections(playbook.body):
        if heading.lower() == "sources":
            continue
        base = slug(heading)
        kept = []
        for n, piece in enumerate(chunks(markdown), start=1):
            key = base if n == 1 else f"{base}-{n}"
            while key in used:
                key += "-x"
            used.add(key)
            text = model_text(piece)
            if text:
                kept.append((key, piece, text))
        for part, (key, piece, text) in enumerate(kept, start=1):
            out.append(
                Passage(
                    id=f"{playbook.id}#{key}",
                    playbook=playbook,
                    section=heading,
                    text=f"{playbook.title}: {heading}\n{text}",
                    raw=piece,
                    cards=tuple(dict.fromkeys(CARD_ID.findall(" ".join(CARD_REF.findall(piece))))),
                    part=part,
                    parts=len(kept),
                )
            )
    return out


def _read(directory: Path, custom: bool) -> tuple[list[Playbook], list[str]]:
    playbooks, skipped = [], []
    files = sorted(directory.rglob("*.md"))
    for path in files:
        rel = path.relative_to(directory)
        if rel.name.lower() == "readme.md" or any(part.startswith(".") for part in rel.parts):
            continue
        if custom:
            folder = "custom" if len(rel.parts) == 1 else "custom/" + "/".join(rel.parts[:-1])
        else:
            if len(rel.parts) != 2:
                continue  # shipped playbooks sit one folder deep, a folder per specialist
            folder = rel.parts[0]
        playbook = parse(path.read_text("utf-8"), folder, path.stem, str(rel), custom)
        body_words = len(CARD_REF.sub("", playbook.body).split())
        if body_words < MIN_WORDS:
            skipped.append(playbook.id)
            continue
        playbooks.append(playbook)
    return playbooks, skipped


def load(playbooks_dir: Path, extra_dir: str | Path | None = None) -> Corpus:
    playbooks, skipped = _read(Path(playbooks_dir), custom=False)
    if extra_dir:
        extra = Path(extra_dir)
        if not extra.is_dir():
            raise ValueError(f"EXTRA_PLAYBOOKS_DIR is not a folder: {extra}")
        more, more_skipped = _read(extra, custom=True)
        playbooks += more
        skipped += more_skipped
    if not playbooks:
        raise ValueError(f"No playbooks found under {playbooks_dir}")
    passages = [p for playbook in playbooks for p in passages_of(playbook)]
    return Corpus(playbooks=playbooks, passages=passages, skipped=skipped)
