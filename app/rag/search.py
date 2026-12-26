"""Internal, authenticated retrieval with exact extractive citations and no response cache."""
from dataclasses import dataclass
from math import isfinite
import re
from time import perf_counter_ns
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field

from app.policy import Grant
from app.rag.catalog import SOURCES, digest
from app.rag.index import matches, sparse

IDENTIFIER = re.compile(r"(?i)\b(?:CVE-[0-9]{4}-[0-9]{4,19}|T[0-9]{4}(?:\.[0-9]{3})?|"
                        r"[a-f0-9]{8}-(?:[a-f0-9]{4}-){3}[a-f0-9]{12})\b")
SYNONYMS = {"signin": "authentication login", "logon": "authentication login",
            "mfa": "multifactor authentication", "kev": "known exploited vulnerabilities"}


@dataclass(frozen=True)
class Options:
    mode: str = "hybrid"
    candidates: int = 30
    top_k: int = 5
    rerank: int = 12
    budget: int = 2400
    dense_min: float = 0.25
    sparse_min: float = 0.001
    rank_min: float = 0.0

    def __post_init__(self):
        if (self.mode not in {"dense", "lexical", "hybrid"} or
                any(type(x) is not int for x in (self.candidates, self.top_k, self.rerank, self.budget))
                or not 1 <= self.top_k <= self.candidates <= 100 or not 0 <= self.rerank <= 100
                or not 1 <= self.budget <= 4096 or not -1 <= self.dense_min <= 1
                or not 0 <= self.sparse_min or not all(map(isfinite, (self.sparse_min, self.rank_min)))):
            raise ValueError("Invalid retrieval configuration")


class Citation(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid", strict=True)
    chunk_id: UUID
    document_id: UUID
    source: str
    source_url: str
    version: str
    content_hash: str = Field(pattern="^[a-f0-9]{64}$")
    chunk_hash: str = Field(pattern="^[a-f0-9]{64}$")
    start: int = Field(ge=0)
    end: int = Field(gt=0)
    quote: str = Field(min_length=1, max_length=16384)


class Answer(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid", strict=True)
    evidence: tuple[Citation, ...]
    query_kind: str
    context_tokens: int
    timings_ms: dict[str, float]

    @property
    def text(self):
        return "\n".join(f"[{n}] {c.quote}" for n, c in enumerate(self.evidence, 1)) or "Insufficient evidence."


def rewrite(text, *, source=None, category=None, platform=None, identifier=None):
    query = " ".join(text.split())
    ids = {i.lower() for i in IDENTIFIER.findall(query)}
    if identifier is not None:
        if not IDENTIFIER.fullmatch(identifier):
            raise ValueError("Malformed identifier")
        ids.add(identifier.lower())
    if len(ids) > 1 or (source is not None and source not in SOURCES):
        raise ValueError("Invalid scope")
    filters = {}
    if ids:
        filters["identifier"] = ids.pop()
    if source:
        filters["source"] = source
    for key, tag in (("category", category), ("platforms", platform)):
        if tag is not None:
            if not re.fullmatch(r"[a-zA-Z][a-zA-Z0-9 _-]{0,63}", tag):
                raise ValueError("Invalid metadata")
            filters[key] = tag.lower()
    words = set(query.lower().split())
    expanded = " ".join([query] + [v for k, v in SYNONYMS.items() if k in words])
    kind = next((k for k in ("identifier", "platforms", "category", "source") if k in filters), "general")
    return expanded, filters, kind


def fuse(channels, allowed):
    scores = {}
    for ids in channels.values():
        filtered = dict.fromkeys(i for i in ids if i in allowed)
        for rank, key in enumerate(filtered, 1):
            scores[key] = scores.get(key, 0.0) + 1 / (60 + rank)
    return sorted(scores, key=lambda i: (-scores[i], i))


def cite(doc) -> Citation:
    m = doc.metadata
    if digest(doc.page_content) != m["chunk_hash"] or m["end"] - m["start"] != len(doc.page_content):
        raise PermissionError("Invalid evidence span")
    return Citation(chunk_id=UUID(doc.id), document_id=UUID(m["document_id"]), source=m["source"],
                    source_url=m["source_url"], version=m["document_version"],
                    content_hash=m["content_hash"], chunk_hash=m["chunk_hash"],
                    start=m["start"], end=m["end"], quote=doc.page_content)


class Retrieval:
    def __init__(self, catalog, reader, encoder, pipeline):
        self.catalog, self.reader, self.encoder, self.pipeline = catalog, reader, encoder, pipeline

    def restore(self, session: Grant, refs: tuple[dict, ...]) -> tuple[Citation, ...]:
        """Rehydrate signed references only from currently authorized catalog rows."""
        ids = [r["chunk_id"] for r in refs]
        if not 1 <= len(ids) <= 3 or len(set(ids)) != len(ids):
            raise PermissionError("Invalid references")
        fresh = self.catalog.read(session, ids)
        result = []
        for ref in refs:
            doc = fresh.get(ref["chunk_id"])
            if doc is None or not matches(doc, session, {}, self.encoder.revision):
                raise PermissionError("Evidence unavailable")
            item = cite(doc)
            if (item.model_dump(mode="json", exclude={"quote", "source_url"}) != ref
                    or self.pipeline.inspect(item.quote) != item.quote):
                raise PermissionError("Invalid citation")
            result.append(item)
        self._check_combined(result)
        return tuple(result)

    def _check_combined(self, evidence):
        # The graph can join policy and catalog excerpts from separate searches.
        if len(evidence) > 1:
            combined = "\n".join(f"[{n}] {c.quote}" for n, c in enumerate(evidence, 1))
            if self.pipeline.inspect(combined) != combined:
                raise PermissionError("Combined evidence requires review")

    def validate(self, session: Grant, evidence: tuple[Citation, ...]) -> None:
        ids = [str(c.chunk_id) for c in evidence]
        fresh = self.catalog.read(session, ids)
        if len(fresh) != len(ids):
            raise PermissionError("Evidence unavailable")
        for citation in evidence:
            doc = fresh[str(citation.chunk_id)]
            if not matches(doc, session, {}, self.encoder.revision) or cite(doc) != citation:
                raise PermissionError("Invalid citation")

        self._check_combined(evidence)

    def search(self, session: Grant, text: str, options=Options(), **metadata) -> Answer:
        start = perf_counter_ns()
        self.catalog.read(session, [])  # Check current SQL membership even on empty results.
        safe = self.pipeline.inspect(text)
        if IDENTIFIER.findall(text) != IDENTIFIER.findall(safe):
            raise ValueError("Identifier changed during inspection")
        query, filters, kind = rewrite(safe, **metadata)
        if self.pipeline.inspect(query) != query or not 0 < len(self.encoder.offsets(query)) <= 240:
            raise ValueError("Invalid rewritten query")
        authorized = self.catalog.scope(session, filters)
        exact = query.lower() == filters.get("identifier")
        vectors = {}
        if not exact and options.mode != "lexical":
            vectors["dense"] = self.encoder.embed_query(query)
        if not exact and options.mode != "dense":
            vectors["lexical"] = sparse(query)
        embedded = perf_counter_ns()
        channels = self.reader.search(session, filters, self.encoder.revision, vectors, options, authorized)
        ids = list(dict.fromkeys(i for channel in channels.values() for i in channel))
        docs = self.catalog.read(session, ids)
        allowed = {i: d for i, d in docs.items() if i == d.id and
                   matches(d, session, filters, self.encoder.revision)}
        ordered = fuse(channels, allowed)
        fetched = perf_counter_ns()
        pairs = []
        for key in ordered[:options.rerank or options.top_k]:
            doc = allowed[key]
            citation = cite(doc)
            if self.pipeline.inspect(citation.quote) != citation.quote:
                raise PermissionError("Evidence requires review")
            score = self.encoder.rank(query, citation.quote) if options.rerank and not exact else 0
            if not isfinite(score):
                raise ValueError("Invalid score")
            if exact or not options.rerank or score >= options.rank_min:
                pairs.append((score, citation))
        ranked = perf_counter_ns()
        evidence = []
        used = 0
        seen = set()
        for _, citation in sorted(pairs, key=lambda pair: -pair[0]):
            if citation.chunk_hash in seen:
                continue
            candidate = evidence + [citation]
            combined = "\n".join(f"[{n}] {c.quote}" for n, c in enumerate(candidate, 1))
            size = len(self.encoder.offsets(combined))
            if size > options.budget or len(combined) > 16384:
                continue
            if self.pipeline.inspect(combined) != combined:
                raise PermissionError("Context requires review")
            evidence, used = candidate, size
            seen.add(citation.chunk_hash)
            if len(evidence) == options.top_k:
                break
        self.validate(session, tuple(evidence))
        return Answer(evidence=tuple(evidence), context_tokens=used, query_kind=kind,
                      timings_ms=dict(prepare=(embedded-start)/1e6, fetch=(fetched-embedded)/1e6,
                                      rerank=(ranked-fetched)/1e6, total=(perf_counter_ns()-start)/1e6))
