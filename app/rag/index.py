"""Rebuildable, text-free Qdrant index. Separate writer and read-only clients."""
from collections import Counter
from hashlib import sha256
from itertools import batched
from math import log, isfinite
import re

from qdrant_client import QdrantClient, models as m

PUBLIC = "intel_public_v1"
PRIVATE = "knowledge_private_v1"
FIELDS = ("tenant_id", "audience", "role", "source", "identifier", "category", "platforms", "encoder")


def sparse(text: str) -> m.SparseVector:
    tokens = re.findall(r"[\w]+(?:[-.][\w]+)*", text.casefold())
    counts = Counter(int.from_bytes(sha256(t.encode()).digest()[:4], "big") for t in tokens)
    if not counts:
        raise ValueError("No lexical tokens")
    indices = sorted(counts)
    return m.SparseVector(indices=indices, values=[1 + log(counts[i]) for i in indices])


def payload(document):
    meta = document.metadata
    return dict(tenant_id=meta["tenant_id"], role="S", audience=meta.get("reader") or "public",
                source=meta["source"], identifier=meta["identifier"].lower(),
                category=meta.get("category", ""), platforms=[p.lower() for p in meta.get("platforms", [])],
                chunk_hash=meta["chunk_hash"], encoder=meta["encoder"])


def matches(document, session, filters, revision):
    data = payload(document)
    if (data["tenant_id"] != str(session.tenant) or data["role"] != session.role
            or data["audience"] not in {"public", str(session.actor)} or data["encoder"] != revision
            or document.metadata["allowed_roles"] != ["S"]):
        return False
    return all(value in data[key] if key == "platforms" else data[key] == value
               for key, value in filters.items())


class Writer:
    def __init__(self, client: QdrantClient):
        self.client = client

    def initialize(self, encoder) -> None:
        for collection in (PUBLIC, PRIVATE):
            if not self.client.collection_exists(collection):
                self.client.create_collection(
                    collection_name=collection,
                    vectors_config={"dense": m.VectorParams(size=encoder.size, distance=m.Distance.COSINE)},
                    sparse_vectors_config={"lexical": m.SparseVectorParams(modifier=m.Modifier.IDF)})
            for key in FIELDS:
                self.client.create_payload_index(collection, field_name=key,
                                                field_schema=m.PayloadSchemaType.KEYWORD, wait=True)

    def stage(self, documents, encoder) -> None:
        for collection in (PUBLIC, PRIVATE):
            selected = (d for d in documents if bool(d.metadata.get("reader")) == (collection == PRIVATE))
            for batch in batched(selected, 64):
                expected = {d.id: payload(d) for d in batch}
                if len(batch) != len(expected):
                    raise ValueError("Duplicate point")

                def existing():
                    return {str(p.id): p.payload for p in self.client.retrieve(
                        collection, ids=list(expected), with_payload=True, with_vectors=False)}

                prior = existing()
                changed = [d for d in batch if prior.get(d.id) != expected[d.id]]
                values = encoder.embed_documents([d.page_content for d in changed]) if changed else []
                points = [m.PointStruct(id=d.id, payload=expected[d.id],
                                        vector={"dense": vector,
                                                "lexical": sparse(d.page_content)})
                          for d, vector in zip(changed, values, strict=True)]
                if points:
                    self.client.upsert(collection, points=points, wait=True)
                if existing() != expected:
                    raise RuntimeError("Index reconciliation failed")

    def prune(self, tenant, source: str, active: set[str]) -> None:
        """Delete superseded references for exactly one tenant and source."""
        collection = PRIVATE if source in {"policy", "incident"} else PUBLIC
        scope = [m.FieldCondition(key=k, match=m.MatchValue(value=v))
                 for k, v in (("tenant_id", str(tenant)), ("source", source))]
        offset = None
        while True:
            points, offset = self.client.scroll(collection, scroll_filter=m.Filter(must=scope),
                                                offset=offset, limit=256, with_payload=False)
            stale = [p.id for p in points if str(p.id) not in active]
            if stale:
                selector = m.FilterSelector(filter=m.Filter(must=[*scope, m.HasIdCondition(has_id=stale)]))
                self.client.delete(collection, points_selector=selector, wait=True)
            if offset is None:
                break


class Reader:
    def __init__(self, client: QdrantClient):
        self.client = client

    def search(self, session, filters, revision, vectors, options, authorized):
        if session.role != "S" or not session.active or set(filters) - {
                "identifier", "category", "source", "platforms"}:
            raise PermissionError("Invalid search scope")
        channels = {}
        for collection in (PUBLIC, PRIVATE):
            constraints = dict(tenant_id=str(session.tenant), role=session.role, encoder=revision,
                               audience=str(session.actor) if collection == PRIVATE else "public", **filters)
            fields = [m.FieldCondition(key=k, match=m.MatchValue(value=v))
                      for k, v in constraints.items()]
            for name, vector in (vectors or {"identifier": None}).items():
                hits = []
                for ids in batched(authorized, 2048):
                    scope = m.Filter(must=[*fields, m.HasIdCondition(has_id=list(ids))])
                    if name == "identifier":
                        if "identifier" not in filters:
                            raise PermissionError("Missing exact filter")
                        points, _ = self.client.scroll(collection, scroll_filter=scope,
                                                       limit=options.candidates, with_payload=False)
                        hits.extend((0.0, str(p.id)) for p in points)
                    else:
                        result = self.client.query_points(
                            collection_name=collection, query=vector, using=name, query_filter=scope,
                            limit=options.candidates, with_payload=False, with_vectors=False,
                            score_threshold=options.dense_min if name == "dense" else options.sparse_min)
                        hits.extend((-p.score, str(p.id)) for p in result.points if isfinite(p.score))
                channels[collection, name] = [key for _, key in sorted(hits)[:options.candidates]]
        return channels
