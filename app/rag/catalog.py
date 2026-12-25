"""SQL is authoritative. Recheck current decisions before publishing or returning evidence."""
from datetime import datetime
from hashlib import sha256
from uuid import UUID, uuid5
import json
import re

from langchain_core.documents import Document
from psycopg.types.json import Jsonb

from app.database import membership
from app.ingestion.review import _audit, _transaction
from app.policy import Grant

SOURCES = {"attack", "kev", "nvd", "sigma", "owasp", "policy", "incident"}


def digest(text: str) -> str:
    return sha256(text.encode()).hexdigest()


def current(source: str, rows: list) -> list[dict]:
    """One latest version per key. Equal-time conflicts suppress that key."""
    latest = {}
    withdrawn = set()
    if source == "kev" and rows:
        newest = max(row[1] for row in rows)
        rows = [row for row in rows if row[1] == newest]
        if len(rows) != 1:
            return []
    for revision, _, payload in rows:
        if source == "attack":
            withdrawn.update(payload["withdrawn"])
            entries = [(r["technique_id"], r) for r in payload["records"]]
        elif source in {"nvd", "kev"}:
            entries = payload["entries"].items()
        else:
            entries = [(payload["identifier"], payload)]
        for key, item in entries:
            date = datetime.fromisoformat(item["updated_at"])
            candidate = dict(item, identifier=key, source=source, document_version=revision,
                             ingested_at=payload["ingested_at"])
            if key not in latest or date > latest[key][0]:
                latest[key] = (date, candidate)
            elif date == latest[key][0]:
                existing = latest[key][1]
                if not existing or any(existing.get(k) != candidate.get(k)
                                       for k in ("content_hash", "withdrawn", "reader", "stix_id",
                                                 "platforms", "category", "document_id")):
                    latest[key] = (date, None)
    return [r for _, r in latest.values() if r and not r.get("withdrawn")
            and r.get("stix_id") not in withdrawn]


def approved(conn, tenant: UUID, source: str):
    if source not in SOURCES:
        raise ValueError("Unknown source")
    if source == "attack":
        rows = conn.execute("""
            SELECT i.revision,i.received_at,i.payload FROM sentinel.attack_import i
            JOIN sentinel.attack_review r USING (tenant_id,revision)
            WHERE i.tenant_id=%s AND r.approved ORDER BY i.revision
        """, (tenant,))
    elif source in {"nvd", "kev"}:
        rows = conn.execute("""
            SELECT i.revision,i.released,i.payload FROM sentinel.advisory_import i
            JOIN sentinel.advisory_review r USING (tenant_id,source,digest)
            WHERE i.tenant_id=%s AND i.source=%s AND r.approved ORDER BY i.revision,i.page
        """, (tenant, source))
    else:
        rows = conn.execute("""
            SELECT i.revision,r.decided_at,i.payload FROM sentinel.reference_import i
            JOIN sentinel.reference_review r USING (tenant_id,source,digest)
            WHERE i.tenant_id=%s AND i.source=%s AND r.approved ORDER BY i.revision,i.digest
        """, (tenant, source))
    entries = current(source, rows.fetchall())
    removed = {str(row[0]) for row in conn.execute(
        "SELECT document_id FROM sentinel.knowledge_revocation WHERE tenant_id=%s", (tenant,))}
    return [item for item in entries if item["document_id"] not in removed]


def chunks(item, tenant, encoder, policy, limit=220, overlap=32):
    """WordPiece offsets into approved text, preferring headings and paragraph ends."""
    if not 0 <= overlap < limit <= 240:
        raise ValueError("Invalid chunk bounds")
    body = item["description"]
    if item["source"] == "attack":
        expected = digest(json.dumps([item["name"], body, item["platforms"]], separators=(",", ":")))
        body = item["name"] + "\n" + body
    else:
        expected = digest(body)
    if expected != item["content_hash"] or policy.inspect(body) != body:
        raise PermissionError("Source integrity check failed")
    offsets = encoder.offsets(body)
    if not offsets:
        raise ValueError("Empty document")
    start = 0
    ordinal = 0
    while start < len(offsets):
        stop = min(start + limit, len(offsets))
        if stop < len(offsets):
            for i in range(stop, start + max(limit // 2, overlap + 1), -1):
                if "\n\n" in body[offsets[i-1][1]:offsets[i][0]] or body[offsets[i][0]] == "#":
                    stop = i
                    break
        left, right = offsets[start][0], offsets[stop-1][1]
        text = body[left:right]
        if not text or policy.inspect(text) != text:
            raise PermissionError("Chunk requires review")
        headings = re.findall(r"(?m)^#{1,6} (.{1,128})$", body[:left] + text.split("\n", 1)[0])
        meta = {k: v for k, v in item.items() if k not in ("name", "description")}
        meta.update(tenant_id=str(tenant), chunk_hash=digest(text), ordinal=ordinal,
                    section=headings[-1] if headings else "", start=left, end=right,
                    document_type=item.get("document_type", item["source"]),
                    allowed_roles=["S"], classification="private" if item.get("reader") else "public",
                    encoder=encoder.revision, tokens=stop-start)
        identity = json.dumps([meta[k] for k in ("document_id", "document_version", "chunk_hash",
                                                "ordinal", "start", "end", "encoder", "content_hash")])
        yield Document(id=str(uuid5(tenant, identity)), page_content=text, metadata=meta)
        if stop == len(offsets):
            break
        start = stop - overlap
        ordinal += 1


class Catalog:
    def __init__(self, factory):
        self.factory = factory

    def publish(self, session: Grant, source: str, index, encoder, policy) -> int:
        with _transaction(self.factory, session, "manage_sources") as conn:
            records = approved(conn, session.tenant, source)
        documents = []
        for record in records:
            for part in chunks(record, session.tenant, encoder, policy):
                if len(documents) >= 100000:
                    raise ValueError("Index capacity exceeded")
                documents.append(part)
        with _transaction(self.factory, session, "manage_sources") as conn:
            conn.execute("SELECT pg_advisory_xact_lock(hashtextextended(%s,0))",
                         (str(session.tenant) + source,))
            if approved(conn, session.tenant, source) != records:
                raise PermissionError("Source changed during indexing")
            index.stage(documents, encoder)
            index.prune(session.tenant, source, {d.id for d in documents})
            if membership(conn, session.tenant, session.actor) != (session.role, session.version):
                raise PermissionError("Publisher authorization changed")
            conn.execute("DELETE FROM sentinel.knowledge_chunk WHERE tenant_id=%s AND source=%s",
                         (session.tenant, source))
            with conn.cursor() as cursor:
                cursor.executemany("""
                    INSERT INTO sentinel.knowledge_chunk
                    (tenant_id,chunk_id,document_id,source,reader,body,metadata)
                    VALUES (%s,%s,%s,%s,%s,%s,%s)
                """, [(session.tenant, d.id, d.metadata["document_id"], source, d.metadata.get("reader"),
                       d.page_content, Jsonb(d.metadata)) for d in documents])
            _audit(conn, session, True)
        return len(documents)

    def revoke(self, session: Grant, document_id: UUID) -> None:
        with _transaction(self.factory, session, "manage_sources") as conn:
            conn.execute("INSERT INTO sentinel.knowledge_revocation "
                         "(tenant_id,document_id,reviewer) VALUES (%s,%s,%s)",
                         (session.tenant, document_id, session.actor))
            conn.execute("DELETE FROM sentinel.knowledge_chunk WHERE tenant_id=%s AND document_id=%s",
                         (session.tenant, document_id))
            _audit(conn, session, True)

    def scope(self, session: Grant, filters: dict) -> list[str]:
        """RLS decides which point IDs may participate before either vector search."""
        with _transaction(self.factory, session, "read_evidence") as conn:
            rows = conn.execute("""
                SELECT chunk_id FROM sentinel.knowledge_chunk
                WHERE tenant_id=%s
                  AND (%s::text IS NULL OR source=%s)
                  AND (%s::text IS NULL OR lower(metadata->>'identifier')=%s)
                  AND (%s::text IS NULL OR metadata->>'category'=%s)
                  AND (%s::text IS NULL OR EXISTS (
                    SELECT FROM jsonb_array_elements_text(metadata->'platforms') p WHERE lower(p)=%s))
                ORDER BY chunk_id LIMIT 100001
            """, (session.tenant, *(filters.get(k) for k in
                ("source", "identifier", "category", "platforms") for _ in range(2)))).fetchall()
            if len(rows) > 100000:
                raise ValueError("Narrow the query")
            return [str(i) for i, in rows]

    def read(self, session: Grant, ids: list[str]) -> dict[str, Document]:
        if len(ids) > 400:
            raise ValueError("Excessive results")
        with _transaction(self.factory, session, "read_evidence") as conn:
            rows = conn.execute("""
                SELECT chunk_id,body,metadata FROM sentinel.knowledge_chunk
                WHERE tenant_id=%s AND chunk_id=ANY(%s::uuid[])
            """, (session.tenant, [UUID(i) for i in ids])).fetchall()
            _audit(conn, session, True)
            return {str(i): Document(id=str(i), page_content=body, metadata=meta)
                    for i, body, meta in rows}
