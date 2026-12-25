"""Append-only advisory queue and admin-only version reconciliation."""
from collections.abc import Callable
from hashlib import sha256
import re

from psycopg.types.json import Jsonb

from app.guardrails.pipeline import Pipeline
from app.ingestion.advisories import Batch, KEV, NVD, stage_advisories
from app.ingestion.attack import ApprovedSnapshot, MAX_BYTES
from app.ingestion.review import _audit, _transaction
from app.policy import Grant

_SOURCES = {NVD: "nvd", KEV: "kev"}


def _payload(batch: Batch) -> dict:
    entries = {
        r.cve_id: dict(document_id=str(r.document_id), source_url=r.source_url,
                       published_at=r.published_at.isoformat(), updated_at=r.updated_at.isoformat(),
                       description=r.description, content_hash=r.content_hash,
                       allowed_roles=[], withdrawn=False)
        for r in batch.records
    }
    for key, modified in batch.withdrawal_dates:
        entries[key] = dict(updated_at=modified.isoformat(), withdrawn=True)
    return dict(entries=entries, source=batch.snapshot.source, total=batch.total,
                ingested_at=batch.ingested_at.isoformat(), catalog_version=batch.catalog_version)


def submit(factory: Callable, session: Grant, snapshot: ApprovedSnapshot, raw: bytes,
           scan: Callable[[bytes], bool], pipeline: Pipeline) -> None:
    def resolve():
        with _transaction(factory, session, "ingest"):
            return session

    def event(state):
        if state == "quarantined":
            with _transaction(factory, session, "ingest") as conn:
                if type(raw) is bytes and 0 < len(raw) <= MAX_BYTES:
                    conn.execute("INSERT INTO sentinel.advisory_quarantine "
                                 "(tenant_id,importer,digest) VALUES (%s,%s,%s)",
                                 (session.tenant, session.actor, sha256(raw).hexdigest()))
                _audit(conn, session, False)

    batch = stage_advisories(raw, snapshot=snapshot, session=session, resolve=resolve,
                             scan=scan, pipeline=pipeline, audit=event)
    with _transaction(factory, session, "ingest") as conn:
        conn.execute("INSERT INTO sentinel.advisory_import "
                     "(tenant_id,importer,source,revision,page,digest,released,payload) "
                     "VALUES (%s,%s,%s,%s,%s,%s,%s,%s)",
                     (session.tenant, session.actor, _SOURCES[snapshot.source], snapshot.revision,
                      batch.page, snapshot.digest, batch.released, Jsonb(_payload(batch))))
        _audit(conn, session, True)


def inspect_pending(factory: Callable, session: Grant, source: str, digest: str) -> tuple:
    with _transaction(factory, session, "manage_sources") as conn:
        row = conn.execute(
            "SELECT i.revision,i.page,i.released,i.payload FROM sentinel.advisory_import i "
            "LEFT JOIN sentinel.advisory_review r USING (tenant_id,source,digest) "
            "WHERE i.tenant_id=%s AND i.source=%s AND i.digest=%s AND i.importer<>%s "
            "AND r.reviewer IS NULL",
            (session.tenant, _SOURCES[source], digest, session.actor)).fetchone()
        if not row:
            raise PermissionError("Review unavailable")
        _audit(conn, session, True)
        return row


def decide(factory: Callable, session: Grant, source: str, digest: str, approved: bool) -> None:
    if type(approved) is not bool:
        raise ValueError("Explicit decision required")
    with _transaction(factory, session, "manage_sources") as conn:
        result = conn.execute(
            "INSERT INTO sentinel.advisory_review (tenant_id,source,digest,reviewer,approved) "
            "SELECT tenant_id,source,digest,%s,%s FROM sentinel.advisory_import "
            "WHERE tenant_id=%s AND source=%s AND digest=%s AND importer<>%s",
            (session.actor, approved, session.tenant, _SOURCES[source], digest, session.actor))
        if result.rowcount != 1:
            raise PermissionError("Review unavailable")
        _audit(conn, session, True)


def current(factory: Callable, session: Grant, source: str, cve_id: str) -> dict | None:
    """Admin preview only. Newest approved KEV catalog or NVD per-record update wins."""
    if not re.fullmatch(r"CVE-[0-9]{4}-[0-9]{4,19}", cve_id):
        raise ValueError("Invalid ID")
    with _transaction(factory, session, "manage_sources") as conn:
        rows = conn.execute("""
            WITH history AS (
                SELECT i.source,i.released,i.payload->'entries'->%s::text AS entry
                FROM sentinel.advisory_import i
                JOIN sentinel.advisory_review r USING (tenant_id,source,digest)
                WHERE i.tenant_id=%s AND i.source=%s AND r.approved
            )
            SELECT entry FROM history WHERE source='kev' OR entry IS NOT NULL
            ORDER BY CASE WHEN source='kev' THEN released
                          ELSE (entry->>'updated_at')::timestamptz END DESC
            FETCH FIRST 1 ROW WITH TIES
        """, (cve_id, session.tenant, _SOURCES[source])).fetchall()
        _audit(conn, session, True)
        if not rows or any(row != rows[0] for row in rows):
            return None
        entry, = rows[0]
        return entry if entry and entry.get("withdrawn") is False else None
