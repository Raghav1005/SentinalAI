"""Internal ATT&CK review queue. Decisions never publish content."""
from collections.abc import Callable
from contextlib import contextmanager
from hashlib import sha256
from uuid import uuid4

from psycopg.types.json import Jsonb

from app.database import scoped
from app.guardrails.pipeline import Pipeline
from app.ingestion.attack import ApprovedSnapshot, MAX_BYTES, Stage, stage
from app.policy import Grant, authorize


def _payload(batch: Stage) -> dict:
    return {
        "source": batch.snapshot.source,
        "ingested_at": batch.ingested_at.isoformat(),
        "withdrawn": list(batch.withdrawn),
        "records": [
            dict(document_id=str(r.document_id), technique_id=r.technique_id, stix_id=r.stix_id,
                 source_url=r.source_url, published_at=r.published_at.isoformat(),
                 updated_at=r.updated_at.isoformat(), name=r.name, description=r.description,
                 platforms=list(r.platforms), content_hash=r.content_hash,
                 classification=r.classification, allowed_roles=[], document_type=r.document_type)
            for r in batch.records
        ],
    }


@contextmanager
def _transaction(factory, session: Grant, action: str):
    with factory() as conn, scoped(conn, session.tenant, session.actor) as (role, version):
        current = Grant(session.tenant, session.actor, role, version, True)
        authorize(current, session, session.tenant, action, related=True)
        yield conn


def _audit(conn, session: Grant, allowed: bool):
    conn.execute("INSERT INTO sentinel.audit (tenant_id,actor_id,request_id,action,allowed) "
                 "VALUES (%s,%s,%s,'authorize',%s)",
                 (session.tenant, session.actor, uuid4(), allowed))


def submit(factory: Callable, session: Grant, snapshot: ApprovedSnapshot, raw: bytes,
           scan: Callable[[bytes], bool], pipeline: Pipeline) -> None:
    """Validate outside write transaction. Commit audit and evidence together."""
    def resolve():
        with _transaction(factory, session, "ingest"):
            return session

    def event(state):
        if state == "quarantined":
            with _transaction(factory, session, "ingest") as conn:
                if type(raw) is bytes and 0 < len(raw) <= MAX_BYTES:
                    conn.execute("INSERT INTO sentinel.attack_quarantine "
                                 "(tenant_id,importer,digest) VALUES (%s,%s,%s)",
                                 (session.tenant, session.actor, sha256(raw).hexdigest()))
                _audit(conn, session, False)

    batch = stage(raw, snapshot=snapshot, session=session, resolve=resolve, scan=scan,
                  pipeline=pipeline, audit=event)
    with _transaction(factory, session, "ingest") as conn:
        conn.execute("INSERT INTO sentinel.attack_import "
                     "(tenant_id,importer,revision,digest,payload) VALUES (%s,%s,%s,%s,%s)",
                     (session.tenant, session.actor, snapshot.revision, snapshot.digest,
                      Jsonb(_payload(batch))))
        _audit(conn, session, True)


def inspect_pending(factory: Callable, session: Grant, revision: str) -> tuple[str, dict]:
    """Return sanitized content and its source digest to an independent reviewer."""
    with _transaction(factory, session, "manage_sources") as conn:
        row = conn.execute(
            "SELECT i.digest,i.payload FROM sentinel.attack_import i "
            "WHERE i.tenant_id=%s AND i.revision=%s AND i.importer<>%s "
            "AND NOT EXISTS (SELECT FROM sentinel.attack_review r "
            "WHERE (r.tenant_id,r.revision)=(i.tenant_id,i.revision))",
            (session.tenant, revision, session.actor)).fetchone()
        if not row:
            raise PermissionError("Review unavailable")
        _audit(conn, session, True)
        return row


def decide(factory: Callable, session: Grant, revision: str, digest: str, approved: bool) -> None:
    if type(approved) is not bool:
        raise ValueError("Explicit review required")
    with _transaction(factory, session, "manage_sources") as conn:
        result = conn.execute(
            "INSERT INTO sentinel.attack_review (tenant_id,revision,reviewer,approved) "
            "SELECT tenant_id,revision,%s,%s FROM sentinel.attack_import "
            "WHERE tenant_id=%s AND revision=%s AND digest=%s AND importer<>%s",
            (session.actor, approved, session.tenant, revision, digest, session.actor))
        if result.rowcount != 1:
            raise PermissionError("Review unavailable")
        _audit(conn, session, True)
