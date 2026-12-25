"""Approved UTF-8 reference material. No link resolution, templates or rule execution."""
from dataclasses import dataclass
from datetime import UTC, datetime
from hashlib import sha256
import re
from uuid import UUID, uuid5, NAMESPACE_URL

from psycopg.types.json import Jsonb
import yaml

from app.ingestion.attack import ApprovedSnapshot, _checked
from app.ingestion.review import _audit, _transaction
from app.policy import Grant

OWASP = "https://github.com/OWASP/CheatSheetSeries"
SIGMA = "https://github.com/SigmaHQ/sigma"
POLICY = "internal:policy"
REPORT = "internal:incident"
SOURCES = {OWASP: "owasp", SIGMA: "sigma", POLICY: "policy", REPORT: "incident"}


@dataclass(frozen=True)
class Manifest:
    snapshot: ApprovedSnapshot
    key: str
    published: datetime
    updated: datetime
    category: str
    platform: str
    reader: UUID | None = None


def _sigma(text: str, key: str) -> None:
    depth = 0
    for count, event in enumerate(yaml.parse(text, Loader=yaml.BaseLoader)):
        if (count >= 2048 or getattr(event, "anchor", None) or getattr(event, "tag", None)
                or isinstance(event, yaml.AliasEvent)):
            raise ValueError("Unsafe YAML")
        if isinstance(event, (yaml.SequenceStartEvent, yaml.MappingStartEvent)):
            depth += 1
            if depth > 12:
                raise ValueError("Nested YAML")
        if isinstance(event, (yaml.SequenceEndEvent, yaml.MappingEndEvent)):
            depth -= 1
    root = yaml.compose(text, Loader=yaml.BaseLoader)

    def mapping(node):
        if not isinstance(node, yaml.MappingNode):
            raise ValueError("Mapping required")
        fields = {}
        for k, v in node.value:
            if not isinstance(k, yaml.ScalarNode) or k.value in fields or k.value == "<<":
                raise ValueError("Ambiguous key")
            fields[k.value] = v
        return fields

    def validate(node):
        if isinstance(node, yaml.MappingNode):
            for child in mapping(node).values():
                validate(child)
        elif isinstance(node, yaml.SequenceNode):
            for child in node.value:
                validate(child)

    validate(root)
    fields = mapping(root)
    if (not mapping(fields["logsource"]) or fields["id"].value != str(UUID(key))
            or not isinstance(fields["title"], yaml.ScalarNode) or not fields["title"].value.strip()):
        raise ValueError("Invalid rule")
    detection = mapping(fields["detection"])
    if (len(detection) < 2 or not isinstance(detection["condition"], yaml.ScalarNode)
            or not detection["condition"].value.strip()):
        raise ValueError("Missing detection")


def parse(raw: bytes, manifest: Manifest, pipeline) -> dict:
    snap = manifest.snapshot
    kind = SOURCES[snap.source]
    if not 0 < len(raw) <= 64 * 1024 or raw.startswith((b"MZ", b"%PDF-", b"PK\x03\x04")):
        raise ValueError("Expected bounded plain text")
    if not re.fullmatch(r"[a-z0-9][a-z0-9_-]{1,79}", manifest.key):
        raise ValueError("Invalid source key")
    if any(not re.fullmatch("[a-z][a-z0-9_-]{0,31}", tag)
           for tag in (manifest.platform, manifest.category)):
        raise ValueError("Invalid tag")
    if not manifest.published <= manifest.updated <= datetime.now(UTC):
        raise ValueError("Invalid chronology")
    private = kind in {"incident", "policy"}
    if private != isinstance(manifest.reader, UUID) or (not private and manifest.reader is not None):
        raise ValueError("Invalid audience")
    text = raw.decode("utf-8-sig").replace("\r\n", "\n")
    if len(text) > 16384 or re.search(r"(?i)<[!/?a-z]|!\[|javascript\s*:|data\s*:", text):
        raise ValueError("Active or unsupported content")
    if kind == "sigma":
        _sigma(text, manifest.key)
    elif kind == "owasp" and not text.startswith("# "):
        raise ValueError("Expected Markdown section")
    safe = pipeline.inspect(text)
    if kind == "sigma":
        _sigma(safe, manifest.key)
    document_id = str(uuid5(NAMESPACE_URL, f"{snap.tenant}/{kind}/{manifest.key}"))
    return dict(document_id=document_id, source=kind, identifier=manifest.key,
                source_url=(f"urn:sentinel:{document_id}" if private else
                            f"{snap.source}/tree/{snap.revision}"),
                published_at=manifest.published.isoformat(), updated_at=manifest.updated.isoformat(),
                ingested_at=datetime.now(UTC).isoformat(), platforms=[manifest.platform],
                category=manifest.category, description=safe,
                content_hash=sha256(safe.encode()).hexdigest(),
                reader=str(manifest.reader) if private else None)


def submit(factory, session: Grant, manifest: Manifest, raw: bytes, scan, pipeline) -> None:
    snap = manifest.snapshot

    def resolve():
        with _transaction(factory, session, "ingest"):
            return session

    def event(state):
        if state == "quarantined":
            with _transaction(factory, session, "ingest") as conn:
                if type(raw) is bytes and 0 < len(raw) <= 65536:
                    conn.execute("INSERT INTO sentinel.advisory_quarantine "
                                 "(tenant_id,importer,digest) VALUES (%s,%s,%s)",
                                 (session.tenant, session.actor, sha256(raw).hexdigest()))
                _audit(conn, session, False)

    entry = _checked(raw, snap, session, resolve,
                     lambda data: len(data) <= 65536 and scan(data), pipeline, event,
                     tuple(SOURCES), lambda data, _, policy: parse(data, manifest, policy))
    with _transaction(factory, session, "ingest") as conn:
        conn.execute("INSERT INTO sentinel.reference_import "
                     "(tenant_id,importer,source,document_id,revision,digest,payload) "
                     "VALUES (%s,%s,%s,%s,%s,%s,%s)",
                     (session.tenant, session.actor, entry["source"], entry["document_id"],
                      snap.revision, snap.digest, Jsonb(entry)))
        _audit(conn, session, True)


def review(factory, session: Grant, source: str, digest: str, *, approve: bool | None = None):
    """Preview or decide one immutable tenant-specific import."""
    with _transaction(factory, session, "manage_sources") as conn:
        row = conn.execute("""
            SELECT i.payload,i.revision FROM sentinel.reference_import i
            LEFT JOIN sentinel.reference_review r USING (tenant_id,source,digest)
            WHERE i.tenant_id=%s AND i.source=%s AND i.digest=%s AND i.importer<>%s
              AND r.reviewer IS NULL
        """, (session.tenant, source, digest, session.actor)).fetchone()
        if not row:
            raise PermissionError("Review unavailable")
        if approve is not None:
            if type(approve) is not bool:
                raise ValueError("Explicit decision required")
            conn.execute("INSERT INTO sentinel.reference_review "
                         "(tenant_id,source,digest,reviewer,approved) VALUES (%s,%s,%s,%s,%s)",
                         (session.tenant, source, digest, session.actor, approve))
        _audit(conn, session, True)
        return row
