"""Bounded ingestion of pre-approved snapshots. No URL fetches or automatic review."""
import asyncio
from collections.abc import Callable, Iterable
from dataclasses import dataclass
from hashlib import sha256
from pathlib import Path
from uuid import UUID, uuid4

from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from psycopg.errors import UniqueViolation

from app.ingestion import advisory_review, documents, review
from app.ingestion.advisories import KEV, NVD
from app.ingestion.attack import ApprovedSnapshot, MAX_BYTES, Quarantined, SOURCE
from app.ingestion.review import _transaction
from app.policy import Grant


@dataclass(frozen=True)
class Update:
    manifest: ApprovedSnapshot | documents.Manifest
    filename: str


class Inbox:
    """Roots and per-tenant storage keys are supplied by trusted startup code."""
    def __init__(self, tenant: UUID, incoming: Path, vault: Path, key: bytes):
        for path in (incoming, vault):
            if not path.is_absolute() or not path.is_dir() or path.is_symlink() or path.is_junction():
                raise ValueError("Invalid private directory")
        if incoming.resolve() == vault.resolve() or len(key) != 32:
            raise ValueError("Invalid isolation")
        self.tenant, self.incoming, self.vault = tenant, incoming, vault
        self.cipher = AESGCM(key)

    def read(self, item: Update) -> bytes:
        doc = isinstance(item.manifest, documents.Manifest)
        snapshot = item.manifest.snapshot if doc else item.manifest
        suffix = {SOURCE: ".json", NVD: ".json", KEV: ".json", documents.OWASP: ".md",
                  documents.SIGMA: ".yml", documents.POLICY: ".txt", documents.REPORT: ".txt"}
        if (snapshot.tenant != self.tenant or snapshot.source not in suffix
                or item.filename != snapshot.digest + suffix[snapshot.source]
                or len(snapshot.digest) != 64 or any(c not in "0123456789abcdef" for c in snapshot.digest)):
            raise PermissionError("Invalid snapshot path")
        path = self.incoming / item.filename
        bound = 65536 if doc else MAX_BYTES
        if (path.is_symlink() or not path.is_file() or path.stat().st_nlink != 1
                or not 0 < path.stat().st_size <= bound):
            raise PermissionError("Invalid file")
        with path.open("rb") as stream:
            raw = stream.read(bound + 1)
        if not 0 < len(raw) <= bound:
            raise PermissionError("Invalid length")
        return raw

    def seal(self, raw: bytes) -> None:
        import os
        nonce = os.urandom(12)
        digest = sha256(raw).digest()
        sealed = self.cipher.encrypt(nonce, raw, self.tenant.bytes + digest)
        with (self.vault / (uuid4().hex + ".sealed")).open("xb") as stream:
            stream.write(b"SAI1" + nonce + digest + sealed)


def ingest(factory, importer: Grant, inbox: Inbox, item: Update, scan, pipeline) -> str:
    is_document = isinstance(item.manifest, documents.Manifest)
    snap = item.manifest.snapshot if is_document else item.manifest
    if importer.tenant != inbox.tenant or importer.actor != snap.importer:
        raise PermissionError("Invalid importer")
    with _transaction(factory, importer, "ingest"):
        raw = inbox.read(item)
    if is_document:
        submit = documents.submit
    elif snap.source == SOURCE:
        submit = review.submit
    elif snap.source in {KEV, NVD}:
        submit = advisory_review.submit
    else:
        raise ValueError("Unsupported adapter")
    try:
        submit(factory, importer, item.manifest, raw, scan, pipeline)
    except Quarantined:
        inbox.seal(raw)
        return "quarantined"
    except UniqueViolation as error:
        # A collision on revision or document ID requires investigation.
        if error.diag.constraint_name not in {
                "reference_import_pkey", "advisory_import_tenant_id_source_digest_key",
                "attack_import_tenant_id_digest_key"}:
            raise
        return "duplicate"
    return "pending_review"


async def schedule(pending: Callable[[], Iterable[Update]], dispatch: Callable[[Update], str],
                   stop: asyncio.Event, *, interval: int, record: Callable[[str], None]) -> None:
    """One sequential worker. The approved manifest provider owns its durable cursor."""
    if type(interval) is not int or not 60 <= interval <= 86400:
        raise ValueError("Invalid interval")
    while not stop.is_set():
        try:
            for n, item in enumerate(pending()):
                if n == 100 or stop.is_set():
                    break
                outcome = await asyncio.to_thread(dispatch, item)
                if outcome not in {"quarantined", "duplicate", "pending_review"}:
                    raise RuntimeError("Invalid ingestion status")
                record(outcome)
        except Exception:
            record("incomplete")
        try:
            await asyncio.wait_for(stop.wait(), interval)
        except TimeoutError:
            pass
