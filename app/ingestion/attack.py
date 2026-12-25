"""Offline Enterprise ATT&CK STIX 2.1 staging. No URL fetches or publication."""
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import UTC, datetime
from hashlib import sha256
import json
import re
from uuid import UUID, uuid5, NAMESPACE_URL

from app.guardrails.pipeline import Pipeline, normalized_text
from app.policy import Grant, authorize

SOURCE = "https://github.com/mitre-attack/attack-stix-data"
MAX_BYTES = 64 * 1024 * 1024
MAX_OBJECTS = 100_000


@dataclass(frozen=True)
class ApprovedSnapshot:
    """Supplied by a trusted source registry, never populated from the bundle."""
    tenant: UUID
    importer: UUID
    source: str
    digest: str
    revision: str


@dataclass(frozen=True, repr=False)
class Technique:
    tenant_id: UUID
    document_version: str
    document_id: UUID
    technique_id: str
    stix_id: str
    source_url: str
    published_at: datetime
    updated_at: datetime
    name: str
    description: str
    platforms: tuple[str, ...]
    content_hash: str
    document_type: str = field(default="attack-pattern", init=False)
    classification: str = field(default="public", init=False)
    allowed_roles: tuple = field(default=(), init=False)


@dataclass(frozen=True, repr=False)
class Stage:
    snapshot: ApprovedSnapshot
    ingested_at: datetime
    records: tuple[Technique, ...]
    withdrawn: tuple[str, ...]
    state: str = field(default="pending_review", init=False)


class Quarantined(ValueError):
    """Caller must retain the original in quarantine, never in an index."""


def _unique(pairs):
    result = dict(pairs)
    if len(pairs) != len(result):
        raise ValueError()
    return result


def _reject(_):
    raise ValueError()


def _timestamp(value):
    if not re.fullmatch(r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:\.\d{1,6})?Z", value):
        raise ValueError()
    return datetime.fromisoformat(value)


def _stix_id(obj):
    value = obj["id"]
    if value != obj["type"] + "--" + str(UUID(value.split("--", 1)[1])):
        raise ValueError()
    return value


def _parse(raw, snapshot, pipeline):
    data = json.loads(raw.decode("utf-8"), object_pairs_hook=_unique, parse_constant=_reject)
    if data["type"] != "bundle" or not _stix_id(data):
        raise ValueError()
    objects = data["objects"]
    if type(objects) is not list or not 0 < len(objects) <= MAX_OBJECTS:
        raise ValueError()
    records, withdrawn, seen = {}, set(), {}
    now = datetime.now(UTC)
    for obj in objects:
        if obj["type"] != "attack-pattern":
            continue
        sid = _stix_id(obj)
        if obj["spec_version"] != "2.1" or obj["x_mitre_domains"] != ["enterprise-attack"]:
            raise ValueError()
        if any(type(obj.get(k, False)) is not bool for k in ("revoked", "x_mitre_deprecated")):
            raise ValueError()
        if sid in seen:
            if seen[sid] != obj:
                raise ValueError()
            continue
        seen[sid] = obj
        if obj.get("revoked") or obj.get("x_mitre_deprecated"):
            withdrawn.add(sid)
            continue
        refs = obj["external_references"]
        reference, = (r for r in refs if r["source_name"] == "mitre-attack")
        key = reference["external_id"]
        if not re.fullmatch(r"T[0-9]{4}(?:\.[0-9]{3})?", key) or key in records:
            raise ValueError()
        url = "https://attack.mitre.org/techniques/" + key.replace(".", "/") + "/"
        if reference["url"] not in (url, url[:-1]):
            raise ValueError()
        created, modified = map(_timestamp, (obj["created"], obj["modified"]))
        if not created <= modified <= now:
            raise ValueError()
        platforms = obj["x_mitre_platforms"]
        if type(platforms) is not list or not 1 <= len(platforms) <= 64:
            raise ValueError()
        def inspect(value, limit):
            if len(normalized_text(value)) > limit:
                raise ValueError()
            safe = normalized_text(pipeline.inspect(value))
            if len(safe) > limit:
                raise ValueError()
            return safe
        title = inspect(obj["name"], 512)
        body = inspect(obj["description"], 16384)
        names = tuple(sorted({inspect(p, 128) for p in platforms}))
        digest = sha256(json.dumps([title, body, names], separators=(",", ":")).encode()).hexdigest()
        records[key] = Technique(snapshot.tenant, snapshot.revision,
                                 uuid5(NAMESPACE_URL, f"{snapshot.tenant}/{url}"), key,
                                 sid, url, created, modified, title, body, names, digest)
    if not seen:
        raise ValueError()
    return Stage(snapshot, now, tuple(records[k] for k in sorted(records)), tuple(sorted(withdrawn)))


def stage(raw: bytes, *, snapshot: ApprovedSnapshot, session: Grant,
          resolve: Callable[[], Grant], scan: Callable[[bytes], bool],
          pipeline: Pipeline, audit: Callable[[str], None]) -> Stage:
    """Internal only. Return the whole reviewed-input batch or no records at all."""
    return _checked(raw, snapshot, session, resolve, scan, pipeline, audit, (SOURCE,), _parse)


def _checked(raw, snapshot, session, resolve, scan, pipeline, audit, sources, parse):
    """Shared offline boundary. Only internal adapters choose sources and parser."""
    def check():
        authorize(resolve(), session, snapshot.tenant, "ingest",
                  related=snapshot.importer == session.actor and snapshot.source in sources)
    try:
        check()
        if type(raw) is not bytes or not 0 < len(raw) <= MAX_BYTES:
            raise ValueError()
        if not re.fullmatch("[0-9a-f]{40}", snapshot.revision) or sha256(raw).hexdigest() != snapshot.digest:
            raise ValueError()
        if scan(raw) is not True:
            raise ValueError()
        result = parse(raw, snapshot, pipeline)
        check()
        audit("pending_review")
        return result
    except Exception:
        try:
            audit("quarantined")
        except Exception:
            raise Quarantined("Import audit unavailable") from None
        raise Quarantined("Import quarantined") from None
