"""Offline defensive reference metadata. Never follow URLs embedded in feeds."""
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import UTC, date, datetime
from hashlib import sha256
import json
import re
from uuid import NAMESPACE_URL, UUID, uuid5

from app.guardrails.pipeline import Pipeline
from app.ingestion.attack import ApprovedSnapshot, _checked, _unique, _reject
from app.policy import Grant

NVD = "https://services.nvd.nist.gov/rest/json/cves/2.0"
KEV = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"


@dataclass(frozen=True, repr=False)
class Advisory:
    document_id: UUID
    cve_id: str
    source_url: str
    published_at: datetime
    updated_at: datetime
    description: str
    content_hash: str
    allowed_roles: tuple = field(default=(), init=False)


@dataclass(frozen=True, repr=False)
class Batch:
    snapshot: ApprovedSnapshot
    ingested_at: datetime
    records: tuple[Advisory, ...]
    withdrawn: tuple[str, ...]
    released: datetime
    page: int
    withdrawal_dates: tuple[tuple[str, datetime], ...]
    total: int
    catalog_version: str | None
    state: str = field(default="pending_review", init=False)


def _time(value: str) -> datetime:
    if not re.fullmatch(r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(?:\.[0-9]{1,6})?Z?", value):
        raise ValueError()
    return datetime.fromisoformat(value).replace(tzinfo=UTC)


def _day(value: str) -> date:
    result = date.fromisoformat(value)
    if value != result.isoformat():
        raise ValueError()
    return result


def _parse(raw: bytes, snapshot: ApprovedSnapshot, pipeline: Pipeline) -> Batch:
    data = json.loads(raw.decode("utf-8"), object_pairs_hook=_unique, parse_constant=_reject)
    items = data["vulnerabilities"]
    if type(items) is not list or not 1 <= len(items) <= 10000:
        raise ValueError()
    now = datetime.now(UTC)
    nvd = snapshot.source == NVD
    if nvd:
        if data["format"] != "NVD_CVE" or data["version"] != "2.0":
            raise ValueError()
        start, total, count = data["startIndex"], data["totalResults"], data["resultsPerPage"]
        if any(type(n) is not int for n in (start, total, count)) or start < 0 or start + count > total:
            raise ValueError()
        released = _time(data["timestamp"])
    else:
        count = data["count"]
        if not re.fullmatch(r"[0-9]{4}\.[0-9]{2}\.[0-9]{2}(?:\.[0-9]+)?", data["catalogVersion"]):
            raise ValueError()
        released = _time(data["dateReleased"])
    if type(count) is not int or count != len(items) or released > now:
        raise ValueError()
    records, withdrawn, seen = [], {}, set()
    for entry in items:
        obj = entry["cve"] if nvd else entry
        key = obj["id" if nvd else "cveID"]
        if not re.fullmatch(r"CVE-[0-9]{4}-[0-9]{4,19}", key) or key in seen:
            raise ValueError()
        seen.add(key)
        if nvd:
            published, updated = _time(obj["published"]), _time(obj["lastModified"])
            if not published <= updated <= released:
                raise ValueError()
            if obj["vulnStatus"] == "Rejected":
                withdrawn[key] = updated
                continue
            if obj["vulnStatus"] not in ("Received", "Awaiting Analysis", "Undergoing Analysis",
                                         "Analyzed", "Modified", "Deferred"):
                raise ValueError()
            description, = (d["value"] for d in obj["descriptions"] if d["lang"] == "en")
            text = pipeline.inspect(description)
            url = "https://nvd.nist.gov/vuln/detail/" + key
        else:
            added, due = _day(obj["dateAdded"]), _day(obj["dueDate"])
            if added > released.date() or added > due:
                raise ValueError()
            published = datetime.combine(added, datetime.min.time(), UTC)
            updated = released
            fields = ("vendorProject", "product", "vulnerabilityName", "shortDescription")
            parts = [pipeline.inspect(obj[k]) for k in fields]
            parts.append(pipeline.inspect_remediation(obj["requiredAction"]))
            parts.append("Due " + due.isoformat())
            text = pipeline.inspect("\n".join(parts))
            url = "https://www.cisa.gov/known-exploited-vulnerabilities-catalog?search_api_fulltext=" + key
        identity = uuid5(NAMESPACE_URL, f"{snapshot.tenant}/{snapshot.source}/{key}")
        records.append(Advisory(identity, key, url, published, updated, text,
                                sha256(text.encode()).hexdigest()))
    return Batch(snapshot, now, tuple(sorted(records, key=lambda x: x.cve_id)), tuple(sorted(withdrawn)),
                 released, start if nvd else 0, tuple(sorted(withdrawn.items())),
                 total if nvd else count, None if nvd else data["catalogVersion"])


def stage_advisories(raw: bytes, *, snapshot: ApprovedSnapshot, session: Grant,
                     resolve: Callable[[], Grant], scan: Callable[[bytes], bool],
                     pipeline: Pipeline, audit: Callable[[str], None]) -> Batch:
    return _checked(raw, snapshot, session, resolve, scan, pipeline, audit, (NVD, KEV), _parse)
