"""Disposable PostgreSQL verification using synthetic STIX and simulated detectors."""
from dataclasses import replace
from functools import partial
from hashlib import sha256
import json
from pathlib import Path
from tempfile import TemporaryDirectory
from types import SimpleNamespace
from uuid import uuid4

from psycopg.errors import UniqueViolation, InsufficientPrivilege

from app.database import connect, scoped
from app.guardrails.pipeline import Pipeline
from app.ingestion.attack import ApprovedSnapshot, Quarantined, SOURCE
from app.ingestion.review import decide, inspect_pending, submit
from app.ingestion import advisory_review as queue
from app.ingestion.advisories import NVD, KEV
from app.policy import Grant
from scripts.identity_fixture import provision
from scripts.verify_identity import database, execute, image, require, seed
from scripts.verify_postgres import ROOT


def denied(error, fn, *args):
    try:
        fn(*args)
    except error:
        return
    raise RuntimeError("Missing rejection")


def check(factory, importer, admin, outsider):
    def clean(_):
        return False

    pipeline = Pipeline(anonymize=str, secrets=clean, injection=clean,
                        jailbreak=clean, toxicity=clean)
    obj = dict(type="attack-pattern", id=f"attack-pattern--{uuid4()}", spec_version="2.1",
               x_mitre_domains=["enterprise-attack"], name="Fixture", description="x@example.org",
               x_mitre_platforms=["Linux"], created="2020-01-01T00:00:00Z",
               modified="2021-01-01T00:00:00Z", external_references=[dict(
                   source_name="mitre-attack", external_id="T9999",
                   url="https://attack.mitre.org/techniques/T9999/")])
    raw = json.dumps(dict(type="bundle", id=f"bundle--{uuid4()}", objects=[obj])).encode()
    snap = ApprovedSnapshot(importer.tenant, importer.actor, SOURCE, sha256(raw).hexdigest(), "a"*40)
    send = partial(submit, factory, importer, snap, raw, pipeline=pipeline)
    denied(Quarantined, send, lambda _: False)
    send(lambda _: True)
    denied(UniqueViolation, send, lambda _: True)
    denied(PermissionError, inspect_pending, factory, outsider, snap.revision)
    denied(PermissionError, inspect_pending, factory, importer, snap.revision)
    denied(PermissionError, inspect_pending, factory, replace(admin, version=2), snap.revision)
    digest, payload = inspect_pending(factory, admin, snap.revision)
    require(payload["records"][0]["description"] == "[REDACTED]", "PII in queue")
    with factory() as conn, scoped(conn, outsider.tenant, outsider.actor):
        require(conn.execute("SELECT count(*) FROM sentinel.attack_import").fetchone() == (0,),
                "RLS exposed foreign imports")
    denied(PermissionError, decide, factory, admin, snap.revision, "0"*64, True)
    decide(factory, admin, snap.revision, digest, True)
    denied(UniqueViolation, decide, factory, admin, snap.revision, digest, False)
    denied(PermissionError, inspect_pending, factory, admin, snap.revision)

    def mutate():
        with factory() as conn, scoped(conn, admin.tenant, admin.actor):
            conn.execute("UPDATE sentinel.attack_review SET approved=false")

    denied(InsufficientPrivilege, mutate)


def check_advisories(factory, importer, admin, outsider):
    def clean(_):
        return False

    pipeline = Pipeline(anonymize=str, secrets=clean, injection=clean, jailbreak=clean, toxicity=clean)
    key = "CVE-2020-0000"

    def submit_feed(source, feed, revision, approve=True):
        raw = json.dumps(feed).encode()
        digest = sha256(raw).hexdigest()
        snap = ApprovedSnapshot(importer.tenant, importer.actor, source, digest, revision*40)
        send = partial(queue.submit, factory, importer, snap, raw, lambda _: True, pipeline)
        send()
        denied(UniqueViolation, send)
        denied(PermissionError, queue.inspect_pending, factory, outsider, source, digest)
        _, _, _, payload = queue.inspect_pending(factory, admin, source, digest)
        require("example.org" not in str(payload), "Advisory PII")
        queue.decide(factory, admin, source, digest, approve)
        denied(UniqueViolation, queue.decide, factory, admin, source, digest, not approve)

    def nvd(day, status, page=0, identifier=key):
        timestamp = f"2020-01-0{day}T01:00:00"
        obj = dict(id=identifier, published="2020-01-01T00:00:00", lastModified=timestamp,
                   vulnStatus=status, descriptions=[dict(lang="en", value="test@example.org")])
        return dict(format="NVD_CVE", version="2.0", timestamp=timestamp, totalResults=2,
                    resultsPerPage=1, startIndex=page, vulnerabilities=[dict(cve=obj)])

    def kev(day, identifier):
        obj = dict(cveID=identifier, vendorProject="Fixture", product="Example",
                   vulnerabilityName="Synthetic", shortDescription="test@example.org",
                   requiredAction="Review", dateAdded="2020-01-01", dueDate="2020-01-09")
        return dict(count=1, catalogVersion=f"2020.01.0{day}",
                    dateReleased=f"2020-01-0{day}T00:00:00Z", vulnerabilities=[obj])

    preview = partial(queue.current, factory, admin)
    other = "CVE-2020-0001"
    submit_feed(NVD, nvd(2, "Analyzed"), "a")
    submit_feed(NVD, nvd(2, "Analyzed", 1, other), "a")
    submit_feed(KEV, kev(2, key), "a")
    require(preview(NVD, key) and preview(NVD, other) and preview(KEV, key), "Missing pages")
    require(queue.current(factory, outsider, NVD, key) is None, "Foreign advisory")
    submit_feed(NVD, nvd(3, "Rejected"), "b", False)
    require(preview(NVD, key), "Denied revision applied")
    submit_feed(NVD, nvd(4, "Rejected"), "c")
    submit_feed(NVD, nvd(1, "Analyzed"), "d")
    require(not preview(NVD, key) and preview(KEV, key), "Withdrawal or source isolation failed")
    submit_feed(KEV, kev(4, other), "b")
    submit_feed(KEV, kev(3, key), "c")
    require(not preview(KEV, key) and preview(KEV, other), "Catalog rollback")
    print("PASS advisory pages, independent review, tenant isolation and withdrawal ordering")


def main():
    ref = image("postgres", "16-alpine")
    with TemporaryDirectory(prefix="sentinel-ingest-") as folder:
        root = Path(folder)
        provision(root)
        tenant = uuid4()
        actors = [Grant(tenant, uuid4(), "I", 1, True), Grant(tenant, uuid4(), "A", 1, True),
                  Grant(uuid4(), uuid4(), "A", 1, True)]
        grants = [(str(uuid4()), str(g.tenant), str(g.actor), g.role) for g in actors]
        with database(root, ref) as cid:
            port = seed(cid, root, grants)
            for filename in ("004_gateway_budget.sql", "005_attack_review.sql",
                             "006_advisory_review.sql"):
                execute(cid, (ROOT/"migrations"/filename).read_text(encoding="utf-8"))
            config = SimpleNamespace(db_host="127.0.0.1",
                                     db_password=(root/"db_password").read_text(encoding="ascii"))
            check(partial(connect, config, root/"db"/"tls.crt", port), *actors)
            require(execute(cid, "SELECT count(*) FROM sentinel.attack_quarantine;") == "1",
                    "Missing quarantine record")
            require(execute(cid, "SELECT count(*) FROM sentinel.audit;") == "4",
                    "Unexpected audit total")
            check_advisories(partial(connect, config, root/"db"/"tls.crt", port), *actors)
    print("PASS isolated PostgreSQL staging, review, masking, RLS, quarantine and cleanup")


if __name__ == "__main__":
    try:
        main()
    except Exception as error:
        print("Ingestion check failed", type(error).__name__, getattr(error, "sqlstate", None))
        raise SystemExit(1) from None
