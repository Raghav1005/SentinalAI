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
            for filename in ("004_gateway_budget.sql", "005_attack_review.sql"):
                execute(cid, (ROOT/"migrations"/filename).read_text(encoding="utf-8"))
            config = SimpleNamespace(db_host="127.0.0.1",
                                     db_password=(root/"db_password").read_text(encoding="ascii"))
            check(partial(connect, config, root/"db"/"tls.crt", port), *actors)
            require(execute(cid, "SELECT count(*) FROM sentinel.attack_quarantine;") == "1",
                    "Missing quarantine record")
            require(execute(cid, "SELECT count(*) FROM sentinel.audit;") == "4",
                    "Unexpected audit total")
    print("PASS isolated PostgreSQL staging, review, masking, RLS, quarantine and cleanup")


if __name__ == "__main__":
    try:
        main()
    except Exception as error:
        print("Ingestion check failed", type(error).__name__, getattr(error, "sqlstate", None))
        raise SystemExit(1) from None
