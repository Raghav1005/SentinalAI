"""Offline recovery rehearsal. Only accepts data from its own disposable fixture."""
from datetime import UTC, datetime
from functools import partial
import json
from pathlib import Path
from secrets import token_bytes, token_urlsafe
import subprocess
from tempfile import TemporaryDirectory
from time import monotonic
from types import SimpleNamespace
from uuid import UUID, uuid4

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
import psycopg

from app.database import scoped
from app.note_keys import NoteKey, NoteKeyUnavailable
from scripts.rotate_note_keys import rotate
from app.events.detect import Context
from app.events.normalize import Source
from app.events.service import Events, Stale
from app.guardrails.pipeline import Pipeline
from app.policy import Grant
from app.runs import Reviews, Runs
from scripts.identity_fixture import provision
from scripts.verify_identity import ROOT, database, execute, image, require, seed
from scripts.verify_ingestion import denied
from scripts.verify_postgres import docker


def prepare(cid, root, actors):
    grants = [(str(uuid4()), str(g.tenant), str(g.actor), g.role) for g in actors]
    port = seed(cid, root, grants)
    for number in range(4, 16):
        path, = (ROOT / "migrations").glob(f"{number:03}_*.sql")
        execute(cid, path.read_text(encoding="utf8"))
    return partial(psycopg.connect, host="127.0.0.1", port=port,
                   user="sentinel_runtime", password=(root / "db_password").read_text(),
                   sslmode="verify-full", sslrootcert=str(root / "db" / "tls.crt"),
                   connect_timeout=5, autocommit=True)


def jobs(factory, worker, secret):
    events = Events(factory, worker, Context(worker.tenant, changes={}), secret, lambda _: True)

    def clean(_):
        return False

    pipeline = Pipeline(anonymize=str, injection=clean, jailbreak=clean, toxicity=clean, secrets=clean)
    engine = SimpleNamespace(search=lambda *a, **kw: SimpleNamespace(evidence=()), pipeline=pipeline)
    return Runs(Reviews(events, engine))


def rotate_fixture(cid, factory, tenant, secret, current):
    password = token_urlsafe(36)
    execute(cid, psycopg.sql.SQL(
        "CREATE ROLE rotate_fixture LOGIN NOINHERIT NOSUPERUSER NOBYPASSRLS PASSWORD {}; "
        "GRANT sentinel_note_maintenance TO rotate_fixture;").format(password).as_string())
    maintenance = partial(factory, dbname="sentinelai", user="rotate_fixture", password=password)
    require(rotate(maintenance, tenant, NoteKey(1, secret), current) == 1, "Note rotation failed")


def snapshot(cid, key, context):
    dump = subprocess.run(["docker", "exec", cid, "pg_dump", "-U", "postgres",
                           "-Fc", "-n", "sentinel", "-d", "sentinelai"],
                          check=True, capture_output=True, timeout=60).stdout
    nonce = token_bytes(12)
    return nonce + AESGCM(key).encrypt(nonce, dump, context)


def decrypt(archive, key, context):
    return AESGCM(key).decrypt(archive[:12], archive[12:], context)


def recover(cid, archive, key, context, revocation):
    dump = decrypt(archive, key, context)
    # Cluster roles were created separately in the bootstrap database.
    execute(cid, "CREATE DATABASE restored TEMPLATE template0")
    subprocess.run(["docker", "exec", "-i", cid, "pg_restore", "-U", "postgres",
                    "-d", "restored", "--single-transaction", "--exit-on-error"],
                   input=dump, capture_output=True, check=True, timeout=60)
    docker("exec", "-i", cid, "psql", "-X", "-U", "postgres", "-d", "restored",
           "-v", "ON_ERROR_STOP=1", stdin=f"""
        BEGIN;
        {revocation}
        UPDATE sentinel.investigation_job SET status='cancelled', lease_until=NULL
            WHERE status IN ('queued','running');
        COMMIT;
    """)


def main():
    ref = image("postgres", "16-alpine")
    tenant = uuid4()
    actors = [Grant(tenant, uuid4(), role, 1, True) for role in "ASVIW"]
    admin, analyst, viewer, importer, worker = actors
    peer = Grant(uuid4(), uuid4(), "S", 1, True)
    secret, key = token_bytes(32), token_bytes(32)
    context = b"sentinel/restore/v1/" + uuid4().bytes
    with TemporaryDirectory(prefix="sentinel-restore-") as folder:
        root = Path(folder)
        provision(root)
        with database(root, ref) as src:
            factory = prepare(src, root, [*actors, peer])
            before = jobs(partial(factory, dbname="sentinelai"), worker, secret)
            source = Source(importer, uuid4(), "windows", uuid4(), True)
            event = dict(event_id="win1", timestamp=datetime.now(UTC).isoformat(),
                         event_type="4719", hostname="synthetic-host")
            before.events.ingest(source, uuid4(), json.dumps([event]).encode())
            case, = before.events.incidents(admin)
            incident = UUID(case["incident_id"])
            revision = before.events.update(admin, incident, case["revision"], uuid4(),
                                            analyst=analyst.actor, viewer=viewer.actor)["revision"]
            run = UUID(before.start(analyst, incident, revision, uuid4(), "triage")["run_id"])
            before.execute(before.claim())
            note = (analyst, run, revision, uuid4(), "note", "Confirm change ticket with owner.")
            receipt = before.report(*note)
            expected = before.report(analyst, run)
            require(expected["notes"][0]["text"] == note[-1], "Missing fixture note")
            current = NoteKey(2, token_bytes(32))
            rotate_fixture(src, factory, tenant, secret, current)
            before = Runs(before.reviews, note_key=current)
            pending = UUID(before.start(analyst, incident, revision, uuid4(), "verification")["run_id"])
            lease = before.claim()
            require(lease.run == pending, "Missing live lease")
            queued = UUID(before.start(analyst, incident, revision, uuid4(), "triage")["run_id"])
            archive = snapshot(src, key, context)
            revocation = f"""UPDATE sentinel.memberships SET active=false, grant_version=grant_version+1
                WHERE tenant_id='{tenant}' AND actor_id='{admin.actor}';"""
            execute(src, revocation)
            denied(PermissionError, before.events.incidents, admin)

        denied(InvalidTag, decrypt, archive, token_bytes(32), context)
        denied(InvalidTag, decrypt, archive, key, context + b"x")
        denied(InvalidTag, decrypt, archive[:-1] + bytes([archive[-1] ^ 1]), key, context)
        print("PASS archive rejects wrong key, context and tampering", flush=True)
        start = monotonic()
        with database(root, ref) as dst:
            factory = prepare(dst, root, [])
            recover(dst, archive, key, context, revocation)
            restored = partial(factory, dbname="restored")
            after = jobs(restored, worker, secret)
            denied(PermissionError, after.events.incidents, admin)
            for actor, visible in ((analyst, {run, pending, queued}), (peer, set())):
                with restored() as conn, scoped(conn, actor.tenant, actor.actor):
                    rows = conn.execute("SELECT run_id FROM sentinel.investigation_job")
                    require({row[0] for row in rows} == visible, "Restored job visibility mismatch")
            denied(NoteKeyUnavailable, after.report, analyst, run)
            wrong = Runs(after.reviews, note_key=NoteKey(2, token_bytes(32)))
            denied(NoteKeyUnavailable, wrong.report, analyst, run)
            after = Runs(after.reviews, note_key=current)
            require(after.report(*note) == receipt and after.report(analyst, run) == expected,
                    "Report, note or replay mismatch")
            require(all(after.status(analyst, job)["status"] == "cancelled" for job in (pending, queued))
                    and after.claim() is None,
                    "Restored work still runnable")
            denied(Stale, after.execute, lease)
            print(f"PASS revoked access, RLS, draft, rotated note replay and lease fencing in {monotonic()-start:.2f}s")
    print("PASS disposable recovery cleanup")


if __name__ == "__main__":
    main()
