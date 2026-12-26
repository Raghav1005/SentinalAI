"""Synthetic end-to-end acceptance. Real TLS SQL, Qdrant and CPU models. Simulated generation."""
import argparse
import asyncio
from dataclasses import replace
from datetime import UTC, datetime
from functools import partial
from hashlib import sha256
import json
from pathlib import Path
from tempfile import TemporaryDirectory
from types import SimpleNamespace
from uuid import uuid4

from qdrant_client.http.exceptions import UnexpectedResponse

from app.database import connect
from app.evaluation.retrieval import measure
from app.guardrails.pipeline import Pipeline
from app.ingestion import documents as docs
from app.ingestion.updates import Inbox, Update, ingest
from app.ingestion.attack import ApprovedSnapshot, Quarantined
from app.policy import Grant
from app.llm_gateway.gateway import Response, Pricing
from app.llm_gateway.routing import Route
from app.rag.answer import answer
from app.rag.catalog import Catalog
from app.rag.index import Writer, Reader, PUBLIC
from app.rag.models import MiniLM
from app.rag.search import Retrieval, Options
from scripts.qdrant_fixture import qdrant
from scripts.identity_fixture import provision
from scripts.verify_identity import database, seed, image, execute, require, ROOT
from scripts.verify_ingestion import check, check_advisories, denied

RULE = "59d42c31-031d-4ee0-8c42-01ab7431fed0"
DATE = datetime(2020, 1, 1, tzinfo=UTC)


SOURCES = ("attack", "nvd", "kev", "owasp", "sigma", "policy", "incident")


def evaluate(engine, analyst, stage):
    rankings = {}
    queries = [
        ("What protects passwords in storage?", {"owasp"}),
        ("Which events record failed logon attempts?", {"sigma"}),
        ("How often should the team review access permissions?", {"policy"}),
        ("Which incident affected the backup server?", {"incident"}),
        ("T9999", {"attack"}),
        ("CVE-2020-0001", {"nvd", "kev"}),
        ("CVE-2020-0000", set()),
    ]
    for mode, rerank in (("dense", 0), ("lexical", 0), ("hybrid", 0), ("hybrid", 12)):
        rows, times = [], []
        for query, relevant in queries:
            result = engine.search(analyst, query, Options(mode=mode, rerank=rerank))
            sources = [c.source for c in result.evidence]
            require(len(set(sources)) == len(sources), "Expected one record per fixture source")
            rankings[mode, rerank, query] = tuple((c.chunk_id, c.chunk_hash) for c in result.evidence)
            rows.append((relevant, sources))
            times.append(result.timings_ms["total"])
        print("synthetic-rag-v1", stage, mode, rerank, json.dumps(
            dict(metrics=[measure(rows, k) for k in (1, 3, 5)], median_ms=sorted(times)[3])), flush=True)


    return rankings


def verify_rebuild(root, cid, engine, actors, citation, baseline):
    """Recreate both collections in a fresh stack, without copying any vectors."""
    from secrets import token_bytes
    from time import monotonic
    from app.rag.index import PRIVATE
    from scripts.verify_restore import prepare, recover, snapshot

    _, admin, _, analyst, peer, foreign, *_ = actors
    key, context = token_bytes(32), b"rag-recovery/" + uuid4().bytes
    archive = snapshot(cid, key, context)
    start = monotonic()
    folder = root / "replacement"
    folder.mkdir()
    with (database(root, image("postgres", "16-alpine")) as target,
          qdrant(folder / "vectors") as clients):
        factory = prepare(target, root, [])
        recover(target, archive, key, context, "")
        catalog = Catalog(partial(factory, dbname="restored"))
        encoder, pipeline = engine.encoder, engine.pipeline
        writer = Writer(clients[0])
        writer.initialize(encoder)
        rebuilt = Retrieval(catalog, Reader(clients[1]), encoder, pipeline)
        collections = (PUBLIC, PRIVATE)

        def counts():
            return tuple(clients[1].count(name, exact=True).count for name in collections)

        require(counts() == (0, 0), "Recovery target already populated")
        for source in SOURCES:
            require(catalog.publish(admin, source, writer, encoder, pipeline) == 1,
                    "Unexpected rebuilt source count")
        require(counts() == (5, 2), "Incomplete collection rebuild")
        rebuilt.validate(analyst, (citation,))
        print(f"PASS restored SQL and rebuilt seven sources in {monotonic()-start:.2f}s", flush=True)
        observed = evaluate(rebuilt, analyst, "rebuilt")
        require(observed == baseline, "Citation identity, hash or rank changed during recovery")
        for actor in (peer, foreign):
            denied(PermissionError, rebuilt.validate, actor, (citation,))
            require(not rebuilt.search(actor, "review access permissions", source="policy").evidence,
                    "Recovered private policy leaked")
        catalog.revoke(admin, citation.document_id)
        denied(PermissionError, rebuilt.validate, analyst, (citation,))
        require(not rebuilt.search(analyst, "review access permissions", source="policy").evidence,
                "Revoked vector survived SQL access checks")
        require(catalog.publish(admin, "policy", writer, encoder, pipeline) == 0
                and counts() == (5, 1), "Rebuild resurrected revoked content")
        require(rebuilt.search(analyst, "backup server", source="incident",
                               options=Options(dense_min=-1, rerank=0)).evidence,
                "Unrelated private evidence lost")
        print("PASS 28 paired rankings, private access, revocation and selective pruning", flush=True)


def exercise(factory, actors, clients, root, cid):
    importer, admin, outsider, analyst, peer, foreign, worker, viewer, stranger = actors
    check(factory, importer, admin, outsider)
    check_advisories(factory, importer, admin, outsider)
    catalog = Catalog(factory)
    encoder = MiniLM(ROOT / ".models")
    writer = Writer(clients[0])
    writer.initialize(encoder)
    try:
        clients[1].delete(collection_name=PUBLIC, points_selector=[str(uuid4())])
    except UnexpectedResponse as exc:
        require(exc.status_code in (401, 403), "Unexpected Qdrant failure")
    else:
        raise RuntimeError("Reader gained write permissions")

    def clean(_):
        return False

    pipeline = Pipeline(anonymize=str, injection=clean, jailbreak=clean, toxicity=clean, secrets=clean)
    engine = Retrieval(catalog, Reader(clients[1]), encoder, pipeline)

    incoming, vault = root/"incoming", root/"quarantine"
    incoming.mkdir()
    vault.mkdir()
    import secrets
    inbox = Inbox(importer.tenant, incoming, vault, secrets.token_bytes(32))

    def add(source, text, key, day=1):
        raw = text.encode()
        snap = ApprovedSnapshot(importer.tenant, importer.actor, source, sha256(raw).hexdigest(),
                                f"{day:040x}")
        manifest = docs.Manifest(snap, key, DATE, DATE.replace(day=day), "access", "linux",
                                 analyst.actor if source in (docs.POLICY, docs.REPORT) else None)
        suffix = {docs.SIGMA: ".yml", docs.OWASP: ".md"}.get(source, ".txt")
        item = Update(manifest, snap.digest + suffix)
        (incoming/item.filename).write_bytes(raw)
        send = partial(ingest, factory, importer, inbox, item, pipeline=pipeline)
        require(send(lambda _: False) == "quarantined", "Scanner failure passed")
        require(send(lambda _: True) == "pending_review", "Missing pending item")
        review = partial(docs.review, factory, admin, docs.SOURCES[source], snap.digest)
        denied(PermissionError, docs.review, factory, outsider, docs.SOURCES[source], snap.digest)
        denied(PermissionError, docs.review, factory, importer, docs.SOURCES[source], snap.digest)
        require(review()[1] == snap.revision, "Wrong revision")
        review(approve=True)

    add(docs.OWASP, "# Password storage\nProtect stored passwords with a salted password hash.", "passwords")
    add(docs.SIGMA, f"title: Failed logon attempts\nid: {RULE}\nlogsource:\n  product: linux\n"
        "detection:\n  selection:\n    event: failed logon\n  condition: selection", RULE)
    add(docs.POLICY, "The team reviews access permissions every quarter.\nATT&CK: T9999", "access-policy")
    add(docs.REPORT, "The backup server experienced a storage failure during maintenance.", "backup")
    require(len(list(vault.glob("*.sealed"))) == 4, "Missing quarantine")
    for source in SOURCES:
        count = catalog.publish(admin, source, writer, encoder, pipeline)
        require(count == 1, "Unexpected publication count for " + source)
    print("PASS seven sources, approvals, sealed reader and reconciled publication", flush=True)
    query = "review access permissions"
    search = partial(engine.search, options=Options(rerank=0, dense_min=-1), source="policy")
    answer = search(analyst, query)
    require(len(answer.evidence) == 1, "Missing permitted evidence")
    citation, = answer.evidence
    from app.events.detect import Context
    from app.events.normalize import Source
    from app.events.service import Events
    from app.investigation import preview
    from uuid import UUID
    from datetime import timedelta
    service = Events(factory, worker, Context(worker.tenant), secrets.token_bytes(32), lambda _: True)
    source = Source(importer, uuid4(), "firewall", uuid4())
    start = datetime.now(UTC) - timedelta(minutes=5)
    rows = [dict(event_id=f"D{i}", timestamp=(start+timedelta(seconds=i)).isoformat(),
                 event_type="deny", username="synthetic", destination_ip="192.0.2.1") for i in range(6)]
    service.ingest(source, uuid4(), json.dumps(rows).encode())
    case, = service.incidents(admin)
    incident = UUID(case["incident_id"])
    revision = service.update(admin, incident, case["revision"], uuid4(), analyst=analyst.actor, viewer=viewer.actor)["revision"]
    investigate = partial(preview, service, analyst, incident, revision, engine=engine)
    result = investigate()
    require(result["counts"] == {"denial": 6} and result["review"] == "pending_review"
            and result["report"]["citations"][0]["chunk_id"] == str(citation.chunk_id)
            and citation.quote not in str(result), "Missing or unsafe graph evidence")
    denied(PermissionError, partial(preview, service, peer, incident, revision, engine=engine))
    from app.investigation import Reviews
    from app.events.service import Stale, Conflict
    reviews = Reviews(service, engine)
    from app.runs import Runs
    jobs = Runs(reviews)
    job = UUID(jobs.start(analyst, incident, revision, uuid4(), "triage")["run_id"])
    denied(LookupError, jobs.status, peer, job)
    denied(PermissionError, jobs.status, foreign, job)
    from unittest.mock import patch
    from time import sleep
    from app.progress import Progress
    enter = Progress.enter

    def interrupt(progress, node):
        if node == "correlate":
            raise ConnectionError("Synthetic interruption after retrieval")
        return enter(progress, node)

    with patch.object(Progress, "enter", interrupt):
        denied(ConnectionError, jobs.execute, jobs.claim())
    require(jobs.status(analyst, job)["status"] == "queued", "Retry missing")
    with service.transaction(analyst, {"S"}) as conn:
        saved, reads, rounds, deadline = conn.execute("""SELECT progress,reads_used,searches_used,expires_at
            FROM sentinel.investigation_job WHERE run_id=%s""", (job,)).fetchone()
        require(set(saved) == {"supervisor", "logs", "intelligence"} and citation.quote not in str(saved)
                and "synthetic" not in str(saved) and reads == 4 and rounds == 2, "Unexpected checkpoint")
    sleep(2.1)
    with patch.object(service, "timeline", side_effect=AssertionError("Timeline repeated")), \
         patch.object(engine, "search", side_effect=AssertionError("Search repeated")):
        recovered = Runs(Reviews(service, engine))
        recovered.execute(recovered.claim())
    with service.transaction(analyst, {"S"}) as conn:
        totals = conn.execute("""SELECT progress,reads_used,searches_used,expires_at,attempt
            FROM sentinel.investigation_job WHERE run_id=%s""", (job,)).fetchone()
        require(totals == ({}, 6, 2, deadline, 2), "Recovery reset budgets or retained checkpoint")
    print("PASS interrupted graph recovery, citation reauthorization, cumulative counters and cleanup", flush=True)
    report = Runs(reviews).report(analyst, job)
    require(report["report"]["citations"][0]["chunk_id"] == str(citation.chunk_id), "Draft integrity")
    require(report["report"]["risk_basis"] == dict(status="current", alert_count=1,
            current_max=35, rule_peaks={"ACCESS-1": 35}), "Recovered risk basis mismatch")
    candidate, = report["report"]["mitre_techniques"]
    require(candidate["identifier"] == "T9999" and candidate["status"] == "candidate"
            and candidate["mapping_citation"] == str(citation.chunk_id)
            and candidate["catalog_citation"] == report["report"]["citations"][1]["chunk_id"],
            "Synthetic mapping lost its evidence")
    print("PASS reviewed mapping and ATT&CK reference after recovery", flush=True)
    denied(LookupError, jobs.report, peer, job)
    denied(Stale, jobs.report, analyst, job, revision+1, uuid4(), "approve")
    denied(LookupError, jobs.report, viewer, job)
    denied(Conflict, jobs.report, analyst, job, revision, uuid4(), "publish")
    denied(PermissionError, jobs.report, viewer, job, revision, uuid4(), "approve")
    note = (analyst, job, revision, uuid4(), "note", "Verify the denial with the asset owner.")
    require(jobs.report(*note) == jobs.report(*note), "Note replay")
    denied(Conflict, jobs.report, *note[:-1], "Changed note")
    denied(PermissionError, jobs.report, analyst, job, revision, uuid4(), "note", "person@example.com")
    private = jobs.report(analyst, job)
    require(len(private["notes"]) == 1 and private["notes"][0]["text"] == note[-1]
            and private["decision"] is None, "Pending notes")
    jobs = check_rotation(factory, root, cid, jobs, analyst, job, revision, outsider)
    approval = (analyst, job, revision, uuid4(), "approve")
    require(jobs.report(*approval) == jobs.report(*approval), "Approval replay")
    denied(Conflict, jobs.report, analyst, job, revision, uuid4(), "reject")
    denied(LookupError, jobs.report, viewer, job)
    denied(Conflict, jobs.report, analyst, job, revision, uuid4(), "note", "Late note")
    publication = (analyst, job, revision, uuid4(), "publish")
    require(jobs.report(*publication) == jobs.report(*publication), "Publish replay")
    denied(LookupError, jobs.report, stranger, job)
    denied(PermissionError, jobs.report, admin, job)
    denied(PermissionError, jobs.report, viewer, job, revision, uuid4(), "note", "Test")
    denied(Conflict, jobs.report, analyst, job, revision, uuid4(), "publish")
    entry, = jobs.released(viewer, incident)
    require(entry["report_id"] == str(job) and not jobs.released(stranger, incident),
            "Published list isolation")
    require(not jobs.released(viewer, incident, before=datetime.fromisoformat(entry["draft_time"]), cursor=job),
            "Published list cursor")
    public = jobs.report(viewer, job)
    require(set(public) == {"revision", "report"} and set(public["report"]) ==
            {"incident_id", "status", "severity", "family", "redacted"} and public["report"]["redacted"],
            "Viewer field leak")
    with service.transaction(viewer, {"V"}) as conn:
        for table in ("review_note", "investigation_draft", "investigation_review"):
            require(not conn.execute(f"SELECT 1 FROM sentinel.{table} WHERE run_id=%s", (job,)).fetchone(),
                    "Viewer SQL leak")
    require(note[-1] not in execute(cid, f"SELECT details FROM sentinel.event_history WHERE incident_id='{incident}'"),
            "Note text in audit")
    second = [dict(r, event_id=f"B{i}", username="second-account") for i, r in enumerate(rows)]
    service.ingest(source, uuid4(), json.dumps(second).encode())
    other_case, = [item for item in service.incidents(admin) if item["incident_id"] != str(incident)]
    other_id = UUID(other_case["incident_id"])
    other_revision = service.update(admin, other_id, other_case["revision"], uuid4(),
                                    analyst=analyst.actor, viewer=viewer.actor)["revision"]
    other_job = UUID(jobs.start(analyst, other_id, other_revision, uuid4(), "triage")["run_id"])
    jobs.execute(jobs.claim())
    jobs.report(analyst, other_job, other_revision, uuid4(), "approve", "Owner confirmed.")
    jobs.report(analyst, other_job, other_revision, uuid4(), "publish")
    require(jobs.released(viewer, other_id), "Missing release before reassignment")
    service.update(admin, other_id, other_revision, uuid4(), analyst=analyst.actor, viewer=stranger.actor)
    for user in (viewer, stranger):
        require(not jobs.released(user, other_id), "Old release survived reassignment")
        denied(LookupError, jobs.report, user, other_job)
    print("PASS report discovery, terminal note and viewer reassignment", flush=True)
    print("PASS protected notes, explicit publication, viewer allowlist and SQL isolation", flush=True)
    print("PASS durable queued report, actor isolation, approval and replay", flush=True)
    run = reviews.start(analyst, incident, revision)["run_id"]
    denied(LookupError, reviews.resume, peer, run)
    resumed = Reviews(service, engine).resume(analyst, run, "approve")
    require(resumed["decision"] == "approve" and resumed["report"]["recommended_actions"],
            "Missing analyst review")
    require(reviews.resume(analyst, run, "approve") == resumed, "Decision replay")
    denied(Conflict, reviews.resume, analyst, run, "reject")
    print("PASS review restart, actor isolation, replay and conflicting decision", flush=True)
    print("PASS parallel LangGraph, assigned evidence, Qdrant and SQL citation verification", flush=True)
    from app.operations import overview
    from psycopg.errors import InsufficientPrivilege
    with service.transaction(analyst, {"S"}) as conn:
        require(not conn.execute("SELECT 1 FROM sentinel.node_measurement").fetchone(),
                "Raw node measurements exposed")
    def direct_metrics():
        with service.transaction(analyst, {"S"}) as conn:
            conn.execute("SELECT sentinel.operations(60)")
    denied(InsufficientPrivilege, direct_metrics)
    before = overview(service, admin, 60)
    require(before["jobs"]["ready"] == 2 and before["jobs"]["retries_on_finished"] == 1,
            "Job completion or recovery accounting")
    require(before["nodes"]["correlate"]["failed"] == 1
            and before["nodes"]["intelligence"]["reused"] == 1
            and before["nodes"]["logs"]["samples"] == 3, "Attempt telemetry")
    require(all(n["calls"] == 0 and n["micro_usd"] == 0 for n in before["nodes"].values()),
            "Unexpected generative usage in deterministic graph")
    require(before["gateway"]["charged_tokens"] == 0, "Unexpected initial ledger charge")
    verify_generation(engine, analyst, query, citation)
    after = overview(service, admin, 60)
    require(after["gateway"]["charged_tokens"] == 264
            and after["gateway"]["charged_micro_usd"] == 2
            and after["gateway"]["unknown"] == 0, "Ledger mismatch")
    require(str(analyst.actor) not in str(after) and str(job) not in str(after)
            and citation.quote not in str(after), "Operational content leak")
    with factory() as conn:
        from app.database import scoped
        with scoped(conn, outsider.tenant, outsider.actor):
            foreign_stats, = conn.execute("SELECT sentinel.operations(60)").fetchone()
            require(foreign_stats["jobs"]["ready"] == 0 and not foreign_stats["nodes"]
                    and foreign_stats["gateway"]["charged_tokens"] == 0, "Foreign metrics leak")
    print("PASS tenant operations, gateway charges, failed and reused node measurements", flush=True)
    for user in (peer, foreign):
        require(not search(user, query).evidence, "ACL leakage")
        denied(PermissionError, engine.validate, user, answer.evidence)
    denied(PermissionError, search, replace(analyst, version=2), query)
    denied(PermissionError, search, admin, query)
    denied(PermissionError, engine.validate, analyst, (citation.model_copy(update={"quote": "changed"}),))
    require(not search(analyst, query, platform="windows").evidence, "Platform mismatch")
    require(not search(analyst, query, category="other").evidence, "Category mismatch")
    require(engine.search(analyst, "failed logon", identifier=RULE,
                          options=Options(rerank=0, dense_min=-1)).evidence, "Missing rule")
    baseline = evaluate(engine, analyst, "original")
    verify_rebuild(root, cid, engine, actors, citation, baseline)
    verify_trials(engine, service, analyst, peer, incident, revision, citation)
    ledger = overview(service, admin, 60)["gateway"]
    require(ledger["charged_tokens"] == 8 * 132 and ledger["unknown"] == 0,
            "Trial usage not settled")
    for identifier, sources in (("T9999", {"attack"}), ("CVE-2020-0001", {"kev", "nvd"}),
                                ("CVE-2020-0000", set()), (RULE, {"sigma"})):
        result = engine.search(analyst, identifier)
        require({c.source for c in result.evidence} == sources, "Exact identifier mismatch")
    add(docs.POLICY, "Access permissions require a monthly review.", "access-policy", day=2)
    require(not search(analyst, query).evidence, "Stale vector visible")
    denied(PermissionError, engine.validate, analyst, answer.evidence)
    catalog.publish(admin, "policy", writer, encoder, pipeline)
    require("monthly" in search(analyst, query).text, "New version missing")
    catalog.revoke(admin, citation.document_id)
    require(not search(analyst, query).evidence, "Revocation missed")
    denied(Stale, jobs.report, analyst, job)
    denied(Stale, jobs.report, *approval)
    denied(Stale, reviews.resume, analyst, run)
    revoked = investigate()
    require(revoked["review"] == "escalate" and not revoked["report"]["citations"],
            "Withdrawn intelligence visible")
    print("PASS revoked guidance escalated without citations", flush=True)
    require(jobs.expire() == 0, "Premature draft expiry")
    require(overview(service, admin, 60)["nodes"] == after["nodes"], "Recent telemetry purged")
    execute(cid, f"""UPDATE sentinel.node_measurement SET recorded_at=clock_timestamp()-interval '31 days'
        WHERE run_id='{job}'""")
    jobs.expire()
    require(execute(cid, f"SELECT count(*) FROM sentinel.node_measurement WHERE run_id='{job}'") == "0",
            "Expired telemetry retained")
    require(overview(service, admin, 60)["nodes"]["logs"]["samples"] == 1, "Other run lost")
    print("PASS node measurement retention and run isolation", flush=True)
    require(jobs.released(viewer, incident), "Missing release before retention check")
    held = UUID(report["report"]["supporting_evidence"][0][0])
    execute(cid, f"""INSERT INTO sentinel.event_hold VALUES ('{worker.tenant}','{held}');
        UPDATE sentinel.investigation_draft SET published_at=clock_timestamp()-interval '91 days'
        WHERE run_id='{job}'""")
    require(jobs.expire() == 0, "Held draft expired")
    denied(LookupError, jobs.report, viewer, job)
    with service.transaction(analyst, {"S"}) as conn:
        require(not conn.execute("SELECT 1 FROM sentinel.investigation_draft WHERE run_id=%s",
                                 (job,)).fetchone(), "Expired draft still visible")
    execute(cid, f"DELETE FROM sentinel.event_hold WHERE event_id='{held}'")
    require(jobs.expire() == 1 and jobs.expire() == 0, "Draft cleanup replay")
    for table in ("review_note", "report_release"):
        require(execute(cid, f"SELECT count(*) FROM sentinel.{table} WHERE run_id='{job}'") == "0",
                "Dependent data survived purge")
    print("PASS expired draft hidden, held, released and purged once", flush=True)
    require(not catalog.publish(admin, "policy", writer, encoder, pipeline), "Revoked version returned")
    require(clients[1].count("knowledge_private_v1", exact=True).count == 1,
            "Superseded private points remain")
    print("PASS tenant, actor, version, metadata, citation and revocation checks", flush=True)


def check_rotation(factory, root, cid, jobs, analyst, job, revision, outsider):
    """Disposable role, synthetic keys and a controlled rollback halfway through."""
    from secrets import token_bytes, token_urlsafe
    from unittest.mock import patch
    import psycopg
    from psycopg import sql
    from psycopg.errors import InsufficientPrivilege
    from cryptography.exceptions import InvalidTag
    from app.note_keys import NoteKey, NoteKeyUnavailable, encrypt
    from app.runs import Runs
    from scripts.rotate_note_keys import rotate

    password = token_urlsafe(36)
    execute(cid, sql.SQL("CREATE ROLE rotation_fixture LOGIN NOINHERIT NOSUPERUSER "
                         "NOBYPASSRLS PASSWORD {}; GRANT sentinel_note_maintenance TO rotation_fixture;")
            .format(password).as_string())
    with factory() as conn:
        port = conn.info.port
    maintenance = partial(psycopg.connect, host="127.0.0.1", port=port, user="rotation_fixture",
                          password=password, dbname="sentinelai", sslmode="verify-full",
                          sslrootcert=str(root/"db"/"tls.crt"), autocommit=True, connect_timeout=5)
    tenant = analyst.tenant
    legacy = NoteKey(1, jobs.events.secret)
    second = NoteKey(2, token_bytes(32))
    third = NoteKey(3, token_bytes(32))
    jobs.report(analyst, job, revision, uuid4(), "note", "Second review note.")
    original = jobs.report(analyst, job)
    denied(InsufficientPrivilege, rotate, factory, tenant, legacy, second)
    denied(InvalidTag, rotate, maintenance, tenant, NoteKey(1, token_bytes(32)), second)
    calls = []
    def interrupt(*args):
        if calls:
            raise RuntimeError("Synthetic rotation interruption")
        calls.append(True)
        return encrypt(*args)
    with patch("scripts.rotate_note_keys.encrypt", side_effect=interrupt):
        denied(RuntimeError, rotate, maintenance, tenant, legacy, second)
    require(calls and jobs.report(analyst, job) == original, "Partial note rotation")
    require(execute(cid, "SELECT count(*) FROM sentinel.note_key_history") == "0", "Partial key switch")
    require(rotate(maintenance, tenant, legacy, second) == 2, "Unexpected migration count")
    require(rotate(maintenance, tenant, legacy, second) == 0, "Repeated rotation")
    denied(NoteKeyUnavailable, jobs.report, analyst, job)
    denied(NoteKeyUnavailable, jobs.report, analyst, job, revision, uuid4(), "note", "Stale writer.")
    wrong = Runs(jobs.reviews, note_key=NoteKey(2, token_bytes(32)))
    denied(NoteKeyUnavailable, wrong.report, analyst, job)
    recovered = Runs(jobs.reviews, note_key=second)
    require(recovered.report(analyst, job) == original, "Restored note mismatch")
    recovered.report(analyst, job, revision, uuid4(), "note", "Post-rotation note.")
    latest = recovered.report(analyst, job)
    denied(ValueError, rotate, maintenance, tenant, second, NoteKey(3, legacy.secret))
    require(rotate(maintenance, tenant, second, third) == 3, "Second cutover failed")
    denied(NoteKeyUnavailable, recovered.report, analyst, job)
    current = Runs(jobs.reviews, note_key=third)
    require(current.report(analyst, job) == latest, "Post-rotation recovery")
    require(execute(cid, f"SELECT count(*) FROM sentinel.note_key_history WHERE tenant_id='{outsider.tenant}'")
            == "0", "Foreign tenant changed")
    print("PASS note rotation, rollback, key retirement, stale writer and restart recovery", flush=True)
    return current


def verify_trials(engine, service, analyst, peer, incident, revision, citation):
    from app.evaluation.comparison import ARMS
    from app.evaluation.trials import run_trial

    class FixtureProvider:
        def __init__(self):
            self.calls = []

        def upper_bound(self, text):
            return len(text.encode())

        async def generate(self, text, max_output):
            payload = json.loads(text)
            require(set(payload) == {"task", "question", "passages"}, "Unexpected trial fields")
            records = payload.pop("passages")
            require(all(set(row) == {"text"} and type(row["text"]) is str for row in records),
                    "Unexpected passage fields")
            passages = [row["text"] for row in records]
            self.calls.append((payload, len(passages)))
            result = (dict(summary=passages[0], uncertainty="extractive") if passages
                      else dict(summary="No evidence", uncertainty="insufficient"))
            return Response(json.dumps(result), 100, 32)

    provider = FixtureProvider()
    routes = {analyst.tenant: Route(provider, Pricing(100, 100))}
    trial = partial(run_trial, engine=engine, events=service, incident=incident,
                    revision=revision, routes=routes)
    denied(PermissionError, partial(trial, analyst=peer), "model")
    require(not provider.calls, "Unassigned trial reached provider")
    results = [trial(arm, analyst=analyst) for arm in ARMS]
    require(len(provider.calls) == 6 and all(p == provider.calls[0][0] for p, _ in provider.calls),
            "Trial prompt drift")
    require(provider.calls[0][1] == 0 and results[0].outcome == "abstained",
            "Evidence leaked into baseline")
    require(all(r.selected == citation.chunk_id for r in results[1:]), "Trial selection mismatch")
    require(results[-1].context == results[-2].context and len(results[-1].context) == 2,
            "Graph context mismatch")
    print("PASS six extractive trial paths, simulated provider and assignment denial", flush=True)


def verify_generation(engine, analyst, query, citation):
    class Provider:
        forged = False

        def upper_bound(self, text):
            return len(text.encode())

        async def generate(self, text, max_output):
            require(citation.quote in json.loads(text)["passages"], "Missing evidence")
            summary = "Unsupported" if self.forged else citation.quote
            return Response(json.dumps(dict(summary=summary, uncertainty="extractive")), 100, 32)

    provider = Provider()
    routes = {analyst.tenant: Route(provider, Pricing(100, 100))}

    def run():
        return asyncio.run(answer(engine, analyst, query, routes=routes, source="policy",
                                  options=Options(rerank=0, dense_min=-1)))

    require(run().evidence == (citation,), "Missing gateway evidence")
    provider.forged = True
    denied(PermissionError, run)
    print("PASS budgeted mock generation and rejection of unsupported claims", flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--scan", action="store_true")
    args = parser.parse_args()
    with TemporaryDirectory(prefix="rag-check-") as folder:
        root = Path(folder)
        provision(root)
        tenant, other = uuid4(), uuid4()
        actors = [Grant(t, uuid4(), r, 1, True) for t, r in
                  ((tenant, "I"), (tenant, "A"), (other, "A"), (tenant, "S"), (tenant, "S"), (other, "S"), (tenant, "W"),
                   (tenant, "V"), (tenant, "V"))]
        grants = [(str(uuid4()), str(g.tenant), str(g.actor), g.role) for g in actors]
        with (qdrant(root/"vectors", scan_image=args.scan) as clients,
              database(root, image("postgres", "16-alpine")) as cid):
            port = seed(cid, root, grants)
            for number in range(4, 16):
                path, = (ROOT/"migrations").glob(f"{number:03}_*.sql")
                execute(cid, path.read_text(encoding="utf8"))
            execute(cid, "INSERT INTO sentinel.budget_policy "
                    "(tenant_id,request_tokens,request_micro,daily_actor_micro,monthly_micro,monthly_tokens,actor_rpm) "
                    "SELECT DISTINCT tenant_id,4096,100,1000,1000,20000,10 FROM sentinel.memberships;")
            config = SimpleNamespace(db_host="127.0.0.1",
                                     db_password=(root/"db_password").read_text(encoding="ascii"))
            exercise(partial(connect, config, root/"db"/"tls.crt", port), actors, clients, root, cid)
    print("PASS isolated RAG cleanup. Scanner and guardrail models simulated.")


if __name__ == "__main__":
    main()
