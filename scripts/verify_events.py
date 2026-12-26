"""Isolated Phase 3 checks. No existing database or real security logs."""
import argparse
from concurrent.futures import ThreadPoolExecutor
from hashlib import sha256
import os
import ssl
import subprocess
from datetime import UTC, datetime, timedelta
from functools import partial
import json
from pathlib import Path
from secrets import token_bytes, token_urlsafe
from tempfile import TemporaryDirectory
from types import SimpleNamespace
from uuid import UUID, uuid4

from app.api import create_app
from app.database import connect, scoped
from app.events.api import EventEndpoints
from app.events.detect import Context
from app.events.normalize import Source, keyed
from app.events.service import Events, Conflict, Stale
from app.policy import Grant
from scripts.identity_fixture import provision, CLIENT, ISSUER, ORIGIN
from scripts.verify_identity import keycloak, live_api, sign_in, verify_libraries, wait_for_realm
from scripts.verify_identity import database, seed, execute, image, require, ROOT
from scripts.verify_ingestion import denied


def check(factory, cid, actors, investigate=False):
    admin, analyst, viewer, peer, importer, worker, foreign, other, other_worker = actors
    tenant = admin.tenant
    secret = token_bytes(32)
    host = keyed(secret, str(tenant), "host", "workstation")
    service = Events(factory, worker, Context(tenant, tiers={host: "important"}, changes={}),
                     secret, lambda _: True)
    source = Source(importer, uuid4(), "linux", uuid4())
    start = datetime.now(UTC).replace(microsecond=0) - timedelta(hours=1)

    def row(n, minute, kind="failed_password"):
        return dict(event_id=f"E{n}", timestamp=(start+timedelta(minutes=minute)).isoformat(),
                    hostname="Workstation", source_ip="192.0.2.1", username="SyntheticUser",
                    event_type=kind, message="password=synthetic-only")

    def send(rows):
        return service.ingest(source, uuid4(), json.dumps(rows).encode())

    failures = [row(i, i) for i in range(5)]
    send(failures[:4])
    second = Events(factory, other_worker, Context(other.tenant), token_bytes(32), lambda _: True)
    second.ingest(Source(other, uuid4(), "linux", uuid4()), uuid4(), json.dumps(failures[4:]).encode())
    require(not service.incidents(admin) and not second.incidents(foreign), "AUTH-B leakage")
    print("PASS AUTH-B tenant partition", flush=True)
    raw = json.dumps([failures[4], row(5, 6, "accepted_password")]).encode()
    command = uuid4()
    with ThreadPoolExecutor(max_workers=3) as pool:
        results = list(pool.map(lambda _: service.ingest(source, command, raw), range(3)))
    require(results[0]["accepted"] == 2 and len({r["batch_id"] for r in results}) == 1, "Replay")
    denied(Conflict, service.ingest, source, command, b"[]")
    require(send(failures)["duplicates"] == 5, "Duplicate normalization")
    require(send([row(0, 2)])["collisions"] == 1, "Changed upstream ID")
    require(send([row(9, 3)])["backfill"] == 1, "Late review")
    case, = service.incidents(admin, level="high", query="AUTH")
    require(case["risk"] == 70 and case["severity"] == "high", "AUTH-A score")
    incident = UUID(case["incident_id"])
    require(not service.incidents(analyst), "Unassigned leak")
    denied(PermissionError, service.timeline, admin, incident)
    denied(PermissionError, service.incidents, foreign)
    denied(LookupError, second.detail, foreign, incident)
    change = partial(service.update, admin, incident, case["revision"], analyst=analyst.actor,
                     viewer=viewer.actor)
    action = uuid4()
    result = change(command=action)
    require(change(command=action) == result, "Assignment replay")
    denied(Stale, partial(change, command=uuid4()))
    require(service.assigned(analyst, incident) and not service.assigned(peer, incident), "Assignments")
    denied(LookupError, service.timeline, peer, incident)
    denied(PermissionError, service.timeline, viewer, incident)
    require("alerts" not in service.detail(viewer, incident), "Viewer saw evidence")
    detail = service.detail(analyst, incident)
    require([a["rule"] for a in detail["alerts"]] == ["AUTH-1", "AUTH-2"], "Escalation")
    events = service.timeline(analyst, incident)
    require(len(events) == 6 and "SyntheticUser" not in str(events) and "synthetic-only" not in str(events),
            "Evidence count or redaction")
    require(len(service.timeline(analyst, incident, after=datetime.fromisoformat(events[2]["timestamp"]),
                                 cursor=UUID(events[2]["event_id"]))) == 3, "Cursor")
    print("PASS AUTH-A six events, risk 70, replay, collisions, role and assignment checks", flush=True)

    if investigate:
        from app.investigation import preview
        report = preview(service, analyst, incident, detail["revision"])
        require(report["review"] == "pending_review" and report["severity"] == "high"
                and report["counts"] == {"failure": 5, "success": 1}
                and len(report["references"]) == 6, "Investigation preview")
        denied(PermissionError, preview, service, peer, incident, detail["revision"])
        print("PASS LangGraph assigned incident evidence preview", flush=True)
        from app.runs import Runs, Reviews
        engine = SimpleNamespace(search=lambda *a, **kw: SimpleNamespace(evidence=()))
        jobs = Runs(Reviews(service, engine))
        job = UUID(jobs.start(analyst, incident, detail["revision"], uuid4(), "verification")["run_id"])
        def expire_lease():
            execute(cid, f"""UPDATE sentinel.investigation_job
                SET lease_until=clock_timestamp()-interval '1 second' WHERE run_id='{job}'""")
        from app.progress import Progress, Exhausted
        first = jobs.claim()
        tracker = Progress(service, first)
        tracker.read(search=True)
        tracker.read(search=True)
        tracker.enter("supervisor")
        tracker.save("logs", {"counts": {"failure": 5}})
        denied(Exhausted, tracker.read, True)
        require(first.attempt == 1 and jobs.claim() is None, "Concurrent claim")
        expire_lease()
        replacement = Runs(Reviews(service, engine)).claim()
        require(replacement.run == job and replacement.attempt == 2, "Lease recovery")
        resumed = Progress(service, replacement)
        require(resumed.enter("logs") == {"counts": {"failure": 5}}, "Saved log counts lost")
        denied(Exhausted, resumed.read, True)
        for _ in range(4):
            resumed.read()
        denied(Exhausted, resumed.read)
        for _ in range(16):
            resumed.enter("risk")
        denied(Exhausted, resumed.enter, "verify")
        denied(Stale, tracker.save, "logs", {"counts": {}})
        denied(Stale, jobs.execute, first)
        require(jobs.status(analyst, job)["status"] == "running", "Old worker overwrote lease")
        expire_lease()
        require(jobs.claim().attempt == 3, "Last attempt")
        expire_lease()
        require(jobs.claim() is None and jobs.status(analyst, job)["status"] == "failed",
                "Retry limit exceeded")
        require(execute(cid, f"SELECT progress::text FROM sentinel.investigation_job WHERE run_id='{job}'")
                == "{}", "Failed run retained checkpoint")
        from app.operations import overview
        ops = overview(service, admin, 60)
        require("delivery_failed" in ops["alerts"] and ops["jobs"]["failed"] == 1, "Failure alert")
        denied(PermissionError, overview, service, viewer, 60)
        denied(PermissionError, overview, service, foreign, 60)
        from app.notices import Inbox
        inbox = Inbox(service)
        with ThreadPoolExecutor(max_workers=2) as pool:
            require(list(pool.map(inbox.poll, [admin, admin])) == [1, 1], "Concurrent monitor")
        first_notice, = Inbox(service).recent(admin)
        require(first_notice["code"] == "delivery_failed", "Incorrect notice")
        denied(PermissionError, inbox.recent, viewer)
        denied(PermissionError, inbox.poll, analyst)
        denied(LookupError, Inbox(second).acknowledge, foreign, UUID(first_notice["notice_id"]), uuid4())
        execute(cid, f"UPDATE sentinel.investigation_job SET finished=clock_timestamp()-interval '2 hours' "
                     f"WHERE run_id='{job}'")
        require(inbox.poll(admin) == 0 and inbox.recent(admin)[0]["resolved_at"], "Notice resolution")
        denied(Conflict, inbox.acknowledge, admin, UUID(first_notice["notice_id"]), uuid4())
        execute(cid, f"UPDATE sentinel.investigation_job SET finished=clock_timestamp() WHERE run_id='{job}'")
        require(inbox.poll(admin) == 1 and len(inbox.recent(admin)) == 2, "Notice recurrence")
        print("PASS in-app notice delivery, concurrent deduplication, resolution and recurrence", flush=True)
        print("PASS operational failure alert and tenant checks", flush=True)
        print("PASS persistent step, read and retrieval limits across attempts", flush=True)
        print("PASS lease recovery, stale worker rejection and three-attempt limit", flush=True)

    def transition(revision, state):
        return service.update(analyst, incident, revision, uuid4(), status=state, reason="test")["revision"]

    rev = transition(detail["revision"], "false_positive")
    rev = transition(rev, "investigating")
    transition(rev, "closed")
    denied(Conflict, transition, rev+1, "closed")
    for user in (admin, viewer, peer, foreign):
        with factory() as conn, scoped(conn, user.tenant, user.actor):
            require(conn.execute("SELECT count(*) FROM sentinel.observation").fetchone() == (0,),
                    "Direct evidence leak")
    # Exercise a success received before the fifth failure, exactly two minutes late.
    send([row(i+20, 30+i) for i in range(4)] + [row(25, 36, "accepted_password")])
    send([row(24, 34)])
    require(len(service.incidents(admin, status="open", level="high")) == 1, "Late escalation")
    require(execute(cid, "SELECT count(*) FROM sentinel.event_history WHERE action='false_positive'") == "1",
            "Missing disposition")
    # Age only this disposable fixture as migration owner. Preserve a held item.
    execute(cid, f"""INSERT INTO sentinel.event_hold VALUES ('{tenant}','{events[0]["event_id"]}');
        UPDATE sentinel.observation SET received_at=clock_timestamp()-interval '31 days'
        WHERE tenant_id='{tenant}';""")
    require(service.expire() == 12, "Retention or hold")
    require(len(service.timeline(analyst, incident)) == 1, "Held evidence missing")
    require(service.detail(analyst, incident)["alerts"][-1]["unavailable"] == 5, "Missing expiry gap")
    print("PASS disposition, stale revision, delayed success correlation, expiry and hold", flush=True)

    # Two open change episodes are bridged by an allowed late arrival.
    second = Events(factory, other_worker, Context(other.tenant, changes={}), token_bytes(32), lambda _: True)
    control = Source(other, uuid4(), "windows", uuid4(), True)

    def changes(*times):
        raw = json.dumps([row(100+i, i, "4719") for i in times]).encode()
        return second.ingest(control, uuid4(), raw)

    changes(10, 26)
    require(len(second.incidents(foreign)) == 2, "Episode gap ignored")
    require(changes(24)["backfill"] == 0, "Inclusive disorder limit")
    merged, = second.incidents(foreign)
    require(merged["family"] == "CHANGE", "Bridge failed")
    require(execute(cid, "SELECT count(*) FROM sentinel.episode WHERE status='merged' "
                    "AND merged_into IS NOT NULL") == "1", "Missing alias")
    require(execute(cid, "SELECT count(DISTINCT incident_id) FROM sentinel.detection "
                    "WHERE rule_id='CHANGE-1'") == "1", "Evidence split")
    print("PASS late bridge merged two open episodes, retaining alias and evidence")


def browser_check(root, users, port, factory, actors):
    from app.ingestion.windows_scan import scan_public_json

    admin, analyst, _, _, importer, worker = actors[:6]
    secret = token_urlsafe(32)
    source = Source(importer, uuid4(), "windows", uuid4(), True)
    service = Events(factory, worker, Context(admin.tenant, changes={}), token_bytes(32), scan_public_json)
    from app.runs import Runs, Reviews
    # Deliberately simulate unavailable guidance for the HTTPS escalation path.
    from app.guardrails.pipeline import Pipeline
    def clean(_):
        return False
    fixture_pipeline = Pipeline(anonymize=str, injection=clean, jailbreak=clean, toxicity=clean, secrets=clean)
    empty = SimpleNamespace(search=lambda *a, **kw: SimpleNamespace(evidence=()), pipeline=fixture_pipeline)
    runs = Runs(Reviews(service, empty))
    endpoints = EventEndpoints(service, {sha256(secret.encode()).hexdigest(): source}, runs=runs)
    iid = root/"event-keycloak.id"
    subprocess.run(["docker", "build", "--network", "none", "--iidfile", str(iid),
                    str(ROOT/"infrastructure/keycloak")], timeout=300, check=True)
    os.environ.update(SENTINEL_ENV="development", SENTINEL_ORIGIN=ORIGIN, SENTINEL_ISSUER=ISSUER,
                      SENTINEL_AUDIENCE=CLIENT, SENTINEL_DB_HOST="127.0.0.1", SENTINEL_SECRET_DIR=str(root))
    tls = ssl.create_default_context(cafile=root/"idp"/"tls.crt")
    app = create_app(database_ca=root/"db"/"tls.crt", issuer_ca=root/"idp"/"tls.crt",
                     database_port=port, events=endpoints)
    with keycloak(root, iid.read_text().strip()) as kc, live_api(app, root) as api:
        verify_libraries(kc)
        wait_for_realm(tls)
        headers = {"Authorization": "Bearer " + secret, "Idempotency-Key": str(uuid4()),
                   "Content-Type": "text/csv"}
        stamp = datetime.now(UTC).isoformat()
        data = f"event_id,timestamp,event_type,hostname\nwin1,{stamp},4719,synthetic-host\n"
        url = "/v1/events"
        require(api.post(url, json=[]).status_code == 401, "Missing source authentication")
        response = api.post(url, content=data, headers=headers)
        require(response.status_code == 202 and response.json()["accepted"] == 1, "CSV intake failed")
        require(api.post(url, content=data, headers=headers).json() == response.json(), "CSV replay")
        require(api.post(url, content=data+" ", headers=headers).status_code == 409, "Conflict")
        require(api.post(url, content=b"x"*1048577, headers=headers).status_code == 413, "Size limit")
        sign_in(api, tls, users[1])
        admin_headers = {"Origin": ORIGIN, "X-CSRF-Token": api.get("/v1/me").json()["csrf"]}
        ops = api.get("/v1/operations?minutes=60")
        require(ops.status_code == 200 and ops.json()["window_minutes"] == 60, "Admin operations")
        require(api.get("/v1/operations?minutes=1441").status_code == 422, "Unbounded operations window")
        require(str(admin.actor) not in ops.text and str(analyst.tenant) not in ops.text, "Metrics leak")
        notices_url = "/v1/operations/notices"
        notices = api.get(notices_url)
        require(notices.status_code == 200, "Admin inbox")
        if "delivery_failed" in ops.json()["alerts"]:
            active, = [n for n in notices.json() if not n["resolved_at"]]
            endpoint = notices_url + "/" + active["notice_id"] + "/acknowledge"
            token = {"Idempotency-Key": str(uuid4())}
            require(api.post(endpoint, headers=token).status_code == 403, "Notice CSRF")
            receipt = api.post(endpoint, headers=admin_headers | token)
            require(receipt.status_code == 200 and receipt.json()["acknowledged_at"]
                    and api.post(endpoint, headers=admin_headers | token).json() == receipt.json(),
                    "Notice replay")
            require(api.get(notices_url).json()[0]["acknowledged_at"] == receipt.json()["acknowledged_at"],
                    "Notice acknowledgement was not persisted")
            print("PASS HTTPS admin inbox, CSRF and acknowledgement replay", flush=True)
        entry, = api.get("/v1/incidents?query=CHANGE").json()
        case = "/v1/incidents/" + entry["incident_id"]
        patch = {"analyst": str(analyst.actor)}
        version = {"If-Match": '"1"', "Idempotency-Key": str(uuid4())}
        require(api.patch(case+"/assignment", headers=version, json=patch).status_code == 403, "CSRF")
        require(api.patch(case+"/assignment", headers=admin_headers | version, json=patch).status_code == 200,
                "Assignment failed")
        require(api.get(case+"/events").status_code == 403, "Administrator evidence access")
        require(api.post("/v1/auth/logout", headers=admin_headers).status_code == 204, "Logout")
        sign_in(api, tls, users[0])
        require(api.get("/v1/operations").status_code == 403, "Analyst saw operations")
        require(api.get(notices_url).status_code == 403, "Analyst saw notices")
        print("PASS HTTPS admin operations, window limits and role denial", flush=True)
        result = api.get(case)
        require(result.headers["etag"] == '"2"' and result.json()["alerts"][0]["rule"] == "CHANGE-1",
                "Missing change alert")
        require(len(api.get(case+"/events").json()) == 1, "Timeline failed")
        headers = {"Origin": ORIGIN, "X-CSRF-Token": api.get("/v1/me").json()["csrf"],
                   "If-Match": '"2"', "Idempotency-Key": str(uuid4())}
        path = case + "/runs"
        payload = {"reason": "triage"}
        require(api.post(path, headers=version, json=payload).status_code == 403, "Run CSRF")
        start_headers = headers | {"Idempotency-Key": str(uuid4())}
        started = api.post(path, headers=start_headers, json=payload)
        require(started.status_code == 202, f"Run create {started.status_code}")
        require(api.post(path, headers=start_headers, json=payload).json() == started.json(), "Run replay")
        require(api.post(path, headers=start_headers, json={"reason":"verification"}).status_code == 409,
                "Changed run replay")
        progress = started.json()["status_url"]
        report = "/v1/reports/" + started.json()["run_id"]
        require(api.get(progress).json()["status"] == "queued", "Queue")
        lease = runs.claim()
        require(lease and runs.claim() is None, "Tenant concurrency")
        runs.execute(lease)
        require(api.get(progress).json()["status"] == "ready", "Publish")
        draft = api.get(report)
        require(draft.headers["etag"] == '"2"' and draft.json()["report"]["review_status"] == "escalate",
                "Unverified evidence")
        def decide(value, key):
            return api.post(report + "/reviews", headers=headers | {"Idempotency-Key": str(key)},
                            json={"decision": value})
        note_headers = headers | {"Idempotency-Key": str(uuid4())}
        note = dict(decision="note", note="Confirm change ticket with owner.")
        endpoint = report + "/reviews"
        require(api.post(endpoint, headers=version, json=note).status_code == 403, "Note CSRF")
        saved = api.post(endpoint, headers=note_headers, json=note)
        require(saved.status_code == 201 and api.post(endpoint, headers=note_headers, json=note).json()
                == saved.json(), "Note replay")
        require(api.get(report).json()["notes"][0]["text"] == note["note"], "Note read")
        blocked = api.post(endpoint, headers=headers | {"Idempotency-Key": str(uuid4())},
                           json={"decision":"note", "note":"person@example.com"})
        require(blocked.status_code == 403 and "person@" not in blocked.text, "Sensitive note")
        require(api.post(report+"/publish", headers=headers | {"Idempotency-Key": str(uuid4())}).status_code
                == 409, "Unapproved publication")
        print("PASS HTTPS private notes, CSRF, sensitive input denial and release gate", flush=True)
        require(decide("approve", uuid4()).status_code == 409, "Unsupported approval")
        key = uuid4()
        child = decide("request_investigation", key)
        require(child.status_code == 201 and decide("request_investigation", key).json() == child.json(),
                "Linked review replay")
        child_url = "/v1/runs/" + child.json()["follow_up_id"]
        lease = runs.claim()
        cancel_headers = headers | {"Idempotency-Key": str(uuid4())}
        require(api.post(child_url+"/cancel", headers=cancel_headers).status_code == 202, "Cancellation")
        denied(Stale, runs.execute, lease)
        require(api.get(child_url).json()["status"] == "cancelled", "Cancelled run published")
        print("PASS HTTPS run, review, follow-up, idempotency, CSRF and cancellation", flush=True)
        require(api.patch(case+"/status", headers=headers,
                          json={"status": "investigating", "reason": "triage"}).status_code == 200,
                "Disposition failed")
        require(api.get(report).status_code == 404, "Stale revision exposed")
        print("PASS live TLS, AMSI synthetic CSV, Keycloak, CSRF, assignment, evidence and triage")


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--https", action="store_true")
    parser.add_argument("--investigate", action="store_true")
    args = parser.parse_args()
    tenant, other = uuid4(), uuid4()
    actors = [Grant(tenant, uuid4(), role, 1, True) for role in "ASVSIW"]
    actors += [Grant(other, uuid4(), role, 1, True) for role in "AIW"]
    grants = [(str(uuid4()), str(g.tenant), str(g.actor), g.role) for g in actors]
    with TemporaryDirectory(prefix="sentinel-events-") as folder:
        root = Path(folder)
        users, _ = provision(root)
        for idx, user in zip((1, 0), users, strict=True):
            grants[idx] = (user["id"], *grants[idx][1:])
        with database(root, image("postgres", "16-alpine")) as cid:
            port = seed(cid, root, grants)
            for number in range(4, 16):
                path, = (ROOT/"migrations").glob(f"{number:03}_*.sql")
                execute(cid, path.read_text(encoding="utf8"))
            config = SimpleNamespace(db_host="127.0.0.1",
                                     db_password=(root/"db_password").read_text(encoding="ascii"))
            factory = partial(connect, config, root/"db"/"tls.crt", port)
            check(factory, cid, actors, args.investigate)
            if args.https:
                browser_check(root, users, port, factory, actors)
    print("PASS migrations 001-015 and isolated PostgreSQL cleanup")


if __name__ == "__main__":
    main()
