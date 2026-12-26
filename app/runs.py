"""PostgreSQL-backed investigation delivery and assigned-analyst review."""
from dataclasses import dataclass
from hashlib import sha256
import json
import logging
from threading import Event
from time import monotonic
from uuid import UUID, uuid4

from psycopg.types.json import Jsonb

from app.events.normalize import keyed
from app.events.service import Conflict, Limited, Stale, bind, history
from app.investigation import Reviews, preview
from app.policy import Grant
from app.operations import persist
from app.note_keys import NoteKey
from app.progress import Progress
from app.review_access import Notes, publish, summary


def fingerprint(report):
    return sha256(json.dumps(report, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


@dataclass(frozen=True)
class Lease:
    run: UUID
    analyst: Grant
    incident: UUID
    revision: int
    attempt: int


class Runs:
    def __init__(self, reviews: Reviews, *, note_key: NoteKey | None = None):
        if note_key is not None and (not isinstance(note_key, NoteKey) or note_key.version == 1):
            raise ValueError('Use the tenant secret for legacy notes')
        self.note_key = note_key
        self.reviews = reviews
        self.events = reviews.events

    def _enqueue(self, conn, actor, incident, revision, reason, parent=None):
        bind(conn, self.events.worker)
        count, = conn.execute("""SELECT count(*) FROM sentinel.investigation_job
            WHERE tenant_id=%s AND status='queued'""", (actor.tenant,)).fetchone()
        bind(conn, actor)
        if count >= 50:
            raise Limited()
        run = uuid4()
        conn.execute("""INSERT INTO sentinel.investigation_job
            (tenant_id,run_id,actor_id,grant_version,incident_id,revision,parent_id)
            VALUES (%s,%s,%s,%s,%s,%s,%s)""",
            (actor.tenant, run, actor.actor, actor.version, incident, revision, parent))
        history(conn, actor, "run_created", dict(run=str(run), reason=reason), incident, revision)
        return dict(run_id=str(run), status_url=f"/v1/runs/{run}", revision=revision)

    def start(self, actor, incident, revision, command, reason):
        if reason not in ("triage", "verification"):
            raise ValueError("Invalid reason")
        with self.events.transaction(actor, {"S"}) as conn:
            row = conn.execute("""SELECT revision,status FROM sentinel.episode
                WHERE tenant_id=%s AND incident_id=%s AND analyst=%s""",
                (actor.tenant, incident, actor.actor)).fetchone()
            if not row:
                raise LookupError()
            if row[0] != revision:
                raise Stale()
            if row[1] not in ("open", "investigating"):
                raise Conflict()
            digest = keyed(self.events.secret, "start", actor.version, str(incident), revision, reason)
            return self.events._command(conn, actor, command, digest,
                lambda: self._enqueue(conn, actor, incident, revision, reason))

    def expire(self):
        """Remove one bounded batch. RLS also enforces age, tenant and evidence holds."""
        worker = self.events.worker
        with self.events.transaction(worker, {"W"}) as conn:
            conn.execute("""DELETE FROM sentinel.node_measurement WHERE tenant_id=%s AND
                (run_id,attempt,node) IN (SELECT run_id,attempt,node FROM sentinel.node_measurement
                    WHERE tenant_id=%s AND recorded_at<statement_timestamp()-interval '30 days'
                    ORDER BY recorded_at LIMIT 1000)""", (worker.tenant, worker.tenant))
            count = conn.execute("""DELETE FROM sentinel.investigation_draft WHERE tenant_id=%s
                AND run_id IN (SELECT run_id FROM sentinel.investigation_draft
                    WHERE tenant_id=%s AND published_at<=statement_timestamp()-interval '90 days'
                    ORDER BY published_at,run_id LIMIT 100)""", (worker.tenant, worker.tenant)).rowcount
            if count:
                history(conn, worker, "draft_expired", {"count": count})
            return count

    def serve(self, stop: Event):
        """Run in a dedicated worker. Finish any current delivery on shutdown."""
        cleanup_at = 0
        while not stop.is_set():
            if monotonic() >= cleanup_at:
                try:
                    deleted = self.expire()
                    cleanup_at = monotonic() + (1 if deleted == 100 else 3600)
                except Exception:
                    logging.getLogger(__name__).warning("Draft maintenance unavailable")
                    cleanup_at = monotonic() + 60
            try:
                lease = self.claim()
                if lease is None:
                    stop.wait(1)
                else:
                    self.execute(lease)
            except Exception:
                # Driver exceptions can contain SQL arguments or untrusted text.
                logging.getLogger(__name__).warning("Investigation delivery unavailable")
                stop.wait(2)

    def claim(self):
        worker = self.events.worker
        with self.events.transaction(worker, {"W"}) as conn:
            conn.execute("""UPDATE sentinel.investigation_job SET lease_until=NULL,
                status=CASE WHEN attempt>=3 OR expires_at<=clock_timestamp() THEN 'failed' ELSE 'queued' END
                WHERE tenant_id=%s AND ((status='running' AND lease_until<=clock_timestamp())
                  OR (status IN ('queued','running') AND expires_at<=clock_timestamp()))""",
                (worker.tenant,))
            row = conn.execute("""SELECT run_id,actor_id,grant_version,incident_id,revision,attempt
                FROM sentinel.investigation_job WHERE tenant_id=%s AND status='queued'
                AND ready_at<=clock_timestamp() AND NOT EXISTS
                (SELECT FROM sentinel.investigation_job WHERE tenant_id=%s AND status='running')
                ORDER BY created_at,run_id LIMIT 1 FOR UPDATE""", (worker.tenant, worker.tenant)).fetchone()
            if not row:
                return None
            run, actor, version, incident, revision, attempt = row
            conn.execute("""UPDATE sentinel.investigation_job SET status='running',attempt=attempt+1,
                expires_at=coalesce(expires_at,clock_timestamp()+interval '120 seconds'),
                lease_until=clock_timestamp()+interval '45 seconds' WHERE tenant_id=%s AND run_id=%s""",
                (worker.tenant, run))
            return Lease(run, Grant(worker.tenant, actor, "S", version, True), incident, revision, attempt+1)

    @staticmethod
    def _fence(conn, lease):
        if not conn.execute("""SELECT 1 FROM sentinel.investigation_job
            WHERE tenant_id=%s AND run_id=%s AND attempt=%s AND status='running'
            AND lease_until>clock_timestamp()""",
            (lease.analyst.tenant, lease.run, lease.attempt)).fetchone():
            raise Stale()

    def execute(self, lease):
        actor = lease.analyst
        samples = {}
        try:
            result = preview(self.events, actor, lease.incident, lease.revision,
                             engine=self.reviews.engine, progress=Progress(self.events, lease), samples=samples)
            report = result["report"]
            with self.events.transaction(actor, {"S"}) as conn:
                self._fence(conn, lease)
                persist(conn, lease, samples)
                self.reviews._guard(conn, actor, lease.incident, lease.revision, report)
                conn.execute("""INSERT INTO sentinel.investigation_review
                    (tenant_id,run_id,incident_id,revision,actor_id,grant_version,digest)
                    VALUES (%s,%s,%s,%s,%s,%s,%s)""",
                    (actor.tenant, lease.run, lease.incident, lease.revision, actor.actor,
                     actor.version, fingerprint(report)))
                conn.execute("""INSERT INTO sentinel.investigation_draft
                    (tenant_id,run_id,report,metrics) VALUES (%s,%s,%s,%s)""",
                    (actor.tenant, lease.run, Jsonb(report), Jsonb(result["metrics"])))
                changed = conn.execute("""UPDATE sentinel.investigation_job
                    SET status='ready',lease_until=NULL WHERE tenant_id=%s AND run_id=%s
                    AND status='running' AND attempt=%s AND lease_until>clock_timestamp()
                    AND expires_at>clock_timestamp()""",
                    (actor.tenant, lease.run, lease.attempt))
                if changed.rowcount != 1:
                    raise Stale()
                history(conn, actor, "report_ready", {"run": str(lease.run)}, lease.incident, lease.revision)
        except Exception as exc:
            retry = isinstance(exc, (TimeoutError, ConnectionError)) and lease.attempt < 3
            with self.events.transaction(self.events.worker, {"W"}) as conn:
                if conn.execute("""SELECT 1 FROM sentinel.investigation_job
                    WHERE tenant_id=%s AND run_id=%s AND attempt=%s AND status='running'
                    AND lease_until>clock_timestamp()""", (actor.tenant, lease.run, lease.attempt)).fetchone():
                    persist(conn, lease, samples)
                conn.execute("""UPDATE sentinel.investigation_job SET status=%s,lease_until=NULL,
                    ready_at=clock_timestamp()+(attempt+random())*interval '1 second'
                    WHERE tenant_id=%s AND run_id=%s AND status='running' AND attempt=%s
                    AND lease_until>clock_timestamp()""",
                    ("queued" if retry else "failed", actor.tenant, lease.run, lease.attempt))
            raise

    @staticmethod
    def _job(conn, actor, run):
        row = conn.execute("""SELECT status,revision,incident_id FROM sentinel.investigation_job
            WHERE tenant_id=%s AND run_id=%s AND actor_id=%s AND grant_version=%s""",
            (actor.tenant, run, actor.actor, actor.version)).fetchone()
        if not row:
            raise LookupError()
        return row

    def status(self, actor, run, command=None):
        with self.events.transaction(actor, {"S"}) as conn:
            state, revision, incident = self._job(conn, actor, run)
            if command is None:
                return dict(run_id=str(run), revision=revision, status=state)

            def cancel():
                if state not in ("queued", "running"):
                    raise Conflict()
                conn.execute("""UPDATE sentinel.investigation_job SET status='cancelled',lease_until=NULL
                    WHERE tenant_id=%s AND run_id=%s""", (actor.tenant, run))
                history(conn, actor, "run_cancelled", {"run": str(run)}, incident, revision)
                return dict(run_id=str(run), revision=revision, status="cancelled")

            digest = keyed(self.events.secret, "cancel", actor.version, str(run))
            return self.events._command(conn, actor, command, digest, cancel)

    def released(self, actor, incident, *, before=None, cursor=None):
        if (before is None) != (cursor is None) or (before is not None and before.tzinfo is None):
            raise ValueError("Invalid cursor")
        with self.events.transaction(actor, {"V"}) as conn:
            rows = conn.execute("""SELECT run_id,draft_time FROM sentinel.report_release
                WHERE tenant_id=%s AND incident_id=%s AND viewer=%s AND viewer_version=%s
                AND (%s::timestamptz IS NULL OR (draft_time,run_id)<(%s,%s::uuid))
                ORDER BY draft_time DESC,run_id DESC LIMIT 50""",
                (actor.tenant, incident, actor.actor, actor.version, before, before, cursor)).fetchall()
            return [dict(report_id=str(i), draft_time=stamp.isoformat()) for i, stamp in rows]

    def report(self, actor, run, revision=None, command=None, decision=None, note=None):
        if actor.role == "V" and decision is None and command is None and note is None:
            return summary(self.events, actor, run)
        if note is not None and (decision is None or decision == "publish"):
            raise ValueError("Unexpected note")
        with self.events.transaction(actor, {"S"}) as conn:
            state, current, incident = self._job(conn, actor, run)
            if state != "ready":
                raise Conflict()
            if revision is not None and revision != current:
                raise Stale()
            row = conn.execute("""SELECT d.report,r.digest,r.decision FROM sentinel.investigation_draft d
                JOIN sentinel.investigation_review r USING (tenant_id,run_id)
                WHERE d.tenant_id=%s AND d.run_id=%s""", (actor.tenant, run)).fetchone()
            if not row or fingerprint(row[0]) != row[1]:
                raise Stale()
            report, _, prior = row
            self.reviews._guard(conn, actor, incident, current, report)
            notes = Notes(self.note_key or self.events.secret, actor, run, current,
                          getattr(self.reviews.engine, "pipeline", None))
            notes.key.check(conn, actor.tenant)
            if decision is None:
                return dict(report=report, decision=prior, revision=current, notes=notes.read(conn))
            if revision is None or decision not in ("approve", "reject", "escalate", "request_investigation", "note", "publish"):
                raise ValueError("Invalid review")

            def decide():
                if decision == "publish":
                    if prior != "approve":
                        raise Conflict()
                    return publish(conn, actor, run, incident, current)
                if prior or (decision == "approve" and report["review_status"] != "pending_review"):
                    raise Conflict()
                if note is not None or decision == "note":
                    note_id = notes.append(conn, note)
                    history(conn, actor, "review_note", {"run": str(run), "note_id": note_id}, incident, current)
                    if decision == "note":
                        return dict(revision=current, note_id=note_id)
                value = "reinvestigate" if decision == "request_investigation" else decision
                changed = conn.execute("""UPDATE sentinel.investigation_review SET decision=%s
                    WHERE tenant_id=%s AND run_id=%s AND decision IS NULL""", (value, actor.tenant, run))
                if changed.rowcount != 1:
                    raise Conflict()
                child = None
                if value == "reinvestigate":
                    child = self._enqueue(conn, actor, incident, current, "follow_up", run)["run_id"]
                history(conn, actor, "review_decided", dict(run=str(run), decision=value), incident, current)
                return dict(decision=value, revision=current, follow_up_id=child)

            fields = (actor.version, str(run), current, decision)
            if note is not None:
                fields += (note,)
            digest = keyed(self.events.secret, "review", *fields)
            return self.events._command(conn, actor, command, digest, decide)
