"""Transactional, tenant-scoped processing for bounded synthetic streams."""
from contextlib import contextmanager
from datetime import UTC, datetime
from uuid import UUID, uuid4, uuid5

from psycopg.types.json import Jsonb

from app.controls import BrowserQuota, audit
from app.database import membership, scoped
from app.events.detect import Context, Match, MINUTE, SHADOW, detect, severity
from app.events.normalize import Event, Source, keyed, normalize, parse
from app.policy import Grant


class Conflict(Exception):
    pass


class Stale(Exception):
    pass


class Limited(Exception):
    pass


def bind(conn, grant):
    if not grant.active or membership(conn, grant.tenant, grant.actor) != (grant.role, grant.version):
        raise PermissionError("Grant changed")


def history(conn, grant, action, details, incident=None, revision=None):
    conn.execute("""INSERT INTO sentinel.event_history
        (tenant_id,actor_id,action,incident_id,revision,details) VALUES (%s,%s,%s,%s,%s,%s)""",
        (grant.tenant, grant.actor, action, incident, revision, Jsonb(details)))


def _episode(conn, tenant, match, key):
    t = match.trigger.timestamp
    family = match.rule.split("-")[0]
    episodes = conn.execute("""
        SELECT incident_id,first_at,last_at,risk,revision,analyst,viewer FROM sentinel.episode
        WHERE tenant_id=%s AND family=%s AND key_digest=%s AND status IN ('open','investigating')
          AND last_at >= %s AND first_at <= %s ORDER BY first_at,incident_id FOR UPDATE
    """, (tenant, family, key, t-15*MINUTE, t+15*MINUTE)).fetchall()
    if not episodes:
        incident = uuid4()
        conn.execute("""INSERT INTO sentinel.episode
            (tenant_id,incident_id,family,key_digest,first_at,last_at,risk)
            VALUES (%s,%s,%s,%s,%s,%s,%s)""", (tenant, incident, family, key, t, t, match.risk))
        return incident, 1
    incident, _, _, _, revision, analyst, viewer = episodes[0]
    for other, _, _, _, _, assigned, shared in episodes[1:]:
        # A merge cannot expand a grant to previously hidden evidence.
        if (assigned, shared) != (analyst, viewer):
            analyst = viewer = None
        conn.execute("""UPDATE sentinel.episode SET status='merged',merged_into=%s,
            revision=revision+1,analyst=NULL,viewer=NULL WHERE tenant_id=%s AND incident_id=%s""",
                     (incident, tenant, other))
        conn.execute("UPDATE sentinel.detection SET incident_id=%s WHERE tenant_id=%s AND incident_id=%s",
                     (incident, tenant, other))
    conn.execute("""UPDATE sentinel.episode SET first_at=%s,last_at=%s,risk=%s,revision=revision+1,
        analyst=%s,viewer=%s WHERE tenant_id=%s AND incident_id=%s""",
        (min([t]+[r[1] for r in episodes]), max([t]+[r[2] for r in episodes]),
         max([match.risk]+[r[3] for r in episodes]), analyst, viewer, tenant, incident))
    return incident, revision+1


def save_match(conn, worker: Grant, match: Match, version: str, secret: bytes):
    tenant = worker.tenant
    key = keyed(secret, str(tenant), match.key)
    # Count rules have one trigger per key and timestamp, including late ties.
    trigger = match.trigger
    anchor = str(trigger.event_id) if match.rule in {"CHANGE-1", "AUTH-2"} else trigger.timestamp.isoformat()
    alert = uuid5(tenant, f"{version}/{match.rule}/{key}/{anchor}")
    prior = conn.execute("SELECT incident_id FROM sentinel.detection WHERE tenant_id=%s AND alert_id=%s",
                         (tenant, alert)).fetchone()
    incident = revision = None
    if prior:
        incident, = prior
    elif match.rule not in SHADOW:
        incident, revision = _episode(conn, tenant, match, key)
    if not prior:
        conn.execute("""INSERT INTO sentinel.detection
            (tenant_id,alert_id,incident_id,rule_id,rule_version,trigger_id,key_digest,triggered_at,
             score,confidence,gaps) VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s)""",
            (tenant, alert, incident, match.rule, version, trigger.event_id, key, trigger.timestamp,
             match.risk, match.confidence, list(match.gaps)))
    links = conn.execute("""INSERT INTO sentinel.match_event (tenant_id,alert_id,event_id,fingerprint)
        SELECT %s,%s,event_id,fingerprint FROM sentinel.observation
        WHERE tenant_id=%s AND event_id=ANY(%s) ON CONFLICT DO NOTHING""",
        (tenant, alert, tenant, [e.event_id for e in match.evidence])).rowcount
    if prior and links:
        conn.execute("""UPDATE sentinel.detection SET score=%s,confidence=%s,gaps=%s
            WHERE tenant_id=%s AND alert_id=%s""",
            (match.risk, match.confidence, list(match.gaps), tenant, alert))
        if incident:
            revision, = conn.execute("""UPDATE sentinel.episode SET revision=revision+1,
                risk=greatest(risk,%s) WHERE tenant_id=%s AND incident_id=%s RETURNING revision""",
                (match.risk, tenant, incident)).fetchone()
    if links:
        history(conn, worker, "evidence", dict(alert=str(alert), rule=match.rule, added=links),
                incident, revision)
    return not prior


class Events:
    def __init__(self, factory, worker: Grant, context: Context, secret: bytes, scan):
        if worker.role != "W" or worker.tenant != context.tenant or len(secret) < 32:
            raise ValueError("Invalid tenant configuration")
        self.factory, self.worker, self.context = factory, worker, context
        self.secret, self.scan = secret, scan
        self.quota = BrowserQuota()

    @contextmanager
    def transaction(self, grant, roles):
        if (grant.tenant != self.context.tenant or not grant.active or grant.role not in roles):
            raise PermissionError("Denied")
        with self.factory() as conn, scoped(conn, grant.tenant, grant.actor) as current:
            if current != (grant.role, grant.version):
                raise PermissionError("Grant changed")
            conn.execute("SELECT pg_advisory_xact_lock(hashtextextended(%s,3))", (str(grant.tenant),))
            bind(conn, grant)
            yield conn
            bind(conn, grant)
            audit(conn, grant, uuid4(), "authorize", True)

    def _command(self, conn, grant, command, digest, operation):
        if not isinstance(command, UUID):
            raise ValueError("Missing idempotency key")
        params = (grant.tenant, grant.actor, command)
        old = conn.execute("""SELECT digest,response FROM sentinel.event_command
            WHERE tenant_id=%s AND actor_id=%s AND command_id=%s""", params).fetchone()
        if old:
            if old[0] != digest:
                raise Conflict()
            return old[1]
        response = operation()
        bind(conn, grant)
        conn.execute("""INSERT INTO sentinel.event_command
            (tenant_id,actor_id,command_id,digest,response) VALUES (%s,%s,%s,%s,%s)""",
            (*params, digest, Jsonb(response)))
        return response

    def ingest(self, source: Source, command: UUID, raw: bytes, media="application/json"):
        grant = source.grant
        if self.quota.interactive(grant):
            raise Limited()
        with self.transaction(grant, {"I"}) as conn:
            digest = keyed(self.secret, "ingest", str(source.source_id), media, raw.hex())

            def process():
                now = datetime.now(UTC)
                entries = [normalize(row, source, now, self.secret)
                           for row in parse(raw, media, self.scan, source.adapter)]
                bind(conn, self.worker)
                result = self._store(conn, entries)
                bind(conn, grant)
                history(conn, grant, "ingest", dict(result, source=str(source.source_id)))
                return result

            return self._command(conn, grant, command, digest, process)

    def _store(self, conn, entries):
        tenant = self.context.tenant
        watermark, = conn.execute("""SELECT max(event_time) FROM sentinel.observation
            WHERE tenant_id=%s AND NOT backfill""", (tenant,)).fetchone()
        accepted = duplicates = collisions = late = 0
        new = []
        for e in entries:
            identity = ("id:" + e.upstream_id) if e.upstream_id else ("fp:" + e.fingerprint)
            params = (tenant, e.source_id, identity)
            prior = conn.execute("""SELECT fingerprint FROM sentinel.observation
                WHERE tenant_id=%s AND source_id=%s AND identity_key=%s""", params).fetchone()
            if prior:
                if prior[0] == e.fingerprint:
                    duplicates += 1
                else:
                    collisions += 1
                continue
            backfill = watermark is not None and e.timestamp < watermark - 2*MINUTE
            conn.execute("""INSERT INTO sentinel.observation
                (tenant_id,source_id,identity_key,event_id,fingerprint,event_time,received_at,backfill,payload)
                VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s)""",
                (*params, e.event_id, e.fingerprint, e.timestamp, e.received_at, backfill,
                 Jsonb(e.model_dump(mode="json"))))
            accepted += 1
            if backfill:
                late += 1
                history(conn, self.worker, "backfill_review", {"event": str(e.event_id)})
            else:
                new.append(e.timestamp)
        if new:
            rows = conn.execute("""SELECT payload FROM sentinel.observation
                WHERE tenant_id=%s AND event_time BETWEEN %s AND %s AND NOT backfill
                ORDER BY event_time,event_id LIMIT 2049""",
                (tenant, min(new)-15*MINUTE, max(new)+15*MINUTE)).fetchall()
            if len(rows) > 2048:
                raise Limited()
            matches, coverage = detect([Event.model_validate(row[0]) for row in rows], self.context)
            for match in matches:
                if match.trigger.timestamp >= min(new):
                    save_match(conn, self.worker, match, self.context.rules.version, self.secret)
            history(conn, self.worker, "coverage", coverage)
        return dict(batch_id=str(uuid4()), accepted=accepted, duplicates=duplicates,
                    collisions=collisions, backfill=late)

    def expire(self):
        with self.transaction(self.worker, {"W"}) as conn:
            count = conn.execute("""DELETE FROM sentinel.observation o WHERE tenant_id=%s
                AND received_at < clock_timestamp()-interval '30 days'
                AND NOT EXISTS (SELECT FROM sentinel.event_hold h
                WHERE (h.tenant_id,h.event_id)=(o.tenant_id,o.event_id))""", (self.worker.tenant,)).rowcount
            conn.execute("""DELETE FROM sentinel.event_command WHERE tenant_id=%s
                AND recorded_at < clock_timestamp()-interval '24 hours'""", (self.worker.tenant,))
            history(conn, self.worker, "retention", {"expired": count})
            return count

    def assigned(self, grant: Grant, incident: UUID) -> bool:
        with self.transaction(grant, {"S"}) as conn:
            return bool(conn.execute("""SELECT 1 FROM sentinel.episode
                WHERE tenant_id=%s AND incident_id=%s AND analyst=%s""",
                (grant.tenant, incident, grant.actor)).fetchone())

    @staticmethod
    def _summary(row):
        incident, family, first, last, risk, status, revision = row
        return dict(incident_id=str(incident), family=family, first_at=first.isoformat(),
                    last_at=last.isoformat(), risk=risk, severity=severity(risk),
                    status=status, revision=revision)

    def incidents(self, grant, *, status=None, level=None, start=None, end=None,
                  query="", before=None, cursor=None, limit=50):
        bands = {None: (0, 100), "low": (0, 29), "medium": (30, 49),
                 "high": (50, 74), "critical": (75, 100)}
        if (level not in bands or len(query) > 128 or not 1 <= limit <= 100
                or (before is None) != (cursor is None)
                or any(t and t.tzinfo is None for t in (start, end, before))):
            raise ValueError("Invalid filters")
        with self.transaction(grant, {"A", "S", "V"}) as conn:
            rows = conn.execute("""SELECT incident_id,family,first_at,last_at,risk,status,revision
                FROM sentinel.episode WHERE tenant_id=%s AND status<>'merged'
                AND (%s::text IS NULL OR status=%s) AND risk BETWEEN %s AND %s
                AND (%s::timestamptz IS NULL OR last_at>=%s)
                AND (%s::timestamptz IS NULL OR last_at<%s)
                AND position(lower(%s) IN lower(family||' '||incident_id::text))>0
                AND (%s::timestamptz IS NULL OR (last_at,incident_id)<(%s,%s::uuid))
                ORDER BY last_at DESC,incident_id DESC LIMIT %s""",
                (grant.tenant, status, status, *bands[level], start, start, end, end, query,
                 before, before, cursor, limit)).fetchall()
            return [self._summary(row) for row in rows]

    def detail(self, grant, incident):
        with self.transaction(grant, {"S", "V", "A"}) as conn:
            row = conn.execute("""SELECT incident_id,family,first_at,last_at,risk,status,revision
                FROM sentinel.episode WHERE tenant_id=%s AND incident_id=%s AND status<>'merged'""",
                (grant.tenant, incident)).fetchone()
            if not row:
                raise LookupError()
            result = self._summary(row)
            if grant.role == "S":
                rows = conn.execute("""SELECT d.alert_id,d.rule_id,d.rule_version,d.triggered_at,
                    d.score,d.confidence,d.gaps,count(m.event_id),count(o.event_id)
                    FROM sentinel.detection d JOIN sentinel.match_event m USING (tenant_id,alert_id)
                    LEFT JOIN sentinel.observation o ON (m.tenant_id,m.event_id,m.fingerprint)
                        =(o.tenant_id,o.event_id,o.fingerprint)
                    WHERE d.tenant_id=%s AND d.incident_id=%s
                    GROUP BY d.tenant_id,d.alert_id ORDER BY d.triggered_at,d.alert_id LIMIT 101""",
                    (grant.tenant, incident)).fetchall()
                result["alerts"] = [dict(alert_id=str(a),rule=r,version=v,triggered_at=t.isoformat(),
                    score=s,confidence=c,gaps=g,links=n,unavailable=n-live)
                    for a,r,v,t,s,c,g,n,live in rows[:100]]
                result["alerts_truncated"] = len(rows) > 100
            return result

    def timeline(self, grant, incident, *, after=None, cursor=None, limit=50):
        if ((after is None) != (cursor is None) or not 1 <= limit <= 100
                or (after and after.tzinfo is None)):
            raise ValueError("Invalid cursor")
        with self.transaction(grant, {"S"}) as conn:
            if not conn.execute("SELECT 1 FROM sentinel.episode WHERE tenant_id=%s AND incident_id=%s",
                                (grant.tenant, incident)).fetchone():
                raise LookupError()
            rows = conn.execute("""SELECT o.payload FROM sentinel.observation o
                WHERE o.tenant_id=%s AND EXISTS (
                    SELECT FROM sentinel.match_event m JOIN sentinel.detection d USING (tenant_id,alert_id)
                    WHERE d.incident_id=%s AND (m.tenant_id,m.event_id,m.fingerprint)
                        =(o.tenant_id,o.event_id,o.fingerprint))
                AND (%s::timestamptz IS NULL OR (o.event_time,o.event_id)>(%s,%s::uuid))
                ORDER BY o.event_time,o.event_id LIMIT %s""",
                (grant.tenant, incident, after, after, cursor, limit)).fetchall()
            return [Event.model_validate(r[0]).model_dump(mode="json",
                    exclude={"tenant_id","upstream_id","sensor","trusted"}) for r in rows]

    def update(self, grant, incident, revision, command, *, analyst=None, viewer=None,
               status=None, reason=None):
        assignment = status is None
        if assignment:
            if not isinstance(analyst, UUID) or (viewer is not None and not isinstance(viewer, UUID)):
                raise ValueError("Invalid assignment")
        elif reason not in {"triage", "confirmed", "approved_activity", "test", "benign", "insufficient"}:
            raise ValueError("Expected reason code")
        with self.transaction(grant, {"A"} if assignment else {"S"}) as conn:
            current = conn.execute("""SELECT status,revision FROM sentinel.episode
                WHERE tenant_id=%s AND incident_id=%s AND status<>'merged' FOR UPDATE""",
                (grant.tenant, incident)).fetchone()
            if not current:
                raise LookupError()
            digest = keyed(self.secret, "change", str(incident), revision, str(analyst), str(viewer),
                           status, reason)

            def apply():
                if current[1] != revision:
                    raise Stale()
                if assignment:
                    for actor, role in ((analyst, "S"), (viewer, "V")):
                        if actor is not None and membership(conn, grant.tenant, actor)[0] != role:
                            raise PermissionError("Invalid target")
                    bind(conn, grant)
                    conn.execute("""UPDATE sentinel.episode SET analyst=%s,viewer=%s,revision=revision+1
                        WHERE tenant_id=%s AND incident_id=%s""",
                        (analyst, viewer, grant.tenant, incident))
                    history(conn, grant, "assigned", dict(analyst=str(analyst), viewer=str(viewer)),
                            incident, revision+1)
                else:
                    allowed = {"open": {"investigating", "false_positive"},
                               "investigating": {"closed", "false_positive"},
                               "closed": {"investigating"}, "false_positive": {"investigating"}}
                    if status not in allowed[current[0]]:
                        raise Conflict()
                    conn.execute("""UPDATE sentinel.episode SET status=%s,revision=revision+1
                        WHERE tenant_id=%s AND incident_id=%s""", (status, grant.tenant, incident))
                    history(conn, grant, status, {"reason": reason}, incident, revision+1)
                return dict(incident_id=str(incident), revision=revision+1)

            return self._command(conn, grant, command, digest, apply)
