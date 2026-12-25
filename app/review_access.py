"""Analyst-only encrypted notes and explicit, minimal viewer summaries."""
from secrets import token_bytes
from uuid import uuid4

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from app.database import membership
from app.events.detect import severity
from app.events.normalize import keyed
from app.events.service import Conflict, Limited, bind, history


def checked(pipeline, text):
    if type(text) is not str or not 1 <= len(text) <= 2000 or not text.strip():
        raise ValueError("Invalid note")
    if pipeline is None or pipeline.inspect(text) != text:
        raise PermissionError("Note requires review")
    return text


class Notes:
    def __init__(self, secret, actor, run, revision, pipeline):
        self.actor = actor
        self.run = run
        self.pipeline = pipeline
        self.scope = f"{actor.tenant}/{actor.actor}/{actor.version}/{run}/{revision}"
        self.cipher = AESGCM(bytes.fromhex(keyed(secret, "review-note-v1", self.scope)))

    def seal(self, note_id, text):
        raw = checked(self.pipeline, text).encode()
        nonce = token_bytes(12)
        return nonce + self.cipher.encrypt(nonce, raw, note_id.bytes)

    def open(self, note_id, data):
        raw = self.cipher.decrypt(data[:12], data[12:], note_id.bytes)
        return checked(self.pipeline, raw.decode())

    def append(self, conn, text):
        note_id = uuid4()
        count, = conn.execute("""SELECT count(*) FROM sentinel.review_note
            WHERE tenant_id=%s AND run_id=%s""", (self.actor.tenant, self.run)).fetchone()
        if count >= 50:
            raise Limited()
        conn.execute("""INSERT INTO sentinel.review_note
            (tenant_id,run_id,note_id,actor_id,grant_version,sealed) VALUES (%s,%s,%s,%s,%s,%s)""",
            (self.actor.tenant, self.run, note_id, self.actor.actor, self.actor.version,
             self.seal(note_id, text)))
        return str(note_id)

    def read(self, conn):
        rows = conn.execute("""SELECT note_id,sealed,created_at FROM sentinel.review_note
            WHERE tenant_id=%s AND run_id=%s ORDER BY created_at,note_id LIMIT 50""",
            (self.actor.tenant, self.run)).fetchall()
        return [dict(note_id=str(i), text=self.open(i, data), created_at=stamp.isoformat())
                for i, data, stamp in rows]


def publish(conn, actor, run, incident, revision):
    viewer, = conn.execute("""SELECT viewer FROM sentinel.episode
        WHERE tenant_id=%s AND incident_id=%s""", (actor.tenant, incident)).fetchone()
    if not viewer:
        raise Conflict()
    role, version = membership(conn, actor.tenant, viewer)
    bind(conn, actor)
    if role != "V":
        raise Conflict()
    inserted = conn.execute("""INSERT INTO sentinel.report_release
        (tenant_id,run_id,incident_id,revision,viewer,viewer_version,draft_time)
        SELECT tenant_id,run_id,%s,%s,%s,%s,published_at FROM sentinel.investigation_draft
        WHERE tenant_id=%s AND run_id=%s ON CONFLICT DO NOTHING""",
        (incident, revision, viewer, version, actor.tenant, run))
    if inserted.rowcount != 1:
        raise Conflict()
    history(conn, actor, "summary_published", {"run": str(run)}, incident, revision)
    return dict(revision=revision, published=True)


def summary(events, actor, run):
    with events.transaction(actor, {"V"}) as conn:
        row = conn.execute("""SELECT e.incident_id,e.revision,e.family,e.status,e.risk
            FROM sentinel.report_release p JOIN sentinel.episode e USING (tenant_id,incident_id,revision)
            WHERE p.tenant_id=%s AND p.run_id=%s AND e.viewer=%s AND p.viewer_version=%s""",
            (actor.tenant, run, actor.actor, actor.version)).fetchone()
        if not row:
            raise LookupError()
        incident, revision, family, status, risk = row
        history(conn, actor, "summary_read", {"run": str(run)}, incident, revision)
        return dict(revision=revision, report=dict(incident_id=str(incident), family=family,
                    status=status, severity=severity(risk), redacted=True))
