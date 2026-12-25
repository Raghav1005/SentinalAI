"""Per-run PostgreSQL reservations and authenticated, reference-only graph outputs."""
from hmac import compare_digest
from uuid import UUID

from psycopg.types.json import Jsonb

from app.events.normalize import keyed
from app.events.service import Stale


class Exhausted(Exception):
    """A permanent limit was reached. Do not retry this delivery."""


NODES = {
    "supervisor": {"contradictions", "confidence", "risk", "rules", "gaps"},
    "logs": {"references", "counts", "gaps"},
    "intelligence": {"context", "rounds", "limitation"},
}


def encode(node, output):
    if output.keys() - NODES[node]:
        raise ValueError("Unexpected checkpoint fields")
    data = dict(output)
    if "references" in data:
        data["references"] = [(str(i), h) for i, h in data["references"]]
    if "context" in data:
        data["context"] = [c.model_dump(mode="json", exclude={"quote", "source_url"})
                           for c in data["context"]]
    return data


def decode(node, data):
    if data.keys() - NODES[node]:
        raise Stale()
    values = dict(data)
    for key in ("contradictions", "rules", "gaps"):
        if key in values:
            values[key] = tuple(values[key])
    if "references" in values:
        values["references"] = tuple((UUID(i), h) for i, h in values["references"])
    if "context" in values:
        values["saved_citations"] = tuple(values.pop("context"))
        values["context"] = ()
    return values


class Progress:
    def __init__(self, events, lease):
        self.events = events
        self.lease = lease
        actor = lease.analyst
        self.scope = (actor.tenant, lease.run, lease.attempt, actor.actor, actor.version,
                      lease.incident, lease.revision)

    def _tag(self, node, data):
        tenant, run, _, actor, version, incident, revision = self.scope
        return keyed(self.events.secret, "graph-v1", str(tenant), str(run), str(actor),
                     version, str(incident), revision, node, data)

    def _append(self, entry):
        with self.events.transaction(self.lease.analyst, {"S"}) as conn:
            row = conn.execute("""UPDATE sentinel.investigation_job SET
                lease_until=clock_timestamp()+interval '45 seconds', progress=progress || %s
                WHERE tenant_id=%s AND run_id=%s AND attempt=%s AND actor_id=%s
                  AND grant_version=%s AND incident_id=%s AND revision=%s
                  AND status='running' AND lease_until>clock_timestamp()
                  AND expires_at>clock_timestamp() RETURNING progress""",
                (Jsonb(entry), *self.scope)).fetchone()
            if not row:
                raise Stale()
            return row[0]

    def enter(self, node):
        # Even a resumed node consumes a step. Never trust saved arguments.
        progress = self._charge(1, 0, 0)
        if node not in NODES or node not in progress:
            return None
        entry = progress[node]
        if not compare_digest(self._tag(node, entry["data"]), entry["tag"]):
            raise Stale()
        return decode(node, entry["data"])

    def read(self, search=False):
        self._charge(0, 1, int(search))

    def _charge(self, steps, reads, searches):
        with self.events.transaction(self.lease.analyst, {"S"}) as conn:
            row = conn.execute("""UPDATE sentinel.investigation_job SET
                steps_used=steps_used+%s, reads_used=reads_used+%s, searches_used=searches_used+%s,
                lease_until=clock_timestamp()+interval '45 seconds'
                WHERE tenant_id=%s AND run_id=%s AND attempt=%s AND actor_id=%s
                  AND grant_version=%s AND incident_id=%s AND revision=%s
                  AND status='running' AND lease_until>clock_timestamp()
                  AND expires_at>clock_timestamp() AND steps_used+%s<=18
                  AND reads_used+%s<=6 AND searches_used+%s<=2 RETURNING progress""",
                (steps, reads, searches, *self.scope, steps, reads, searches)).fetchone()
            if not row:
                current = conn.execute("""SELECT 1 FROM sentinel.investigation_job
                    WHERE tenant_id=%s AND run_id=%s AND attempt=%s AND status='running'
                    AND lease_until>clock_timestamp()""", self.scope[:3]).fetchone()
                if not current:
                    raise Stale()
                raise Exhausted()
            return row[0]

    def save(self, node, output):
        if node in NODES:
            data = encode(node, output)
            entry = {"data": data, "tag": self._tag(node, data)}
            self._append({node: entry})
