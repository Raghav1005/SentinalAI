"""Tenant admin inbox. Delivery stays inside the application."""
import logging
from uuid import uuid4

from app.events.normalize import keyed
from app.events.service import Conflict, history
from app.operations import alerts


class Inbox:
    def __init__(self, events):
        self.events = events

    def poll(self, admin):
        # The tenant advisory lock serializes concurrent pollers and acknowledgements.
        with self.events.transaction(admin, {"A"}) as conn:
            stats, = conn.execute("SELECT sentinel.operations(60)").fetchone()
            active = set(alerts(stats))
            previous = dict(conn.execute("""SELECT code,notice_id FROM sentinel.operation_notice
                WHERE tenant_id=%s AND resolved_at IS NULL""", (admin.tenant,)).fetchall())
            for code in sorted(active - previous.keys()):
                notice = uuid4()
                conn.execute("""INSERT INTO sentinel.operation_notice(tenant_id,notice_id,code)
                    VALUES (%s,%s,%s)""", (admin.tenant, notice, code))
                history(conn, admin, "notice_opened", dict(notice=str(notice), code=code))
            for code in sorted(previous.keys() - active):
                notice = previous[code]
                conn.execute("""UPDATE sentinel.operation_notice SET resolved_at=clock_timestamp()
                    WHERE tenant_id=%s AND notice_id=%s""", (admin.tenant, notice))
                history(conn, admin, "notice_resolved", dict(notice=str(notice), code=code))
            conn.execute("""DELETE FROM sentinel.operation_notice WHERE tenant_id=%s
                AND resolved_at<statement_timestamp()-interval '30 days'""", (admin.tenant,))
            return len(active)

    def serve(self, admin, stop):
        """Use a separate process so worker outages can be detected."""
        while not stop.is_set():
            try:
                self.poll(admin)
            except PermissionError:
                raise
            except Exception:
                logging.getLogger(__name__).warning("Operations monitor unavailable")
            stop.wait(30)

    def recent(self, admin):
        with self.events.transaction(admin, {"A"}) as conn:
            rows = conn.execute("""SELECT notice_id,code,opened_at,acknowledged_at,resolved_at
                FROM sentinel.operation_notice WHERE tenant_id=%s
                ORDER BY (resolved_at IS NULL) DESC,opened_at DESC,notice_id DESC LIMIT 50""",
                (admin.tenant,)).fetchall()
            return [dict(notice_id=str(i), code=code, opened_at=opened.isoformat(),
                         acknowledged_at=ack and ack.isoformat(), resolved_at=end and end.isoformat())
                    for i, code, opened, ack, end in rows]

    def acknowledge(self, admin, notice, command):
        with self.events.transaction(admin, {"A"}) as conn:
            row = conn.execute("""SELECT acknowledged_at,resolved_at FROM sentinel.operation_notice
                WHERE tenant_id=%s AND notice_id=%s""", (admin.tenant, notice)).fetchone()
            if not row:
                raise LookupError()

            def apply():
                if row[1]:
                    raise Conflict()
                stamp = row[0]
                if stamp is None:
                    stamp, = conn.execute("""UPDATE sentinel.operation_notice SET acknowledged_at=clock_timestamp()
                        WHERE tenant_id=%s AND notice_id=%s RETURNING acknowledged_at""",
                        (admin.tenant, notice)).fetchone()
                    history(conn, admin, "notice_acknowledged", dict(notice=str(notice)))
                return dict(notice_id=str(notice), acknowledged_at=stamp.isoformat())

            digest = keyed(self.events.secret, "notice_ack", admin.version, str(notice))
            return self.events._command(conn, admin, command, digest, apply)
