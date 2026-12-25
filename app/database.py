"""Bind a verified identity to one clean PostgreSQL transaction."""
from contextlib import contextmanager
from asyncio import to_thread
from uuid import UUID

import psycopg
from psycopg.pq import TransactionStatus
from app.policy import Grant
from app.controls import audit


def connect(settings, ca_file, port=5432):
    return psycopg.connect(host=settings.db_host, dbname="sentinelai",
                           user="sentinel_runtime", password=settings.db_password,
                           sslmode="verify-full", sslrootcert=str(ca_file),
                           port=port, connect_timeout=5, autocommit=True)


@contextmanager
def scoped(conn, tenant: UUID, actor: UUID):
    if not isinstance(tenant, UUID) or not isinstance(actor, UUID):
        raise PermissionError("Missing scope")
    if conn.info.transaction_status != TransactionStatus.IDLE:
        raise RuntimeError("Expected idle connection")
    with conn.transaction():
        conn.execute("SET LOCAL ROLE sentinel_api")
        conn.execute("SET LOCAL statement_timeout = '3s'")
        yield membership(conn, tenant, actor)


def membership(conn, tenant: UUID, actor: UUID):
    conn.execute("SELECT set_config('app.tenant', %s, true), set_config('app.actor', %s, true)",
                 (str(tenant), str(actor)))
    grant = conn.execute("SELECT role, grant_version FROM sentinel.memberships "
                         "WHERE tenant_id=%s AND actor_id=%s AND active",
                         (tenant, actor)).fetchone()
    if not grant:
        raise PermissionError("No active membership")
    return grant


class MembershipResolver:
    """Resolve only the issuer and subject supplied by the verified OIDC adapter."""

    def __init__(self, settings, ca_file, port=5432):
        self.settings = settings
        self.ca_file = ca_file
        self.port = port

    def record_event(self, request_id: UUID, action: str, status: int) -> None:
        with connect(self.settings, self.ca_file, self.port) as conn, conn.transaction():
            conn.execute("SET LOCAL ROLE sentinel_event_writer")
            conn.execute("SET LOCAL statement_timeout = '2s'")
            conn.execute("INSERT INTO sentinel.security_events(request_id, action, status) "
                         "VALUES (%s, %s, %s)", (request_id, action, status))

    def ready(self) -> bool:
        """Check grants as the actual runtime roles without inserting a health event."""
        with connect(self.settings, self.ca_file, self.port) as conn, conn.transaction():
            conn.execute("SET LOCAL statement_timeout = '2s'")
            safe = conn.execute("""
                SELECT NOT rolsuper AND NOT rolbypassrls AND NOT rolcreaterole
                FROM pg_roles WHERE rolname = current_user
            """).fetchone()
            if safe != (True,):
                return False
            conn.execute("SET LOCAL ROLE sentinel_api")
            policies = conn.execute("""
                SELECT count(*) = 3 AND bool_and(relforcerowsecurity AND row_security_active(oid))
                FROM pg_class WHERE relnamespace = 'sentinel'::regnamespace
                  AND relname IN ('memberships','browser_identity','audit')
            """).fetchone()
            if policies != (True,):
                return False
            conn.execute("SELECT role,grant_version FROM sentinel.memberships LIMIT 0")
            conn.execute("SELECT tenant_id,actor_id FROM sentinel.browser_identity LIMIT 0")
            conn.execute("SET LOCAL ROLE sentinel_event_writer")
            return conn.execute("""
                SELECT has_column_privilege('sentinel.security_events','request_id','INSERT')
                   AND has_column_privilege('sentinel.security_events','action','INSERT')
                   AND has_column_privilege('sentinel.security_events','status','INSERT')
                   AND NOT has_table_privilege('sentinel.security_events','SELECT,UPDATE,DELETE,TRUNCATE')
            """).fetchone() == (True,)

    async def __call__(self, subject, *, request_id, previous=None):
        try:
            return await to_thread(self.lookup, subject, request_id, previous)
        except psycopg.Error:
            raise ConnectionError("Identity store unavailable") from None

    def lookup(self, subject, request_id: UUID, previous: Grant | None):
        issuer, sub = subject
        if (issuer != self.settings.issuer or not isinstance(sub, str)
                or not 0 < len(sub) <= 255 or "\x00" in sub):
            raise PermissionError("Invalid subject")
        with connect(self.settings, self.ca_file, self.port) as conn, conn.transaction():
            conn.execute("SET LOCAL ROLE sentinel_api")
            conn.execute("SET LOCAL statement_timeout = '3s'")
            conn.execute("SELECT set_config('app.issuer', %s, true), "
                         "set_config('app.subject', %s, true)", (issuer, sub))
            mapping = conn.execute("SELECT tenant_id, actor_id FROM sentinel.browser_identity "
                                   "WHERE issuer=%s AND subject=%s", (issuer, sub)).fetchone()
            if not mapping:
                raise PermissionError("Unknown identity")
            role, version = membership(conn, *mapping)
            grant = Grant(*mapping, role, version, True)
            allowed = role in {"A", "S", "V"} and (previous is None or grant == previous)
            audit(conn, grant, request_id, "login" if previous is None else "authorize", allowed)
        if not allowed:
            raise PermissionError("Grant not valid")
        return grant
