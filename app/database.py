"""Bind a verified identity to one clean PostgreSQL transaction."""
from contextlib import contextmanager
from uuid import UUID

import psycopg
from psycopg.pq import TransactionStatus


def connect(settings, ca_file):
    return psycopg.connect(host=settings.db_host, dbname="sentinelai",
                           user="sentinel_runtime", password=settings.db_password,
                           sslmode="verify-full", sslrootcert=str(ca_file),
                           connect_timeout=5, autocommit=True)


@contextmanager
def scoped(conn, tenant: UUID, actor: UUID):
    if not isinstance(tenant, UUID) or not isinstance(actor, UUID):
        raise PermissionError("Missing scope")
    if conn.info.transaction_status != TransactionStatus.IDLE:
        raise RuntimeError("Expected idle connection")
    with conn.transaction():
        conn.execute("SET LOCAL ROLE sentinel_api")
        conn.execute("SET LOCAL statement_timeout = '3s'")
        conn.execute("SELECT set_config('app.tenant', %s, true), set_config('app.actor', %s, true)",
                     (str(tenant), str(actor)))
        grant = conn.execute("SELECT role, grant_version FROM sentinel.memberships "
                             "WHERE tenant_id=%s AND actor_id=%s AND active",
                             (tenant, actor)).fetchone()
        if not grant:
            raise PermissionError("No active membership")
        yield grant
