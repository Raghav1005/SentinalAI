"""Run against a dedicated migrated test database with two preseeded grants."""
import os
from uuid import UUID, uuid4
import psycopg
from app.database import scoped


def check(conn, first, second):
    if first[0] == second[0] or first[1] == second[1]:
        raise ValueError("Provide distinct fixtures")
    for tenant, actor in (first, second):
        with scoped(conn, tenant, actor):
            rows = conn.execute("SELECT tenant_id, actor_id FROM sentinel.memberships").fetchall()
            if rows != [(tenant, actor)]:
                raise RuntimeError("Scope leak")
        with conn.transaction():
            conn.execute("SET LOCAL ROLE sentinel_api")
            if conn.execute("SELECT 1 FROM sentinel.memberships").fetchone():
                raise RuntimeError("Scope persisted")
    try:
        with scoped(conn, first[0], second[1]):
            raise RuntimeError("Unexpected membership")
    except PermissionError:
        pass
    with scoped(conn, *first):
        conn.execute("INSERT INTO sentinel.audit (tenant_id,actor_id,request_id,action,allowed) "
                     "VALUES (%s,%s,%s,'authorize',true)", (*first, uuid4()))
    try:
        with scoped(conn, *first):
            conn.execute("INSERT INTO sentinel.audit (tenant_id,actor_id,request_id,action,allowed) "
                         "VALUES (%s,%s,%s,'authorize',false)", (second[0], first[1], uuid4()))
            raise RuntimeError("Unexpected cross-tenant write")
    except psycopg.errors.InsufficientPrivilege:
        pass


if __name__ == "__main__":
    with psycopg.connect(service="sentinel_test", sslmode="verify-full", autocommit=True) as db:
        check(db, *(tuple(UUID(os.environ[f"FIXTURE_{i}_{key}"]) for key in ("TENANT","ACTOR"))
                    for i in (1, 2)))
