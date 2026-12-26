"""Offline note rotation using a dedicated maintenance connection and injected keys."""
from hmac import compare_digest
from uuid import UUID

from app.note_keys import NoteKey, NoteKeyUnavailable, decrypt, encrypt


def rotate(factory, tenant: UUID, current: NoteKey, target: NoteKey) -> int:
    """Atomically migrate one tenant. A replay of a completed rotation returns zero."""
    if (not isinstance(tenant, UUID) or target.version != current.version + 1
            or compare_digest(current.secret, target.secret)):
        raise ValueError("Expected a fresh key and the next version")
    with factory() as conn, conn.transaction():
        conn.execute("SET LOCAL ROLE sentinel_note_maintenance")
        conn.execute("SET LOCAL lock_timeout = '5s'")
        conn.execute("SET LOCAL statement_timeout = '30s'")
        conn.execute("SELECT set_config('app.tenant',%s,true)", (str(tenant),))
        conn.execute("SELECT pg_advisory_xact_lock(hashtextextended(%s,3))", (str(tenant),))
        latest = conn.execute("""SELECT version,key_tag FROM sentinel.note_key_history
            WHERE tenant_id=%s ORDER BY version DESC LIMIT 1""", (tenant,)).fetchone()
        if latest and latest[0] == target.version:
            target.check(conn, tenant)
            return 0
        current.check(conn, tenant)
        total, = conn.execute("SELECT count(*) FROM sentinel.review_note WHERE tenant_id=%s",
                              (tenant,)).fetchone()
        if not latest:
            conn.execute("""INSERT INTO sentinel.note_key_history(tenant_id,version,key_tag,note_count)
                VALUES (%s,1,%s,%s)""", (tenant, current.tag(tenant), total))
        if conn.execute("""SELECT 1 FROM sentinel.note_key_history
                WHERE tenant_id=%s AND key_tag=%s""", (tenant, target.tag(tenant))).fetchone():
            raise ValueError("Retired key")
        conn.execute("""INSERT INTO sentinel.note_key_history(tenant_id,version,key_tag,note_count)
            VALUES (%s,%s,%s,%s)""", (tenant, target.version, target.tag(tenant), total))

        migrated = 0
        with conn.cursor(name="notes_for_rotation") as rows:
            rows.itersize = 50
            rows.execute("""SELECT n.run_id,n.note_id,n.actor_id,n.grant_version,r.revision,
                n.key_version,n.sealed FROM sentinel.review_note n
                JOIN sentinel.investigation_review r USING (tenant_id,run_id)
                WHERE n.tenant_id=%s ORDER BY n.run_id,n.note_id""", (tenant,))
            for run, note, actor, grant, revision, version, sealed in rows:
                if version != current.version:
                    raise NoteKeyUnavailable()
                scope = (tenant, actor, grant, run, revision)
                raw = decrypt(current.cipher(*scope), note, sealed)
                cipher = target.cipher(*scope)
                replacement = encrypt(cipher, note, raw)
                saved = conn.execute("""UPDATE sentinel.review_note SET sealed=%s,key_version=%s
                    WHERE tenant_id=%s AND run_id=%s AND note_id=%s AND key_version=%s
                    RETURNING sealed""", (replacement, target.version, tenant, run, note, version)).fetchone()
                if not saved or not compare_digest(decrypt(cipher, note, saved[0]), raw):
                    raise NoteKeyUnavailable()
                migrated += 1
        if migrated != total:
            raise NoteKeyUnavailable()
        return migrated
