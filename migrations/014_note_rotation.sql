BEGIN;
-- Never grant this maintenance role to the API login.
CREATE ROLE sentinel_note_maintenance NOLOGIN NOSUPERUSER NOBYPASSRLS;
GRANT USAGE ON SCHEMA sentinel TO sentinel_note_maintenance;

ALTER TABLE sentinel.review_note ADD COLUMN key_version integer NOT NULL DEFAULT 1
    CHECK (key_version > 0);
GRANT INSERT(key_version) ON sentinel.review_note TO sentinel_api;

CREATE TABLE sentinel.note_key_history (
    tenant_id uuid NOT NULL, version integer NOT NULL CHECK (version > 0),
    key_tag text NOT NULL CHECK (key_tag ~ '^[0-9a-f]{64}$'),
    note_count integer NOT NULL CHECK (note_count >= 0),
    recorded_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    PRIMARY KEY (tenant_id,version), UNIQUE (tenant_id,key_tag)
);
ALTER TABLE sentinel.note_key_history ENABLE ROW LEVEL SECURITY;
ALTER TABLE sentinel.note_key_history FORCE ROW LEVEL SECURITY;
GRANT SELECT(tenant_id,version,key_tag) ON sentinel.note_key_history TO sentinel_api;
GRANT SELECT, INSERT(tenant_id,version,key_tag,note_count)
    ON sentinel.note_key_history TO sentinel_note_maintenance;
CREATE POLICY note_key_reader ON sentinel.note_key_history FOR SELECT TO sentinel_api
    USING (sentinel.event_role(tenant_id)='S');
CREATE POLICY key_maintenance ON sentinel.note_key_history TO sentinel_note_maintenance
    USING (tenant_id=NULLIF(current_setting('app.tenant',true),'')::uuid);

CREATE POLICY current_note_key ON sentinel.review_note AS RESTRICTIVE FOR INSERT TO sentinel_api
    WITH CHECK (key_version=coalesce((SELECT max(h.version) FROM sentinel.note_key_history h
        WHERE h.tenant_id=review_note.tenant_id),1));

GRANT SELECT(tenant_id,run_id,note_id,actor_id,grant_version,key_version,sealed),
    UPDATE(key_version,sealed) ON sentinel.review_note TO sentinel_note_maintenance;
GRANT SELECT(tenant_id,run_id,revision) ON sentinel.investigation_review TO sentinel_note_maintenance;
CREATE POLICY rotate_notes ON sentinel.review_note TO sentinel_note_maintenance
    USING (tenant_id=NULLIF(current_setting('app.tenant',true),'')::uuid)
    WITH CHECK (tenant_id=NULLIF(current_setting('app.tenant',true),'')::uuid
        AND key_version=(SELECT max(h.version) FROM sentinel.note_key_history h
                         WHERE h.tenant_id=review_note.tenant_id));
CREATE POLICY rotate_scope ON sentinel.investigation_review FOR SELECT TO sentinel_note_maintenance
    USING (tenant_id=NULLIF(current_setting('app.tenant',true),'')::uuid);
COMMIT;
