-- Apply once as a dedicated migration owner in a fresh database.
BEGIN;
CREATE ROLE sentinel_api NOLOGIN NOSUPERUSER NOBYPASSRLS;
CREATE SCHEMA sentinel;
REVOKE ALL ON SCHEMA sentinel FROM PUBLIC;
GRANT USAGE ON SCHEMA sentinel TO sentinel_api;

CREATE TABLE sentinel.memberships (
    tenant_id uuid NOT NULL,
    actor_id uuid NOT NULL,
    role text NOT NULL CHECK (role IN ('A','S','V','I','W')),
    active boolean NOT NULL DEFAULT true,
    grant_version bigint NOT NULL DEFAULT 1 CHECK (grant_version > 0),
    PRIMARY KEY (tenant_id, actor_id)
);
ALTER TABLE sentinel.memberships ENABLE ROW LEVEL SECURITY;
ALTER TABLE sentinel.memberships FORCE ROW LEVEL SECURITY;
CREATE POLICY self_only ON sentinel.memberships FOR SELECT TO sentinel_api
USING (tenant_id = NULLIF(current_setting('app.tenant',true),'')::uuid
   AND actor_id = NULLIF(current_setting('app.actor',true),'')::uuid AND active);
GRANT SELECT ON sentinel.memberships TO sentinel_api;

CREATE TABLE sentinel.audit (
    tenant_id uuid NOT NULL,
    actor_id uuid NOT NULL,
    request_id uuid NOT NULL,
    action text NOT NULL CHECK (action IN ('login','authorize','quota','gateway')),
    allowed boolean NOT NULL,
    occurred_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    PRIMARY KEY (tenant_id, request_id, action)
);
ALTER TABLE sentinel.audit ENABLE ROW LEVEL SECURITY;
ALTER TABLE sentinel.audit FORCE ROW LEVEL SECURITY;
CREATE POLICY append_self ON sentinel.audit FOR INSERT TO sentinel_api
WITH CHECK (tenant_id = NULLIF(current_setting('app.tenant',true),'')::uuid
    AND actor_id = NULLIF(current_setting('app.actor',true),'')::uuid
    AND EXISTS (SELECT 1 FROM sentinel.memberships));
GRANT INSERT (tenant_id,actor_id,request_id,action,allowed) ON sentinel.audit TO sentinel_api;
COMMIT;
