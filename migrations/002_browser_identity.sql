-- Provision mappings offline. One browser identity maps to one tenant in Phase 1.
BEGIN;
CREATE TABLE sentinel.browser_identity (
    issuer text NOT NULL CHECK (length(issuer) BETWEEN 1 AND 512),
    subject text NOT NULL CHECK (length(subject) BETWEEN 1 AND 255),
    tenant_id uuid NOT NULL,
    actor_id uuid NOT NULL,
    PRIMARY KEY (issuer, subject),
    UNIQUE (tenant_id, actor_id),
    FOREIGN KEY (tenant_id, actor_id) REFERENCES sentinel.memberships
);
ALTER TABLE sentinel.browser_identity ENABLE ROW LEVEL SECURITY;
ALTER TABLE sentinel.browser_identity FORCE ROW LEVEL SECURITY;
CREATE POLICY verified_subject ON sentinel.browser_identity FOR SELECT TO sentinel_api
USING (issuer = NULLIF(current_setting('app.issuer',true),'')
   AND subject = NULLIF(current_setting('app.subject',true),''));
GRANT SELECT ON sentinel.browser_identity TO sentinel_api;

-- Changing a grant and then restoring it must not resurrect an earlier session.
CREATE FUNCTION sentinel.advance_grant() RETURNS trigger LANGUAGE plpgsql
SET search_path = pg_catalog AS $$
BEGIN
    NEW.grant_version := OLD.grant_version + 1;
    RETURN NEW;
END;
$$;
CREATE TRIGGER advance_grant BEFORE UPDATE ON sentinel.memberships
FOR EACH ROW EXECUTE FUNCTION sentinel.advance_grant();
COMMIT;
