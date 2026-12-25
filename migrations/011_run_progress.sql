BEGIN;
ALTER TABLE sentinel.investigation_job
    ADD COLUMN expires_at timestamptz,
    ADD COLUMN steps_used integer NOT NULL DEFAULT 0 CHECK (steps_used BETWEEN 0 AND 18),
    ADD COLUMN reads_used integer NOT NULL DEFAULT 0 CHECK (reads_used BETWEEN 0 AND 6),
    ADD COLUMN searches_used integer NOT NULL DEFAULT 0 CHECK (searches_used BETWEEN 0 AND 2),
    ADD COLUMN progress jsonb NOT NULL DEFAULT '{}' CHECK
        (jsonb_typeof(progress)='object' AND octet_length(progress::text)<=65536);
GRANT UPDATE (expires_at,steps_used,reads_used,searches_used,progress)
    ON sentinel.investigation_job TO sentinel_api;
-- Existing deliveries have no trustworthy counters. Fail closed on upgrade.
UPDATE sentinel.investigation_job SET status='failed',lease_until=NULL
    WHERE attempt>0 AND status IN ('running','queued');

CREATE FUNCTION sentinel.guard_progress() RETURNS trigger
LANGUAGE plpgsql SECURITY INVOKER SET search_path=pg_catalog AS $$
BEGIN
    IF NEW.steps_used<OLD.steps_used OR NEW.reads_used<OLD.reads_used
       OR NEW.searches_used<OLD.searches_used
       OR (OLD.expires_at IS NOT NULL AND NEW.expires_at IS DISTINCT FROM OLD.expires_at) THEN
        RAISE EXCEPTION 'Run budget reset denied' USING ERRCODE='42501';
    END IF;
    IF NEW.status IN ('ready','failed','cancelled') THEN
        NEW.progress := '{}'::jsonb;
    END IF;
    RETURN NEW;
END $$;
REVOKE ALL ON FUNCTION sentinel.guard_progress() FROM PUBLIC;
CREATE TRIGGER enforce_run_progress BEFORE UPDATE ON sentinel.investigation_job
    FOR EACH ROW EXECUTE FUNCTION sentinel.guard_progress();
-- Use the original review time for drafts created before this migration.
ALTER TABLE sentinel.investigation_draft ADD COLUMN published_at timestamptz;
UPDATE sentinel.investigation_draft d SET published_at=r.created_at
    FROM sentinel.investigation_review r WHERE (d.tenant_id,d.run_id)=(r.tenant_id,r.run_id);
ALTER TABLE sentinel.investigation_draft ALTER COLUMN published_at SET NOT NULL,
    ALTER COLUMN published_at SET DEFAULT clock_timestamp();
CREATE INDEX draft_age ON sentinel.investigation_draft(tenant_id,published_at);
REVOKE INSERT ON sentinel.investigation_draft FROM sentinel_api;
GRANT INSERT(tenant_id,run_id,report,metrics),DELETE ON sentinel.investigation_draft TO sentinel_api;
DROP POLICY draft_owner ON sentinel.investigation_draft;
CREATE POLICY draft_owner ON sentinel.investigation_draft FOR SELECT TO sentinel_api USING (
    published_at > statement_timestamp()-interval '90 days' AND EXISTS (
    SELECT FROM sentinel.investigation_review r
    WHERE (r.tenant_id,r.run_id)=(investigation_draft.tenant_id,investigation_draft.run_id)));
CREATE POLICY draft_insert ON sentinel.investigation_draft FOR INSERT TO sentinel_api WITH CHECK (
    EXISTS (SELECT FROM sentinel.investigation_review r
    WHERE (r.tenant_id,r.run_id)=(investigation_draft.tenant_id,investigation_draft.run_id)));
CREATE FUNCTION sentinel.expirable_draft(scope_id uuid,published timestamptz,body jsonb)
RETURNS boolean LANGUAGE sql STABLE SECURITY INVOKER SET search_path=pg_catalog AS $$
    SELECT sentinel.event_role(scope_id)='W'
       AND published<=statement_timestamp()-interval '90 days'
       AND NOT EXISTS (SELECT FROM jsonb_array_elements(body->'supporting_evidence') ref
                       JOIN sentinel.event_hold h ON h.tenant_id=scope_id
                       AND h.event_id=(ref->>0)::uuid)
$$;
REVOKE ALL ON FUNCTION sentinel.expirable_draft(uuid,timestamptz,jsonb) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION sentinel.expirable_draft(uuid,timestamptz,jsonb) TO sentinel_api;
CREATE POLICY expired_draft ON sentinel.investigation_draft FOR SELECT TO sentinel_api
    USING (sentinel.expirable_draft(tenant_id,published_at,report));
CREATE POLICY purge_draft ON sentinel.investigation_draft FOR DELETE TO sentinel_api
    USING (sentinel.expirable_draft(tenant_id,published_at,report));
COMMIT;
