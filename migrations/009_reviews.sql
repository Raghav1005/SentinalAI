BEGIN;
CREATE TABLE sentinel.investigation_review (
    tenant_id uuid NOT NULL, run_id uuid NOT NULL, incident_id uuid NOT NULL,
    revision bigint NOT NULL CHECK (revision>0), actor_id uuid NOT NULL,
    grant_version bigint NOT NULL, digest text NOT NULL CHECK (digest ~ '^[a-f0-9]{64}$'),
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    decision text CHECK (decision IN ('approve','reject','escalate','reinvestigate')),
    PRIMARY KEY (tenant_id,run_id),
    FOREIGN KEY (tenant_id,incident_id) REFERENCES sentinel.episode,
    FOREIGN KEY (tenant_id,actor_id) REFERENCES sentinel.memberships
);
ALTER TABLE sentinel.investigation_review ENABLE ROW LEVEL SECURITY;
ALTER TABLE sentinel.investigation_review FORCE ROW LEVEL SECURITY;
GRANT SELECT, INSERT (tenant_id,run_id,incident_id,revision,actor_id,grant_version,digest),
    UPDATE (decision) ON sentinel.investigation_review TO sentinel_api;
CREATE POLICY review_owner ON sentinel.investigation_review TO sentinel_api USING (
    actor_id=current_setting('app.actor')::uuid AND sentinel.event_role(tenant_id)='S'
    AND EXISTS (SELECT FROM sentinel.episode e WHERE
        (e.tenant_id,e.incident_id,e.revision,e.analyst)=
        (investigation_review.tenant_id,investigation_review.incident_id,
         investigation_review.revision,investigation_review.actor_id)));
CREATE POLICY decide_once ON sentinel.investigation_review AS RESTRICTIVE FOR UPDATE
    TO sentinel_api USING (decision IS NULL) WITH CHECK (decision IS NOT NULL);
COMMIT;
