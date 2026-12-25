BEGIN;
CREATE TABLE sentinel.investigation_job (
    tenant_id uuid NOT NULL, run_id uuid NOT NULL, actor_id uuid NOT NULL,
    grant_version bigint NOT NULL, incident_id uuid NOT NULL, revision bigint NOT NULL,
    parent_id uuid, created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    ready_at timestamptz NOT NULL DEFAULT clock_timestamp(), lease_until timestamptz,
    attempt int NOT NULL DEFAULT 0 CHECK (attempt BETWEEN 0 AND 3),
    status text NOT NULL DEFAULT 'queued'
        CHECK (status IN ('queued','running','cancelled','failed','ready')),
    PRIMARY KEY (tenant_id,run_id),
    FOREIGN KEY (tenant_id,actor_id) REFERENCES sentinel.memberships,
    FOREIGN KEY (tenant_id,incident_id) REFERENCES sentinel.episode,
    FOREIGN KEY (tenant_id,parent_id) REFERENCES sentinel.investigation_job,
    UNIQUE (tenant_id,parent_id),
    CHECK ((status='running')=(lease_until IS NOT NULL))
);
CREATE UNIQUE INDEX single_investigation ON sentinel.investigation_job(tenant_id)
    WHERE status='running';
CREATE INDEX queued_investigation ON sentinel.investigation_job(tenant_id,status,ready_at);
CREATE TABLE sentinel.investigation_draft (
    tenant_id uuid NOT NULL, run_id uuid NOT NULL, report jsonb NOT NULL,
    metrics jsonb NOT NULL, PRIMARY KEY(tenant_id,run_id),
    FOREIGN KEY(tenant_id,run_id) REFERENCES sentinel.investigation_review
);
ALTER TABLE sentinel.investigation_job ENABLE ROW LEVEL SECURITY;
ALTER TABLE sentinel.investigation_job FORCE ROW LEVEL SECURITY;
ALTER TABLE sentinel.investigation_draft ENABLE ROW LEVEL SECURITY;
ALTER TABLE sentinel.investigation_draft FORCE ROW LEVEL SECURITY;
GRANT SELECT,INSERT,UPDATE(status,attempt,lease_until,ready_at) ON sentinel.investigation_job TO sentinel_api;
GRANT SELECT,INSERT ON sentinel.investigation_draft TO sentinel_api;
CREATE POLICY job_worker ON sentinel.investigation_job TO sentinel_api
    USING (sentinel.event_role(tenant_id)='W');
CREATE POLICY job_owner ON sentinel.investigation_job TO sentinel_api USING (
    actor_id=current_setting('app.actor')::uuid AND sentinel.event_role(tenant_id)='S'
    AND EXISTS (SELECT FROM sentinel.episode e WHERE
        (e.tenant_id,e.incident_id,e.revision,e.analyst)=
        (investigation_job.tenant_id,investigation_job.incident_id,
         investigation_job.revision,investigation_job.actor_id)));
CREATE POLICY draft_owner ON sentinel.investigation_draft TO sentinel_api USING (
    EXISTS (SELECT FROM sentinel.investigation_review r
        WHERE (r.tenant_id,r.run_id)=(investigation_draft.tenant_id,investigation_draft.run_id)));
COMMIT;
