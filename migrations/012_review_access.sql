BEGIN;
-- Notes and release records follow the draft's hold and deletion lifecycle.
CREATE TABLE sentinel.review_note (
    tenant_id uuid NOT NULL, run_id uuid NOT NULL, note_id uuid NOT NULL,
    actor_id uuid NOT NULL, grant_version bigint NOT NULL,
    sealed bytea NOT NULL CHECK (octet_length(sealed) BETWEEN 29 AND 8028),
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    PRIMARY KEY (tenant_id,run_id,note_id),
    FOREIGN KEY (tenant_id,run_id) REFERENCES sentinel.investigation_draft ON DELETE CASCADE
);
ALTER TABLE sentinel.review_note ENABLE ROW LEVEL SECURITY;
ALTER TABLE sentinel.review_note FORCE ROW LEVEL SECURITY;
GRANT SELECT, INSERT(tenant_id,run_id,note_id,actor_id,grant_version,sealed)
    ON sentinel.review_note TO sentinel_api;
CREATE POLICY private_note ON sentinel.review_note TO sentinel_api USING (
    sentinel.event_role(tenant_id)='S' AND actor_id=current_setting('app.actor')::uuid
    AND EXISTS (SELECT FROM sentinel.investigation_review r
        JOIN sentinel.investigation_draft d USING (tenant_id,run_id)
        JOIN sentinel.memberships m ON (m.tenant_id,m.actor_id)=(r.tenant_id,r.actor_id)
        WHERE (r.tenant_id,r.run_id,r.actor_id,r.grant_version)=
              (review_note.tenant_id,review_note.run_id,review_note.actor_id,review_note.grant_version)
          AND m.grant_version=r.grant_version));

-- A release grants access to a summary of an already shared incident only.
-- No analyst text, evidence identifiers or knowledge fields are copied.
ALTER TABLE sentinel.investigation_draft ADD CONSTRAINT draft_release_time
    UNIQUE (tenant_id,run_id,published_at);
CREATE TABLE sentinel.report_release (
    tenant_id uuid NOT NULL, run_id uuid NOT NULL, incident_id uuid NOT NULL,
    revision bigint NOT NULL, viewer uuid NOT NULL, viewer_version bigint NOT NULL,
    draft_time timestamptz NOT NULL,
    PRIMARY KEY (tenant_id,run_id),
    FOREIGN KEY (tenant_id,run_id,draft_time)
        REFERENCES sentinel.investigation_draft(tenant_id,run_id,published_at)
        ON UPDATE CASCADE ON DELETE CASCADE,
    FOREIGN KEY (tenant_id,incident_id) REFERENCES sentinel.episode,
    FOREIGN KEY (tenant_id,viewer) REFERENCES sentinel.memberships
);
CREATE INDEX release_list ON sentinel.report_release(tenant_id,incident_id,viewer,draft_time,run_id);
ALTER TABLE sentinel.report_release ENABLE ROW LEVEL SECURITY;
ALTER TABLE sentinel.report_release FORCE ROW LEVEL SECURITY;
GRANT SELECT, INSERT ON sentinel.report_release TO sentinel_api;
CREATE POLICY release_approved ON sentinel.report_release FOR INSERT TO sentinel_api WITH CHECK (
    sentinel.event_role(tenant_id)='S' AND EXISTS (
        SELECT FROM sentinel.investigation_review r JOIN sentinel.investigation_draft d USING (tenant_id,run_id)
        JOIN sentinel.episode e ON (e.tenant_id,e.incident_id)=(r.tenant_id,r.incident_id)
        WHERE (r.tenant_id,r.run_id,r.incident_id,r.revision,e.viewer,d.published_at)=
              (report_release.tenant_id,report_release.run_id,report_release.incident_id,
               report_release.revision,report_release.viewer,report_release.draft_time)
          AND r.decision='approve' AND e.revision=r.revision AND e.analyst=r.actor_id));
CREATE POLICY released_summary ON sentinel.report_release FOR SELECT TO sentinel_api USING (
    sentinel.event_role(tenant_id)='V' AND viewer=current_setting('app.actor')::uuid
    AND draft_time>statement_timestamp()-interval '90 days'
    AND EXISTS (SELECT FROM sentinel.episode e JOIN sentinel.memberships m
        ON (m.tenant_id,m.actor_id)=(e.tenant_id,e.viewer)
        WHERE (e.tenant_id,e.incident_id,e.revision,e.viewer,m.grant_version)=
              (report_release.tenant_id,report_release.incident_id,report_release.revision,
               report_release.viewer,report_release.viewer_version)));
COMMIT;
