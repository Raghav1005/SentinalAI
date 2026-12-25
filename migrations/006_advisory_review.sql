BEGIN;
CREATE TABLE sentinel.advisory_import (
    tenant_id uuid NOT NULL,
    importer uuid NOT NULL,
    source text NOT NULL CHECK (source IN ('nvd','kev')),
    revision text NOT NULL CHECK (revision ~ '^[0-9a-f]{40}$'),
    page bigint NOT NULL CHECK (page >= 0 AND (source='nvd' OR page=0)),
    digest text NOT NULL CHECK (digest ~ '^[0-9a-f]{64}$'),
    released timestamptz NOT NULL,
    payload jsonb NOT NULL CHECK (jsonb_typeof(payload)='object'
        AND payload ? 'entries' AND jsonb_typeof(payload->'entries')='object'
        AND payload->'entries' <> '{}'::jsonb),
    received_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    PRIMARY KEY (tenant_id,source,revision,page),
    UNIQUE (tenant_id,source,digest),
    FOREIGN KEY (tenant_id,importer) REFERENCES sentinel.memberships
);
CREATE TABLE sentinel.advisory_review (
    tenant_id uuid NOT NULL,
    source text NOT NULL,
    digest text NOT NULL,
    reviewer uuid NOT NULL,
    approved boolean NOT NULL,
    decided_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    PRIMARY KEY (tenant_id,source,digest),
    FOREIGN KEY (tenant_id,source,digest) REFERENCES sentinel.advisory_import(tenant_id,source,digest),
    FOREIGN KEY (tenant_id,reviewer) REFERENCES sentinel.memberships
);
CREATE TABLE sentinel.advisory_quarantine (
    tenant_id uuid NOT NULL,
    importer uuid NOT NULL,
    digest text NOT NULL CHECK (digest ~ '^[0-9a-f]{64}$'),
    recorded_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    FOREIGN KEY (tenant_id,importer) REFERENCES sentinel.memberships
);
ALTER TABLE sentinel.advisory_import ENABLE ROW LEVEL SECURITY;
ALTER TABLE sentinel.advisory_import FORCE ROW LEVEL SECURITY;
ALTER TABLE sentinel.advisory_review ENABLE ROW LEVEL SECURITY;
ALTER TABLE sentinel.advisory_review FORCE ROW LEVEL SECURITY;
ALTER TABLE sentinel.advisory_quarantine ENABLE ROW LEVEL SECURITY;
ALTER TABLE sentinel.advisory_quarantine FORCE ROW LEVEL SECURITY;

CREATE POLICY submit_advisory ON sentinel.advisory_import FOR INSERT TO sentinel_api
WITH CHECK (EXISTS (SELECT FROM sentinel.memberships m
    WHERE m.tenant_id=advisory_import.tenant_id AND m.actor_id=importer AND m.role='I'));
CREATE POLICY inspect_advisory ON sentinel.advisory_import FOR SELECT TO sentinel_api
USING (EXISTS (SELECT FROM sentinel.memberships m
    WHERE m.tenant_id=advisory_import.tenant_id AND m.role='A'));
CREATE POLICY review_advisory ON sentinel.advisory_review FOR INSERT TO sentinel_api
WITH CHECK (EXISTS (SELECT FROM sentinel.memberships m
    WHERE m.tenant_id=advisory_review.tenant_id AND m.actor_id=reviewer AND m.role='A')
    AND EXISTS (SELECT FROM sentinel.advisory_import i
    WHERE i.tenant_id=advisory_review.tenant_id AND i.source=advisory_review.source
      AND i.digest=advisory_review.digest AND i.importer<>advisory_review.reviewer));
CREATE POLICY inspect_review ON sentinel.advisory_review FOR SELECT TO sentinel_api
USING (EXISTS (SELECT FROM sentinel.memberships m
    WHERE m.tenant_id=advisory_review.tenant_id AND m.role='A'));
CREATE POLICY quarantine_advisory ON sentinel.advisory_quarantine FOR INSERT TO sentinel_api
WITH CHECK (EXISTS (SELECT FROM sentinel.memberships m
    WHERE m.tenant_id=advisory_quarantine.tenant_id AND m.actor_id=importer AND m.role='I'));
GRANT SELECT, INSERT (tenant_id,importer,source,revision,page,digest,released,payload)
    ON sentinel.advisory_import TO sentinel_api;
GRANT SELECT, INSERT (tenant_id,source,digest,reviewer,approved)
    ON sentinel.advisory_review TO sentinel_api;
GRANT INSERT (tenant_id,importer,digest) ON sentinel.advisory_quarantine TO sentinel_api;
COMMIT;
