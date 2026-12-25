BEGIN;
-- Append-only evidence. No publication rights or retrieval grants.
CREATE TABLE sentinel.attack_import (
    tenant_id uuid NOT NULL,
    importer uuid NOT NULL,
    revision text NOT NULL CHECK (revision ~ '^[0-9a-f]{40}$'),
    digest text NOT NULL CHECK (digest ~ '^[0-9a-f]{64}$'),
    payload jsonb NOT NULL CHECK (jsonb_typeof(payload) = 'object'
        AND payload ?& ARRAY['records','withdrawn']
        AND jsonb_typeof(payload->'records') = 'array'
        AND jsonb_typeof(payload->'withdrawn') = 'array'
        AND jsonb_array_length(payload->'records') + jsonb_array_length(payload->'withdrawn')
            BETWEEN 1 AND 100000),
    received_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    PRIMARY KEY (tenant_id,revision),
    UNIQUE (tenant_id,digest),
    FOREIGN KEY (tenant_id,importer) REFERENCES sentinel.memberships
);
CREATE TABLE sentinel.attack_review (
    tenant_id uuid NOT NULL,
    revision text NOT NULL,
    reviewer uuid NOT NULL,
    approved boolean NOT NULL,
    decided_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    PRIMARY KEY (tenant_id,revision),
    FOREIGN KEY (tenant_id,revision) REFERENCES sentinel.attack_import,
    FOREIGN KEY (tenant_id,reviewer) REFERENCES sentinel.memberships
);
CREATE TABLE sentinel.attack_quarantine (
    tenant_id uuid NOT NULL,
    importer uuid NOT NULL,
    digest text NOT NULL CHECK (digest ~ '^[0-9a-f]{64}$'),
    recorded_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    FOREIGN KEY (tenant_id,importer) REFERENCES sentinel.memberships
);
ALTER TABLE sentinel.attack_import ENABLE ROW LEVEL SECURITY;
ALTER TABLE sentinel.attack_import FORCE ROW LEVEL SECURITY;
ALTER TABLE sentinel.attack_review ENABLE ROW LEVEL SECURITY;
ALTER TABLE sentinel.attack_review FORCE ROW LEVEL SECURITY;
ALTER TABLE sentinel.attack_quarantine ENABLE ROW LEVEL SECURITY;
ALTER TABLE sentinel.attack_quarantine FORCE ROW LEVEL SECURITY;

-- Membership RLS restricts each subquery to the active scoped actor.
CREATE POLICY stage_attack ON sentinel.attack_import FOR INSERT TO sentinel_api
WITH CHECK (EXISTS (SELECT FROM sentinel.memberships m
    WHERE m.tenant_id = attack_import.tenant_id AND m.actor_id = importer AND m.role = 'I'));
CREATE POLICY inspect_attack ON sentinel.attack_import FOR SELECT TO sentinel_api
USING (EXISTS (SELECT FROM sentinel.memberships m
    WHERE m.tenant_id = attack_import.tenant_id AND m.role = 'A'));
CREATE POLICY decide_attack ON sentinel.attack_review FOR INSERT TO sentinel_api
WITH CHECK (EXISTS (SELECT FROM sentinel.memberships m
    WHERE m.tenant_id = attack_review.tenant_id AND m.actor_id = reviewer AND m.role = 'A')
    AND EXISTS (SELECT FROM sentinel.attack_import i
    WHERE i.tenant_id = attack_review.tenant_id AND i.revision = attack_review.revision
      AND i.importer <> attack_review.reviewer));
CREATE POLICY inspect_decision ON sentinel.attack_review FOR SELECT TO sentinel_api
USING (EXISTS (SELECT FROM sentinel.memberships m
    WHERE m.tenant_id = attack_review.tenant_id AND m.role = 'A'));
CREATE POLICY record_quarantine ON sentinel.attack_quarantine FOR INSERT TO sentinel_api
WITH CHECK (EXISTS (SELECT FROM sentinel.memberships m
    WHERE m.tenant_id = attack_quarantine.tenant_id AND m.actor_id = importer AND m.role = 'I'));
GRANT SELECT, INSERT (tenant_id, importer, revision, digest, payload)
    ON sentinel.attack_import TO sentinel_api;
GRANT SELECT, INSERT (tenant_id, revision, reviewer, approved)
    ON sentinel.attack_review TO sentinel_api;
GRANT INSERT (tenant_id, importer, digest) ON sentinel.attack_quarantine TO sentinel_api;
COMMIT;
