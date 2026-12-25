BEGIN;
CREATE TABLE sentinel.reference_import (
    tenant_id uuid NOT NULL,
    importer uuid NOT NULL,
    source text NOT NULL CHECK (source IN ('owasp','sigma','policy','incident')),
    document_id uuid NOT NULL,
    revision text NOT NULL CHECK (revision ~ '^[0-9a-f]{40}$'),
    digest text NOT NULL CHECK (digest ~ '^[0-9a-f]{64}$'),
    payload jsonb NOT NULL CHECK (jsonb_typeof(payload)='object'
        AND payload ?& ARRAY['description','reader','document_id','updated_at','content_hash']
        AND (payload->>'document_id')::uuid=document_id AND payload->>'source'=source),
    PRIMARY KEY (tenant_id,source,digest),
    UNIQUE (tenant_id,document_id,revision),
    FOREIGN KEY (tenant_id,importer) REFERENCES sentinel.memberships
);
CREATE TABLE sentinel.reference_review (
    tenant_id uuid NOT NULL,
    source text NOT NULL,
    digest text NOT NULL,
    reviewer uuid NOT NULL,
    approved boolean NOT NULL,
    decided_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    PRIMARY KEY (tenant_id,source,digest),
    FOREIGN KEY (tenant_id,source,digest) REFERENCES sentinel.reference_import,
    FOREIGN KEY (tenant_id,reviewer) REFERENCES sentinel.memberships
);
CREATE TABLE sentinel.knowledge_chunk (
    tenant_id uuid NOT NULL,
    chunk_id uuid NOT NULL,
    document_id uuid NOT NULL,
    source text NOT NULL CHECK (source IN ('attack','nvd','kev','owasp','sigma','policy','incident')),
    reader uuid,
    body text NOT NULL CHECK (length(body) BETWEEN 1 AND 16384),
    metadata jsonb NOT NULL CHECK (jsonb_typeof(metadata)='object'
        AND metadata ?& ARRAY['chunk_hash','document_version','content_hash','source_url']),
    PRIMARY KEY (tenant_id,chunk_id),
    CHECK ((reader IS NOT NULL) = (source IN ('policy','incident'))),
    FOREIGN KEY (tenant_id,reader) REFERENCES sentinel.memberships
);
CREATE INDEX knowledge_source ON sentinel.knowledge_chunk (tenant_id,source,document_id);
CREATE TABLE sentinel.knowledge_revocation (
    tenant_id uuid NOT NULL,
    document_id uuid NOT NULL,
    reviewer uuid NOT NULL,
    revoked_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    PRIMARY KEY (tenant_id,document_id),
    FOREIGN KEY (tenant_id,reviewer) REFERENCES sentinel.memberships
);
ALTER TABLE sentinel.reference_import ENABLE ROW LEVEL SECURITY;
ALTER TABLE sentinel.reference_import FORCE ROW LEVEL SECURITY;
ALTER TABLE sentinel.reference_review ENABLE ROW LEVEL SECURITY;
ALTER TABLE sentinel.reference_review FORCE ROW LEVEL SECURITY;
ALTER TABLE sentinel.knowledge_chunk ENABLE ROW LEVEL SECURITY;
ALTER TABLE sentinel.knowledge_chunk FORCE ROW LEVEL SECURITY;
ALTER TABLE sentinel.knowledge_revocation ENABLE ROW LEVEL SECURITY;
ALTER TABLE sentinel.knowledge_revocation FORCE ROW LEVEL SECURITY;

CREATE POLICY submit_reference ON sentinel.reference_import FOR INSERT TO sentinel_api
WITH CHECK (EXISTS (SELECT FROM sentinel.memberships m WHERE
    m.tenant_id=reference_import.tenant_id AND m.actor_id=importer AND m.role='I'));
CREATE POLICY read_reference ON sentinel.reference_import FOR SELECT TO sentinel_api
USING (EXISTS (SELECT FROM sentinel.memberships m WHERE
    m.tenant_id=reference_import.tenant_id AND m.role='A'));
CREATE POLICY read_decision ON sentinel.reference_review FOR SELECT TO sentinel_api
USING (EXISTS (SELECT FROM sentinel.memberships m WHERE
    m.tenant_id=reference_review.tenant_id AND m.role='A'));
CREATE POLICY decide_reference ON sentinel.reference_review FOR INSERT TO sentinel_api
WITH CHECK (EXISTS (SELECT FROM sentinel.memberships m WHERE
    m.tenant_id=reference_review.tenant_id AND m.actor_id=reviewer AND m.role='A')
    AND EXISTS (SELECT FROM sentinel.reference_import i WHERE
        (i.tenant_id,i.source,i.digest)=(reference_review.tenant_id,reference_review.source,reference_review.digest)
        AND i.importer<>reference_review.reviewer));
CREATE POLICY manage_chunks ON sentinel.knowledge_chunk TO sentinel_api
USING (EXISTS (SELECT FROM sentinel.memberships m WHERE
    m.tenant_id=knowledge_chunk.tenant_id AND m.role='A'));
CREATE POLICY read_chunks ON sentinel.knowledge_chunk FOR SELECT TO sentinel_api
USING (EXISTS (SELECT FROM sentinel.memberships m WHERE
    m.tenant_id=knowledge_chunk.tenant_id AND m.role='S'
    AND (reader IS NULL OR reader=m.actor_id))
    AND NOT EXISTS (SELECT FROM sentinel.knowledge_revocation r WHERE
        (r.tenant_id,r.document_id)=(knowledge_chunk.tenant_id,knowledge_chunk.document_id)));
CREATE POLICY read_revocation ON sentinel.knowledge_revocation FOR SELECT TO sentinel_api
USING (EXISTS (SELECT FROM sentinel.memberships m WHERE
    m.tenant_id=knowledge_revocation.tenant_id AND m.role IN ('A','S')));
CREATE POLICY revoke_document ON sentinel.knowledge_revocation FOR INSERT TO sentinel_api
WITH CHECK (EXISTS (SELECT FROM sentinel.memberships m WHERE
    m.tenant_id=knowledge_revocation.tenant_id AND m.actor_id=reviewer AND m.role='A'));

GRANT SELECT, INSERT ON sentinel.reference_import TO sentinel_api;
GRANT SELECT, INSERT (tenant_id,source,digest,reviewer,approved) ON sentinel.reference_review TO sentinel_api;
GRANT SELECT, INSERT (tenant_id,document_id,reviewer) ON sentinel.knowledge_revocation TO sentinel_api;
GRANT SELECT, INSERT, DELETE ON sentinel.knowledge_chunk TO sentinel_api;

-- Invalidate before the new decision becomes visible. Serialize with publication.
CREATE FUNCTION sentinel.invalidate_knowledge() RETURNS trigger
LANGUAGE plpgsql SECURITY INVOKER SET search_path = pg_catalog AS $$
DECLARE channel text;
BEGIN
    IF NEW.approved THEN
        channel := CASE WHEN TG_TABLE_NAME='attack_review' THEN 'attack' ELSE to_jsonb(NEW)->>'source' END;
        PERFORM pg_advisory_xact_lock(hashtextextended(NEW.tenant_id::text || channel, 0));
        DELETE FROM sentinel.knowledge_chunk WHERE tenant_id=NEW.tenant_id AND source=channel;
    END IF;
    RETURN NEW;
END $$;
REVOKE ALL ON FUNCTION sentinel.invalidate_knowledge() FROM PUBLIC;
CREATE TRIGGER invalidate_attack AFTER INSERT ON sentinel.attack_review
    FOR EACH ROW EXECUTE FUNCTION sentinel.invalidate_knowledge();
CREATE TRIGGER invalidate_advisory AFTER INSERT ON sentinel.advisory_review
    FOR EACH ROW EXECUTE FUNCTION sentinel.invalidate_knowledge();
CREATE TRIGGER invalidate_reference AFTER INSERT ON sentinel.reference_review
    FOR EACH ROW EXECUTE FUNCTION sentinel.invalidate_knowledge();
COMMIT;
