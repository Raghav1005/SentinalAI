-- Only run in the newly created disposable test cluster.
INSERT INTO sentinel.memberships (tenant_id,actor_id,role) VALUES
('00000000-0000-0000-0000-000000000001','00000000-0000-0000-0000-000000000011','S'),
('00000000-0000-0000-0000-000000000002','00000000-0000-0000-0000-000000000022','V');
INSERT INTO sentinel.browser_identity
SELECT 'https://issuer.invalid',role,tenant_id,actor_id FROM sentinel.memberships;
CREATE ROLE sentinel_runtime LOGIN NOINHERIT NOSUPERUSER NOBYPASSRLS;
GRANT sentinel_api TO sentinel_runtime;
SET SESSION AUTHORIZATION sentinel_runtime;
BEGIN;
SET LOCAL ROLE sentinel_api;
DO $test$
DECLARE
    first_tenant uuid := '00000000-0000-0000-0000-000000000001';
    other_tenant uuid := '00000000-0000-0000-0000-000000000002';
    actor uuid := '00000000-0000-0000-0000-000000000011';
BEGIN
    IF EXISTS (SELECT FROM sentinel.memberships) OR EXISTS (SELECT FROM sentinel.browser_identity)
    THEN RAISE EXCEPTION 'Unscoped read'; END IF;
    PERFORM set_config('app.issuer','https://issuer.invalid',true);
    PERFORM set_config('app.subject','S',true);
    IF (SELECT count(*) FROM sentinel.browser_identity) <> 1
        OR NOT EXISTS (SELECT FROM sentinel.browser_identity WHERE tenant_id=first_tenant AND actor_id=actor)
    THEN RAISE EXCEPTION 'Identity mapping failed'; END IF;
    PERFORM set_config('app.tenant',first_tenant::text,true);
    PERFORM set_config('app.actor',actor::text,true);
    IF (SELECT count(*) FROM sentinel.memberships) <> 1
        OR NOT EXISTS (SELECT FROM sentinel.memberships WHERE role='S')
    THEN RAISE EXCEPTION 'Incorrect membership scope'; END IF;
    INSERT INTO sentinel.audit(tenant_id,actor_id,request_id,action,allowed)
    VALUES (first_tenant,actor,gen_random_uuid(),'login',true);
    BEGIN
        INSERT INTO sentinel.audit(tenant_id,actor_id,request_id,action,allowed)
        VALUES (other_tenant,actor,gen_random_uuid(),'login',false);
        RAISE EXCEPTION 'Cross-tenant write succeeded';
    EXCEPTION WHEN insufficient_privilege THEN NULL;
    END;
    BEGIN
        UPDATE sentinel.memberships SET role='A';
        RAISE EXCEPTION 'Runtime could promote itself';
    EXCEPTION WHEN insufficient_privilege THEN NULL;
    END;
END;
$test$;
COMMIT;
BEGIN;
SET LOCAL ROLE sentinel_api;
DO $test$
BEGIN
    IF EXISTS (SELECT FROM sentinel.memberships) OR EXISTS (SELECT FROM sentinel.browser_identity)
    THEN RAISE EXCEPTION 'Session context survived commit'; END IF;
END;
$test$;
COMMIT;
RESET SESSION AUTHORIZATION;
UPDATE sentinel.memberships SET active=false WHERE role='S';
DO $test$
BEGIN
    IF NOT EXISTS (SELECT FROM sentinel.memberships WHERE role='S' AND grant_version=2 AND NOT active)
    THEN RAISE EXCEPTION 'Grant version did not advance'; END IF;
END;
$test$;
SELECT 'PASS tenant isolation';
